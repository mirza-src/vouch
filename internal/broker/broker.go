package broker

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mirza-src/vouch/internal/channel"
	"github.com/mirza-src/vouch/internal/policy"
	"github.com/mirza-src/vouch/internal/protocol"
)

// Options configures a Broker.
type Options struct {
	Engine         *policy.Engine
	Channels       []channel.Channel
	DefaultTimeout time.Duration
	AuditLogPath   string
	EnableHTTPAPI  bool
}

// AuditEntry is a single JSONL record written to the audit log.
type AuditEntry struct {
	Timestamp  time.Time         `json:"timestamp"`
	Request    protocol.Request  `json:"request"`
	Response   protocol.Response `json:"response"`
	DurationMs int64             `json:"duration_ms"`
}

// PendingRequest represents an approval request currently awaiting a human decision.
type PendingRequest struct {
	ID         string            `json:"id"`
	Capability string            `json:"capability"`
	Operation  string            `json:"operation"`
	Target     string            `json:"target"`
	Summary    string            `json:"summary"`
	CallerPID  int               `json:"caller_pid,omitempty"`
	CallerCmd  string            `json:"caller_cmd,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	ExpiresAt  time.Time         `json:"expires_at"`
}

// ResolvedEvent is emitted over SSE when a pending approval request is resolved.
type ResolvedEvent struct {
	ID         string            `json:"id"`
	Decision   protocol.Decision `json:"decision"`
	Reason     string            `json:"reason,omitempty"`
	Channel    string            `json:"channel,omitempty"`
	ResolvedAt time.Time         `json:"resolved_at"`
}

type pendingEntry struct {
	info    PendingRequest
	resolve func(d protocol.Decision, reason, chName string)
}

type sseEvent struct {
	Event string
	Data  []byte
}

// Broker evaluates requests against policy, fans out interactive approvals to channels,
// and logs every decision.
type Broker struct {
	engine         *policy.Engine
	channels       []channel.Channel
	defaultTimeout time.Duration
	auditLogPath   string

	httpAPIEnabled atomic.Bool

	auditMu sync.RWMutex

	pendingMu sync.RWMutex
	pending   map[string]*pendingEntry

	sseMu   sync.RWMutex
	sseSubs map[chan sseEvent]struct{}
}

// New creates a new Broker.
func New(opts Options) *Broker {
	eng := opts.Engine
	if eng == nil {
		eng = policy.NewEngine(nil)
	}
	timeout := opts.DefaultTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	chans := make([]channel.Channel, len(opts.Channels))
	copy(chans, opts.Channels)

	b := &Broker{
		engine:         eng,
		channels:       chans,
		defaultTimeout: timeout,
		auditLogPath:   opts.AuditLogPath,
		pending:        make(map[string]*pendingEntry),
		sseSubs:        make(map[chan sseEvent]struct{}),
	}
	b.httpAPIEnabled.Store(opts.EnableHTTPAPI)
	return b
}

// Approve evaluates a request and blocks until a decision is reached or timeout occurs.
func (b *Broker) Approve(ctx context.Context, req protocol.Request) protocol.Response {
	start := time.Now()
	if req.ID == "" {
		req.ID = newRequestID()
	}

	resp := b.evaluateAndDecide(ctx, req)
	resp.ID = req.ID
	if resp.Decision != protocol.DecisionAllow {
		resp.Decision = protocol.DecisionDeny
	}

	b.writeAudit(AuditEntry{
		Timestamp:  time.Now().UTC(),
		Request:    req,
		Response:   resp,
		DurationMs: time.Since(start).Milliseconds(),
	})
	return resp
}

func (b *Broker) evaluateAndDecide(ctx context.Context, req protocol.Request) protocol.Response {
	res := b.engine.Evaluate(req)
	switch res.Action {
	case protocol.ActionAllow:
		return protocol.Response{
			Decision: protocol.DecisionAllow,
			Reason:   res.Reason,
			Channel:  "policy",
		}
	case protocol.ActionDeny:
		return protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   res.Reason,
			Channel:  "policy",
		}
	case protocol.ActionAsk:
		return b.askChannels(ctx, req)
	default:
		return protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   "unknown policy action (fail closed)",
			Channel:  "policy",
		}
	}
}

func (b *Broker) askChannels(ctx context.Context, req protocol.Request) protocol.Response {
	if len(b.channels) == 0 && !b.httpAPIEnabled.Load() {
		return protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   "no approval channels configured (fail closed)",
			Channel:  "broker",
		}
	}

	timeout := b.defaultTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	now := time.Now().UTC()
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type channelResult struct {
		decision protocol.Decision
		reason   string
		channel  string
	}
	resultCh := make(chan channelResult, 1)
	var once sync.Once
	resolveFn := func(d protocol.Decision, reason, chName string) {
		once.Do(func() {
			resultCh <- channelResult{
				decision: d,
				reason:   reason,
				channel:  chName,
			}
		})
	}

	info := PendingRequest{
		ID:         req.ID,
		Capability: req.Capability,
		Operation:  req.Operation,
		Target:     req.Target,
		Summary:    req.Summary,
		CallerPID:  req.CallerPID,
		CallerCmd:  req.CallerCmd,
		Metadata:   req.Metadata,
		CreatedAt:  now,
		ExpiresAt:  now.Add(timeout),
	}
	b.pendingMu.Lock()
	b.pending[req.ID] = &pendingEntry{
		info:    info,
		resolve: resolveFn,
	}
	b.pendingMu.Unlock()

	b.broadcastSSE("pending", info)

	defer func() {
		b.pendingMu.Lock()
		delete(b.pending, req.ID)
		b.pendingMu.Unlock()
	}()

	sentAny := false
	for _, ch := range b.channels {
		chName := ch.Name()
		err := ch.SendApproval(askCtx, req, func(d protocol.Decision, reason string) {
			resolveFn(d, reason, chName)
		})
		if err == nil {
			sentAny = true
		}
	}

	if len(b.channels) > 0 && !sentAny && !b.httpAPIEnabled.Load() {
		resp := protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   "failed to deliver approval request to any channel",
			Channel:  "broker",
		}
		b.broadcastResolved(req.ID, resp)
		return resp
	}

	var resp protocol.Response
	select {
	case r := <-resultCh:
		resp = protocol.Response{
			Decision: r.decision,
			Reason:   r.reason,
			Channel:  r.channel,
		}
	case <-askCtx.Done():
		if errors.Is(askCtx.Err(), context.DeadlineExceeded) {
			resp = protocol.Response{
				Decision: protocol.DecisionDeny,
				Reason:   "approval timed out (fail closed)",
				Channel:  "timeout",
			}
		} else {
			resp = protocol.Response{
				Decision: protocol.DecisionDeny,
				Reason:   "approval cancelled (fail closed)",
				Channel:  "cancelled",
			}
		}
	}
	b.broadcastResolved(req.ID, resp)
	return resp
}

// Pending returns a snapshot of currently pending approval requests ordered by creation time.
func (b *Broker) Pending() []PendingRequest {
	b.pendingMu.RLock()
	out := make([]PendingRequest, 0, len(b.pending))
	for _, entry := range b.pending {
		out = append(out, entry.info)
	}
	b.pendingMu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Resolve resolves a pending approval request by ID. Returns false if not found or already resolved.
func (b *Broker) Resolve(id string, decision protocol.Decision, reason string) bool {
	b.pendingMu.Lock()
	entry, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	b.pendingMu.Unlock()
	if !ok {
		return false
	}
	if decision != protocol.DecisionAllow {
		decision = protocol.DecisionDeny
	}
	entry.resolve(decision, reason, "http_api")
	return true
}

// RecentAudit returns up to limit most recent audit log entries (newest first).
func (b *Broker) RecentAudit(limit int) ([]AuditEntry, error) {
	if b.auditLogPath == "" {
		return []AuditEntry{}, nil
	}
	b.auditMu.RLock()
	defer b.auditMu.RUnlock()

	f, err := os.Open(b.auditLogPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []AuditEntry{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var all []AuditEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		all = append(all, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	// Reverse so newest entries come first.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if all == nil {
		return []AuditEntry{}, nil
	}
	return all, nil
}

func (b *Broker) broadcastResolved(id string, resp protocol.Response) {
	d := resp.Decision
	if d != protocol.DecisionAllow {
		d = protocol.DecisionDeny
	}
	b.broadcastSSE("resolved", ResolvedEvent{
		ID:         id,
		Decision:   d,
		Reason:     resp.Reason,
		Channel:    resp.Channel,
		ResolvedAt: time.Now().UTC(),
	})
}

func (b *Broker) broadcastSSE(event string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ev := sseEvent{Event: event, Data: data}
	b.sseMu.RLock()
	for ch := range b.sseSubs {
		select {
		case ch <- ev:
		default:
		}
	}
	b.sseMu.RUnlock()
}

func (b *Broker) subscribeSSE() chan sseEvent {
	ch := make(chan sseEvent, 64)
	b.sseMu.Lock()
	b.sseSubs[ch] = struct{}{}
	b.sseMu.Unlock()
	return ch
}

func (b *Broker) unsubscribeSSE(ch chan sseEvent) {
	b.sseMu.Lock()
	delete(b.sseSubs, ch)
	b.sseMu.Unlock()
	close(ch)
}

func (b *Broker) writeAudit(entry AuditEntry) {
	if b.auditLogPath == "" {
		return
	}
	b.auditMu.Lock()
	defer b.auditMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(b.auditLogPath), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(b.auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()

	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = f.Write(append(data, '\n'))
}

// Handler returns the HTTP handler for the broker Unix socket API.
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/v1/approve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req protocol.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(protocol.Response{
				Decision: protocol.DecisionDeny,
				Reason:   "invalid request JSON",
				Channel:  "broker",
			})
			return
		}
		resp := b.Approve(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

// ServeUnix listens on a Unix domain socket with 0600 permissions until ctx is cancelled.
func (b *Broker) ServeUnix(ctx context.Context, socketPath string) error {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket %q: %w", socketPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}()

	srv := &http.Server{Handler: b.Handler()}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
