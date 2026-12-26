package broker

import (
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
	"sync"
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
}

// AuditEntry is a single JSONL record written to the audit log.
type AuditEntry struct {
	Timestamp  time.Time         `json:"timestamp"`
	Request    protocol.Request  `json:"request"`
	Response   protocol.Response `json:"response"`
	DurationMs int64             `json:"duration_ms"`
}

// Broker evaluates requests against policy, fans out interactive approvals to channels,
// and logs every decision.
type Broker struct {
	engine         *policy.Engine
	channels       []channel.Channel
	defaultTimeout time.Duration
	auditLogPath   string

	auditMu sync.Mutex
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

	return &Broker{
		engine:         eng,
		channels:       chans,
		defaultTimeout: timeout,
		auditLogPath:   opts.AuditLogPath,
	}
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
	if len(b.channels) == 0 {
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
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type channelResult struct {
		decision protocol.Decision
		reason   string
		channel  string
	}
	resultCh := make(chan channelResult, 1)
	var once sync.Once

	sentAny := false
	for _, ch := range b.channels {
		chName := ch.Name()
		err := ch.SendApproval(askCtx, req, func(d protocol.Decision, reason string) {
			once.Do(func() {
				resultCh <- channelResult{
					decision: d,
					reason:   reason,
					channel:  chName,
				}
			})
		})
		if err == nil {
			sentAny = true
		}
	}

	if !sentAny {
		return protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   "failed to deliver approval request to any channel",
			Channel:  "broker",
		}
	}

	select {
	case r := <-resultCh:
		return protocol.Response{
			Decision: r.decision,
			Reason:   r.reason,
			Channel:  r.channel,
		}
	case <-askCtx.Done():
		if errors.Is(askCtx.Err(), context.DeadlineExceeded) {
			return protocol.Response{
				Decision: protocol.DecisionDeny,
				Reason:   "approval timed out (fail closed)",
				Channel:  "timeout",
			}
		}
		return protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   "approval cancelled (fail closed)",
			Channel:  "cancelled",
		}
	}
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
