package broker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mirza-src/vouch/internal/channel"
	"github.com/mirza-src/vouch/internal/policy"
	"github.com/mirza-src/vouch/internal/protocol"
)

type mockChannel struct {
	name     string
	delay    time.Duration
	decision protocol.Decision
	reason   string
	noReply  bool
}

func (m *mockChannel) Name() string { return m.name }

func (m *mockChannel) SendApproval(ctx context.Context, req protocol.Request, onDecision channel.DecisionFunc) error {
	if m.noReply {
		return nil
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.delay):
			onDecision(m.decision, m.reason)
		}
	}()
	return nil
}

func TestBrokerDecisionsAndAudit(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	eng := policy.NewEngine([]policy.Rule{
		{Name: "allow-op", Capability: "ssh", Operation: "sign_commit", Action: protocol.ActionAllow},
		{Name: "ask-op", Capability: "sudo", Operation: "exec", Action: protocol.ActionAsk},
	})

	ch := &mockChannel{
		name:     "mock",
		delay:    10 * time.Millisecond,
		decision: protocol.DecisionAllow,
		reason:   "human approved",
	}

	b := New(Options{
		Engine:         eng,
		Channels:       []channel.Channel{ch},
		DefaultTimeout: 200 * time.Millisecond,
		AuditLogPath:   auditPath,
	})

	// 1. Auto-allow
	resp := b.Approve(context.Background(), protocol.Request{
		Capability: "ssh",
		Operation:  "sign_commit",
	})
	if resp.Decision != protocol.DecisionAllow || resp.Channel != "policy" {
		t.Fatalf("expected policy allow, got %+v", resp)
	}

	// 2. Default deny
	resp = b.Approve(context.Background(), protocol.Request{
		Capability: "unknown",
		Operation:  "op",
	})
	if resp.Decision != protocol.DecisionDeny || resp.Channel != "policy" {
		t.Fatalf("expected policy deny, got %+v", resp)
	}

	// 3. Interactive approve
	resp = b.Approve(context.Background(), protocol.Request{
		Capability: "sudo",
		Operation:  "exec",
		Target:     "nh os switch",
	})
	if resp.Decision != protocol.DecisionAllow || resp.Channel != "mock" {
		t.Fatalf("expected mock allow, got %+v", resp)
	}

	// 4. Interactive deny
	ch.decision = protocol.DecisionDeny
	ch.reason = "human denied"
	resp = b.Approve(context.Background(), protocol.Request{
		Capability: "sudo",
		Operation:  "exec",
		Target:     "nh os switch",
	})
	if resp.Decision != protocol.DecisionDeny || resp.Channel != "mock" {
		t.Fatalf("expected mock deny, got %+v", resp)
	}

	// 5. Timeout fail-closed
	ch.noReply = true
	resp = b.Approve(context.Background(), protocol.Request{
		Capability: "sudo",
		Operation:  "exec",
		Target:     "nh os switch",
		TimeoutSec: 0,
	})
	if resp.Decision != protocol.DecisionDeny || resp.Channel != "timeout" {
		t.Fatalf("expected timeout deny, got %+v", resp)
	}

	// Verify audit log has 5 JSONL entries.
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 audit lines, got %d", len(lines))
	}
	var entry AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if entry.Response.Decision != protocol.DecisionAllow {
		t.Fatalf("unexpected first audit entry: %+v", entry)
	}
}

func TestBrokerUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vouchd.sock")
	eng := policy.NewEngine([]policy.Rule{
		{Name: "allow-test", Capability: "generic", Operation: "ping", Action: protocol.ActionAllow},
	})
	b := New(Options{Engine: eng})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- b.ServeUnix(ctx, sock)
	}()

	// Wait for socket to appear.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := protocol.NewClient(sock)
	resp, err := client.RequestApproval(ctx, protocol.Request{
		Capability: "generic",
		Operation:  "ping",
	})
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	if resp.Decision != protocol.DecisionAllow {
		t.Fatalf("expected allow, got %+v", resp)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeUnix: %v", err)
	}
}
