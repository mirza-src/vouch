package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mirza-src/vouch/internal/policy"
	"github.com/mirza-src/vouch/internal/protocol"
)

func doAuthedReq(t *testing.T, handler http.Handler, method, target, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func TestHTTPAuthAndHealth(t *testing.T) {
	b := New(Options{})
	h := b.HTTPHandler(HTTPOptions{Token: "secret-token"})

	// Missing auth -> 401
	if rr := doAuthedReq(t, h, http.MethodGet, "/api/v1/health", "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d, want 401", rr.Code)
	}
	// Wrong token -> 401
	if rr := doAuthedReq(t, h, http.MethodGet, "/api/v1/health", "wrong-token", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", rr.Code)
	}
	// Non-Bearer scheme -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Authorization", "Basic c2VjcmV0")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("non-bearer: got %d, want 401", rr.Code)
	}

	// Empty configured token -> fail closed 401
	hNoTok := b.HTTPHandler(HTTPOptions{Token: ""})
	if rr := doAuthedReq(t, hNoTok, http.MethodGet, "/api/v1/health", "anything", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("empty configured token: got %d, want 401", rr.Code)
	}

	// Valid token -> 200
	rr = doAuthedReq(t, h, http.MethodGet, "/api/v1/health", "secret-token", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid token: got %d, want 200", rr.Code)
	}
	var health map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health["status"] != "ok" {
		t.Fatalf("got status %q, want ok", health["status"])
	}
}

func TestHTTPCORS(t *testing.T) {
	b := New(Options{})
	h := b.HTTPHandler(HTTPOptions{
		Token:       "secret-token",
		CORSOrigins: []string{"http://localhost:*", "https://app.example.com"},
	})

	// Preflight OPTIONS without Authorization header should succeed with CORS headers.
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/pending", nil)
	req.Header.Set("Origin", "http://localhost:54321")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("preflight: got %d, want 204", rr.Code)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:54321" {
		t.Fatalf("Access-Control-Allow-Origin: got %q, want http://localhost:54321", got)
	}

	// Disallowed origin should not receive Access-Control-Allow-Origin.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req2.Header.Set("Origin", "https://evil.example.com")
	req2.Header.Set("Authorization", "Bearer secret-token")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("disallowed origin health: got %d, want 200", rr2.Code)
	}
	if got := rr2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty Access-Control-Allow-Origin for disallowed origin, got %q", got)
	}
}

func TestHTTPPendingAndDecide(t *testing.T) {
	eng := policy.NewEngine([]policy.Rule{
		{Name: "ask-sudo", Capability: "sudo", Operation: "exec", Action: protocol.ActionAsk},
	})
	b := New(Options{
		Engine:         eng,
		DefaultTimeout: 2 * time.Second,
	})
	h := b.HTTPHandler(HTTPOptions{Token: "tok"})

	// Initially empty list.
	rr := doAuthedReq(t, h, http.MethodGet, "/api/v1/pending", "tok", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("pending list: got %d, want 200", rr.Code)
	}
	if strings.TrimSpace(rr.Body.String()) != "[]" {
		t.Fatalf("expected empty JSON array [], got %s", rr.Body.String())
	}

	// Start a pending request in the background.
	respCh := make(chan protocol.Response, 1)
	go func() {
		respCh <- b.Approve(context.Background(), protocol.Request{
			ID:         "req-1",
			Capability: "sudo",
			Operation:  "exec",
			Target:     "nh os switch",
			Summary:    "Switch NixOS configuration",
			CallerPID:  4242,
			CallerCmd:  "vouch-sudo nh os switch",
			Metadata:   map[string]string{"env": "prod"},
		})
	}()

	// Wait for it to appear in /api/v1/pending.
	var pending []PendingRequest
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		rr = doAuthedReq(t, h, http.MethodGet, "/api/v1/pending", "tok", nil)
		if err := json.Unmarshal(rr.Body.Bytes(), &pending); err == nil && len(pending) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending request, got %d", len(pending))
	}
	p := pending[0]
	if p.ID != "req-1" || p.Capability != "sudo" || p.Operation != "exec" ||
		p.Target != "nh os switch" || p.Summary != "Switch NixOS configuration" ||
		p.CallerPID != 4242 || p.CallerCmd != "vouch-sudo nh os switch" ||
		p.Metadata["env"] != "prod" || p.CreatedAt.IsZero() || !p.ExpiresAt.After(p.CreatedAt) {
		t.Fatalf("unexpected pending request payload: %+v", p)
	}

	// Invalid decision -> 400.
	rr = doAuthedReq(t, h, http.MethodPost, "/api/v1/pending/req-1/decide", "tok", []byte(`{"decision":"maybe"}`))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid decision: got %d, want 400", rr.Code)
	}

	// Valid allow decision -> 200.
	rr = doAuthedReq(t, h, http.MethodPost, "/api/v1/pending/req-1/decide", "tok", []byte(`{"decision":"allow","reason":"approved in UI"}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("allow decide: got %d, want 200 (%s)", rr.Code, rr.Body.String())
	}

	resp := <-respCh
	if resp.Decision != protocol.DecisionAllow || resp.Reason != "approved in UI" || resp.Channel != "http_api" {
		t.Fatalf("unexpected broker response: %+v", resp)
	}

	// Second decide on same ID -> 404.
	rr = doAuthedReq(t, h, http.MethodPost, "/api/v1/pending/req-1/decide", "tok", []byte(`{"decision":"deny","reason":"too late"}`))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("duplicate decide: got %d, want 404", rr.Code)
	}

	// Test deny decision.
	go func() {
		respCh <- b.Approve(context.Background(), protocol.Request{
			ID:         "req-2",
			Capability: "sudo",
			Operation:  "exec",
			Target:     "systemctl restart foo",
		})
	}()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(b.Pending()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	rr = doAuthedReq(t, h, http.MethodPost, "/api/v1/pending/req-2/decide", "tok", []byte(`{"decision":"deny","reason":"denied in UI"}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("deny decide: got %d, want 200", rr.Code)
	}
	resp2 := <-respCh
	if resp2.Decision != protocol.DecisionDeny || resp2.Reason != "denied in UI" || resp2.Channel != "http_api" {
		t.Fatalf("unexpected deny response: %+v", resp2)
	}
}

func TestHTTPAuditEndpoint(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	eng := policy.NewEngine([]policy.Rule{
		{Name: "allow-op", Capability: "ssh", Operation: "sign_commit", Action: protocol.ActionAllow},
	})
	b := New(Options{
		Engine:       eng,
		AuditLogPath: auditPath,
	})
	h := b.HTTPHandler(HTTPOptions{Token: "tok"})

	// Before any entries, returns [].
	rr := doAuthedReq(t, h, http.MethodGet, "/api/v1/audit?limit=10", "tok", nil)
	if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "[]" {
		t.Fatalf("empty audit: got %d %s", rr.Code, rr.Body.String())
	}

	// Invalid limit -> 400.
	rr = doAuthedReq(t, h, http.MethodGet, "/api/v1/audit?limit=abc", "tok", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit: got %d, want 400", rr.Code)
	}

	// Write 3 decisions.
	b.Approve(context.Background(), protocol.Request{ID: "a1", Capability: "ssh", Operation: "sign_commit"})
	b.Approve(context.Background(), protocol.Request{ID: "a2", Capability: "ssh", Operation: "sign_commit"})
	b.Approve(context.Background(), protocol.Request{ID: "a3", Capability: "ssh", Operation: "sign_commit"})

	rr = doAuthedReq(t, h, http.MethodGet, "/api/v1/audit?limit=2", "tok", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("audit query: got %d", rr.Code)
	}
	var entries []AuditEntry
	if err := json.Unmarshal(rr.Body.Bytes(), &entries); err != nil {
		t.Fatalf("unmarshal audit: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Request.ID != "a3" || entries[1].Request.ID != "a2" {
		t.Fatalf("expected newest-first [a3, a2], got [%s, %s]", entries[0].Request.ID, entries[1].Request.ID)
	}
}

func TestHTTPSSEEvents(t *testing.T) {
	eng := policy.NewEngine([]policy.Rule{
		{Name: "ask-sudo", Capability: "sudo", Operation: "exec", Action: protocol.ActionAsk},
	})
	b := New(Options{
		Engine:         eng,
		DefaultTimeout: 2 * time.Second,
	})
	ts := httptest.NewServer(b.HTTPHandler(HTTPOptions{Token: "tok"}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status: got %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE content-type: got %q", ct)
	}

	type sseMsg struct {
		event string
		data  string
	}
	msgCh := make(chan sseMsg, 4)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		var curEvent string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				curEvent = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				msgCh <- sseMsg{
					event: curEvent,
					data:  strings.TrimPrefix(line, "data: "),
				}
				curEvent = ""
			}
		}
	}()

	// Trigger a pending request.
	approveDone := make(chan protocol.Response, 1)
	go func() {
		approveDone <- b.Approve(context.Background(), protocol.Request{
			ID:         "sse-1",
			Capability: "sudo",
			Operation:  "exec",
			Target:     "nixos-rebuild switch",
		})
	}()

	select {
	case msg := <-msgCh:
		if msg.event != "pending" {
			t.Fatalf("expected pending event, got %q", msg.event)
		}
		var p PendingRequest
		if err := json.Unmarshal([]byte(msg.data), &p); err != nil {
			t.Fatalf("unmarshal pending event: %v", err)
		}
		if p.ID != "sse-1" || p.Target != "nixos-rebuild switch" {
			t.Fatalf("unexpected pending event payload: %+v", p)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pending SSE event")
	}

	// Resolve it via HTTP API.
	decideReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/pending/sse-1/decide", bytes.NewBufferString(`{"decision":"allow","reason":"ok"}`))
	decideReq.Header.Set("Authorization", "Bearer tok")
	decideReq.Header.Set("Content-Type", "application/json")
	decideResp, err := http.DefaultClient.Do(decideReq)
	if err != nil {
		t.Fatalf("decide request: %v", err)
	}
	decideResp.Body.Close()
	if decideResp.StatusCode != http.StatusOK {
		t.Fatalf("decide status: got %d, want 200", decideResp.StatusCode)
	}

	select {
	case msg := <-msgCh:
		if msg.event != "resolved" {
			t.Fatalf("expected resolved event, got %q", msg.event)
		}
		var r ResolvedEvent
		if err := json.Unmarshal([]byte(msg.data), &r); err != nil {
			t.Fatalf("unmarshal resolved event: %v", err)
		}
		if r.ID != "sse-1" || r.Decision != protocol.DecisionAllow || r.Channel != "http_api" {
			t.Fatalf("unexpected resolved event payload: %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for resolved SSE event")
	}

	<-approveDone
}

func TestHTTPStaticWebDir(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>vouch-ui</html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "app.js"), []byte("console.log('vouch');"), 0o644); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	b := New(Options{})
	h := b.HTTPHandler(HTTPOptions{
		Token:  "tok",
		WebDir: webDir,
	})

	// Static files do not require bearer auth.
	rr := doAuthedReq(t, h, http.MethodGet, "/", "", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "vouch-ui") {
		t.Fatalf("GET /: got %d %q", rr.Code, rr.Body.String())
	}
	rr = doAuthedReq(t, h, http.MethodGet, "/app.js", "", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "vouch") {
		t.Fatalf("GET /app.js: got %d %q", rr.Code, rr.Body.String())
	}
	// API still requires bearer auth.
	rr = doAuthedReq(t, h, http.MethodGet, "/api/v1/health", "", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/health without auth: got %d, want 401", rr.Code)
	}
}
