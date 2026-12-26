package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Decision is the outcome of an approval request.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
)

// Action is the policy verdict before human interaction.
type Action string

const (
	ActionAllow Action = "allow"
	ActionAsk   Action = "ask"
	ActionDeny  Action = "deny"
)

// Request represents a capability approval request sent to vouchd.
type Request struct {
	ID         string            `json:"id,omitempty"`
	Capability string            `json:"capability"` // e.g. "ssh", "sudo", "git", "generic"
	Operation  string            `json:"operation"`  // e.g. "sign_commit", "ssh_auth", "exec", "push", "rebuild"
	Target     string            `json:"target"`     // e.g. key fingerprint, command, repo path
	Summary    string            `json:"summary"`    // human-readable description
	CallerPID  int               `json:"caller_pid,omitempty"`
	CallerCmd  string            `json:"caller_cmd,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
}

// Response is returned by vouchd once a request is decided.
type Response struct {
	ID       string   `json:"id"`
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason,omitempty"`
	Channel  string   `json:"channel,omitempty"` // "policy", "telegram", "timeout", etc.
}

// DefaultSocketPath returns the default Unix socket path for vouchd.
func DefaultSocketPath() string {
	if v := os.Getenv("VOUCH_SOCKET"); v != "" {
		return v
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "vouch", "vouchd.sock")
	}
	return "/tmp/vouchd.sock"
}

// Client talks to vouchd over a Unix domain socket.
type Client struct {
	SocketPath string
	HTTPClient *http.Client
}

// NewClient creates a new Unix-socket client for vouchd.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		SocketPath: socketPath,
		HTTPClient: &http.Client{
			Transport: transport,
			Timeout:   5 * time.Minute,
		},
	}
}

// RequestApproval submits a request to vouchd and blocks until a decision is made.
// It fails closed (returns DecisionDeny) on any transport or decode error.
func (c *Client) RequestApproval(ctx context.Context, req Request) (Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return Response{Decision: DecisionDeny, Reason: "marshal error"}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://vouchd/v1/approve", bytes.NewReader(body))
	if err != nil {
		return Response{Decision: DecisionDeny, Reason: "request build error"}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return Response{Decision: DecisionDeny, Reason: "broker unreachable"}, err
	}
	defer resp.Body.Close()

	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Response{Decision: DecisionDeny, Reason: "invalid broker response"}, err
	}
	if resp.StatusCode >= 400 && out.Decision == "" {
		out.Decision = DecisionDeny
		if out.Reason == "" {
			out.Reason = fmt.Sprintf("broker returned HTTP %d", resp.StatusCode)
		}
	}
	if out.Decision != DecisionAllow {
		out.Decision = DecisionDeny
	}
	return out, nil
}
