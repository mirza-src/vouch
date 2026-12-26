package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mirza-src/vouch/internal/protocol"
	"github.com/mirza-src/vouch/internal/tools"
)

type stubApprover struct {
	fn func(req protocol.Request) (protocol.Response, error)
}

func (s stubApprover) RequestApproval(_ context.Context, req protocol.Request) (protocol.Response, error) {
	return s.fn(req)
}

type stubRunner struct {
	calls []tools.CmdSpec
}

func (s *stubRunner) Run(_ context.Context, spec tools.CmdSpec) (tools.CmdResult, error) {
	s.calls = append(s.calls, spec)
	return tools.CmdResult{Stdout: "ok-output"}, nil
}

func TestServerLifecycleAndToolCalls(t *testing.T) {
	approver := stubApprover{
		fn: func(req protocol.Request) (protocol.Response, error) {
			if req.Target == "/allowed" {
				return protocol.Response{Decision: protocol.DecisionAllow}, nil
			}
			return protocol.Response{Decision: protocol.DecisionDeny, Reason: "blocked by policy"}, nil
		},
	}
	runner := &stubRunner{}
	tb := tools.NewToolbox(approver, runner, tools.Config{})
	srv := NewServer(tb, ServerInfo{Name: "vouch-mcp", Version: "test"}, nil)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"git_commit","arguments":{"repo":"/allowed","message":"feat: init"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"git_commit","arguments":{"repo":"/denied","message":"feat: nope"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"unknown/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (notification produces none), got %d:\n%s", len(lines), out.String())
	}

	// 1: initialize
	var initResp struct {
		ID     int `json:"id"`
		Result struct {
			ProtocolVersion string     `json:"protocolVersion"`
			ServerInfo      ServerInfo `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("decode initialize: %v", err)
	}
	if initResp.ID != 1 || initResp.Result.ProtocolVersion != protocolVersion || initResp.Result.ServerInfo.Name != "vouch-mcp" {
		t.Fatalf("unexpected initialize response: %+v", initResp)
	}

	// 2: ping
	var pingResp struct {
		ID     int            `json:"id"`
		Result map[string]any `json:"result"`
		Error  *rpcError      `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &pingResp); err != nil {
		t.Fatalf("decode ping: %v", err)
	}
	if pingResp.ID != 2 || pingResp.Error != nil {
		t.Fatalf("unexpected ping response: %+v", pingResp)
	}

	// 3: tools/list
	var listResp struct {
		ID     int `json:"id"`
		Result struct {
			Tools []tools.Definition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if listResp.ID != 3 || len(listResp.Result.Tools) != 5 {
		t.Fatalf("expected 5 tools, got %d", len(listResp.Result.Tools))
	}

	// 4: tools/call allow
	var allowResp struct {
		ID     int            `json:"id"`
		Result toolCallResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &allowResp); err != nil {
		t.Fatalf("decode allow call: %v", err)
	}
	if allowResp.ID != 4 || allowResp.Result.IsError || len(allowResp.Result.Content) != 1 || allowResp.Result.Content[0].Text != "ok-output" {
		t.Fatalf("unexpected allow response: %+v", allowResp)
	}

	// 5: tools/call deny
	var denyResp struct {
		ID     int            `json:"id"`
		Result toolCallResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &denyResp); err != nil {
		t.Fatalf("decode deny call: %v", err)
	}
	if denyResp.ID != 5 || !denyResp.Result.IsError || !strings.Contains(denyResp.Result.Content[0].Text, "blocked by policy") {
		t.Fatalf("unexpected deny response: %+v", denyResp)
	}

	// Only the allowed call should have executed a command.
	if len(runner.calls) != 1 {
		t.Fatalf("expected 1 executed command, got %d", len(runner.calls))
	}

	// 6: unknown method
	var errResp struct {
		ID    int       `json:"id"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[5]), &errResp); err != nil {
		t.Fatalf("decode error resp: %v", err)
	}
	if errResp.ID != 6 || errResp.Error == nil || errResp.Error.Code != errCodeMethodNotFound {
		t.Fatalf("unexpected unknown method response: %+v", errResp)
	}
}
