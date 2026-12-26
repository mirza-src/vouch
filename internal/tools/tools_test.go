package tools

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mirza-src/vouch/internal/protocol"
)

// Compile-time check that *protocol.Client satisfies Approver.
var _ Approver = (*protocol.Client)(nil)

type mockApprover struct {
	resp protocol.Response
	err  error
	reqs []protocol.Request
}

func (m *mockApprover) RequestApproval(_ context.Context, req protocol.Request) (protocol.Response, error) {
	m.reqs = append(m.reqs, req)
	return m.resp, m.err
}

type mockRunner struct {
	res   CmdResult
	err   error
	calls []CmdSpec
}

func (m *mockRunner) Run(_ context.Context, spec CmdSpec) (CmdResult, error) {
	m.calls = append(m.calls, spec)
	return m.res, m.err
}

func TestGitCommitAllow(t *testing.T) {
	app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
	run := &mockRunner{res: CmdResult{Stdout: "[main abc1234] feat: test"}}
	tb := NewToolbox(app, run, Config{SSHAuthSock: "/tmp/vouch-ssh.sock"})

	res, err := tb.Call(context.Background(), "git_commit", json.RawMessage(`{"repo":"/repo","message":"feat: test","stage_all":true}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Text)
	}

	if len(app.reqs) != 1 {
		t.Fatalf("expected 1 approval request, got %d", len(app.reqs))
	}
	if app.reqs[0].Capability != "git" || app.reqs[0].Operation != "commit" || app.reqs[0].Target != "/repo" {
		t.Fatalf("unexpected approval request: %+v", app.reqs[0])
	}

	if len(run.calls) != 2 {
		t.Fatalf("expected 2 commands (add + commit), got %d", len(run.calls))
	}
	wantAdd := CmdSpec{
		Name: "git",
		Args: []string{"-C", "/repo", "add", "-A"},
		Env:  []string{"SSH_AUTH_SOCK=/tmp/vouch-ssh.sock"},
	}
	wantCommit := CmdSpec{
		Name: "git",
		Args: []string{"-C", "/repo", "commit", "-m", "feat: test"},
		Env:  []string{"SSH_AUTH_SOCK=/tmp/vouch-ssh.sock"},
	}
	if !reflect.DeepEqual(run.calls[0], wantAdd) {
		t.Fatalf("add cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], wantAdd)
	}
	if !reflect.DeepEqual(run.calls[1], wantCommit) {
		t.Fatalf("commit cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[1], wantCommit)
	}
}

func TestGitCommitDenyAndErrors(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionDeny, Reason: "user rejected"}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, err := tb.Call(context.Background(), "git_commit", json.RawMessage(`{"repo":"/repo","message":"wip"}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.IsError || !strings.Contains(res.Text, "user rejected") {
			t.Fatalf("expected denial error, got: %+v", res)
		}
		if len(run.calls) != 0 {
			t.Fatalf("expected 0 commands on deny, got %d", len(run.calls))
		}
	})

	t.Run("approver error fails closed", func(t *testing.T) {
		app := &mockApprover{err: errors.New("broker down")}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "git_commit", json.RawMessage(`{"repo":"/repo","message":"wip"}`))
		if !res.IsError {
			t.Fatalf("expected error on approver failure")
		}
		if len(run.calls) != 0 {
			t.Fatalf("expected 0 commands on approver error")
		}
	})

	t.Run("validation error", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "git_commit", json.RawMessage(`{"repo":"/repo","message":""}`))
		if !res.IsError || !strings.Contains(res.Text, "validation error") {
			t.Fatalf("expected validation error, got: %+v", res)
		}
		if len(app.reqs) != 0 || len(run.calls) != 0 {
			t.Fatalf("expected no approval or command on validation error")
		}
	})
}

func TestGitPush(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{res: CmdResult{Stdout: "Everything up-to-date"}}
		tb := NewToolbox(app, run, Config{SSHAuthSock: "/tmp/sock"})

		res, err := tb.Call(context.Background(), "git_push", json.RawMessage(`{"repo":"/repo"}`))
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: err=%v res=%+v", err, res)
		}
		if app.reqs[0].Capability != "git" || app.reqs[0].Operation != "push" || app.reqs[0].Target != "/repo" {
			t.Fatalf("unexpected approval req: %+v", app.reqs[0])
		}
		want := CmdSpec{
			Name: "git",
			Args: []string{"-C", "/repo", "push", "origin", "HEAD"},
			Env:  []string{"SSH_AUTH_SOCK=/tmp/sock"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("reject flag injection", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "git_push", json.RawMessage(`{"repo":"/repo","remote":"--exec=evil"}`))
		if !res.IsError || !strings.Contains(res.Text, "validation error") {
			t.Fatalf("expected validation error, got %+v", res)
		}
		if len(app.reqs) != 0 || len(run.calls) != 0 {
			t.Fatalf("expected no calls")
		}
	})
}

func TestSystemRebuild(t *testing.T) {
	t.Run("build without sudo", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{res: CmdResult{Stdout: "built"}}
		tb := NewToolbox(app, run, Config{})

		res, err := tb.Call(context.Background(), "system_rebuild", json.RawMessage(`{"action":"build","flake":".#host"}`))
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: err=%v res=%+v", err, res)
		}
		if app.reqs[0].Capability != "sudo" || app.reqs[0].Operation != "rebuild_build" || app.reqs[0].Target != ".#host" {
			t.Fatalf("unexpected approval req: %+v", app.reqs[0])
		}
		want := CmdSpec{
			Name: "nixos-rebuild",
			Args: []string{"build", "--flake", ".#host"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("switch with default sudo", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "system_rebuild", json.RawMessage(`{"action":"switch","flake":".#host"}`))
		if res.IsError {
			t.Fatalf("unexpected error: %+v", res)
		}
		want := CmdSpec{
			Name: "sudo",
			Args: []string{"-n", "nixos-rebuild", "switch", "--flake", ".#host"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("test with vouch-sudo", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{SudoBin: "vouch-sudo"})

		res, _ := tb.Call(context.Background(), "system_rebuild", json.RawMessage(`{"action":"test"}`))
		if res.IsError {
			t.Fatalf("unexpected error: %+v", res)
		}
		want := CmdSpec{
			Name: "vouch-sudo",
			Args: []string{"nixos-rebuild", "test"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("invalid action", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "system_rebuild", json.RawMessage(`{"action":"destroy"}`))
		if !res.IsError || !strings.Contains(res.Text, "validation error") {
			t.Fatalf("expected validation error, got %+v", res)
		}
		if len(app.reqs) != 0 || len(run.calls) != 0 {
			t.Fatalf("expected no calls")
		}
	})
}

func TestServiceRestart(t *testing.T) {
	t.Run("user scope", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		res, _ := tb.Call(context.Background(), "service_restart", json.RawMessage(`{"unit":"vouchd.service","user_scope":true}`))
		if res.IsError {
			t.Fatalf("unexpected error: %+v", res)
		}
		if app.reqs[0].Capability != "sudo" || app.reqs[0].Operation != "service_restart" || app.reqs[0].Target != "vouchd.service" {
			t.Fatalf("unexpected approval req: %+v", app.reqs[0])
		}
		want := CmdSpec{
			Name: "systemctl",
			Args: []string{"--user", "restart", "vouchd.service"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("system scope with vouch-sudo", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{SudoBin: "vouch-sudo"})

		res, _ := tb.Call(context.Background(), "service_restart", json.RawMessage(`{"unit":"nginx.service"}`))
		if res.IsError {
			t.Fatalf("unexpected error: %+v", res)
		}
		want := CmdSpec{
			Name: "vouch-sudo",
			Args: []string{"systemctl", "restart", "nginx.service"},
		}
		if !reflect.DeepEqual(run.calls[0], want) {
			t.Fatalf("cmd mismatch:\ngot:  %+v\nwant: %+v", run.calls[0], want)
		}
	})

	t.Run("invalid unit names", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{Decision: protocol.DecisionAllow}}
		run := &mockRunner{}
		tb := NewToolbox(app, run, Config{})

		for _, bad := range []string{"", "-f", "nginx;rm -rf /", "foo/bar", "a b"} {
			args, _ := json.Marshal(map[string]any{"unit": bad})
			res, _ := tb.Call(context.Background(), "service_restart", args)
			if !res.IsError || !strings.Contains(res.Text, "validation error") {
				t.Fatalf("expected validation error for %q, got %+v", bad, res)
			}
		}
		if len(app.reqs) != 0 || len(run.calls) != 0 {
			t.Fatalf("expected no calls for invalid units")
		}
	})
}

func TestRequestApproval(t *testing.T) {
	t.Run("allow", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{ID: "req-1", Decision: protocol.DecisionAllow, Reason: "approved", Channel: "telegram"}}
		tb := NewToolbox(app, &mockRunner{}, Config{})

		res, err := tb.Call(context.Background(), "request_approval", json.RawMessage(`{"capability":"generic","operation":"deploy","target":"prod","summary":"deploy v1"}`))
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: err=%v res=%+v", err, res)
		}
		var out protocol.Response
		if err := json.Unmarshal([]byte(res.Text), &out); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if out.Decision != protocol.DecisionAllow || out.Reason != "approved" {
			t.Fatalf("unexpected response: %+v", out)
		}
	})

	t.Run("deny", func(t *testing.T) {
		app := &mockApprover{resp: protocol.Response{ID: "req-2", Decision: protocol.DecisionDeny, Reason: "policy deny"}}
		tb := NewToolbox(app, &mockRunner{}, Config{})

		res, err := tb.Call(context.Background(), "request_approval", json.RawMessage(`{"capability":"generic","operation":"deploy","target":"prod"}`))
		if err != nil || res.IsError {
			t.Fatalf("unexpected error: err=%v res=%+v", err, res)
		}
		var out protocol.Response
		if err := json.Unmarshal([]byte(res.Text), &out); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if out.Decision != protocol.DecisionDeny || out.Reason != "policy deny" {
			t.Fatalf("unexpected response: %+v", out)
		}
	})

	t.Run("approver error fails closed", func(t *testing.T) {
		app := &mockApprover{err: errors.New("socket closed")}
		tb := NewToolbox(app, &mockRunner{}, Config{})

		res, _ := tb.Call(context.Background(), "request_approval", json.RawMessage(`{"capability":"generic","operation":"deploy","target":"prod"}`))
		if !res.IsError {
			t.Fatalf("expected IsError=true on approver error")
		}
		var out protocol.Response
		if err := json.Unmarshal([]byte(res.Text), &out); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if out.Decision != protocol.DecisionDeny {
			t.Fatalf("expected DecisionDeny, got %+v", out)
		}
	})
}

func TestUnknownTool(t *testing.T) {
	tb := NewToolbox(&mockApprover{}, &mockRunner{}, Config{})
	if _, err := tb.Call(context.Background(), "nope", nil); err == nil {
		t.Fatalf("expected error for unknown tool")
	}
}
