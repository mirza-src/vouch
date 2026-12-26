package policy

import (
	"testing"

	"github.com/mirza-src/vouch/internal/protocol"
)

func TestEngineEvaluate(t *testing.T) {
	rules := []Rule{
		{
			Name:       "deny-rm-rf",
			Capability: "sudo",
			Operation:  "exec",
			TargetGlob: "rm *",
			Action:     protocol.ActionDeny,
			Reason:     "rm is forbidden",
		},
		{
			Name:         "allow-nixos-test",
			Capability:   "sudo",
			Operation:    "exec",
			TargetPrefix: "nixos-rebuild test",
			Action:       protocol.ActionAllow,
		},
		{
			Name:        "ask-nh-switch",
			Capability:  "sudo",
			Operation:   "exec",
			TargetExact: "nh os switch",
			Action:      protocol.ActionAsk,
		},
		{
			Name:       "allow-git-sign",
			Capability: "ssh",
			Operation:  "sign_commit",
			Metadata:   map[string]string{"sshsig_namespace": "git"},
			Action:     protocol.ActionAllow,
		},
		{
			Name:       "ask-ssh-auth",
			Capability: "ssh",
			Operation:  "ssh_auth",
			Action:     protocol.ActionAsk,
		},
	}

	eng := NewEngine(rules)

	tests := []struct {
		name       string
		req        protocol.Request
		wantAction protocol.Action
		wantRule   string
	}{
		{
			name: "glob match deny",
			req: protocol.Request{
				Capability: "sudo",
				Operation:  "exec",
				Target:     "rm -rf /",
			},
			wantAction: protocol.ActionDeny,
			wantRule:   "deny-rm-rf",
		},
		{
			name: "prefix match allow",
			req: protocol.Request{
				Capability: "sudo",
				Operation:  "exec",
				Target:     "nixos-rebuild test --flake .",
			},
			wantAction: protocol.ActionAllow,
			wantRule:   "allow-nixos-test",
		},
		{
			name: "exact match ask",
			req: protocol.Request{
				Capability: "sudo",
				Operation:  "exec",
				Target:     "nh os switch",
			},
			wantAction: protocol.ActionAsk,
			wantRule:   "ask-nh-switch",
		},
		{
			name: "exact mismatch falls through to default deny",
			req: protocol.Request{
				Capability: "sudo",
				Operation:  "exec",
				Target:     "nh os switch --update",
			},
			wantAction: protocol.ActionDeny,
			wantRule:   "",
		},
		{
			name: "metadata match allow",
			req: protocol.Request{
				Capability: "ssh",
				Operation:  "sign_commit",
				Metadata:   map[string]string{"sshsig_namespace": "git", "extra": "ok"},
			},
			wantAction: protocol.ActionAllow,
			wantRule:   "allow-git-sign",
		},
		{
			name: "metadata mismatch default deny",
			req: protocol.Request{
				Capability: "ssh",
				Operation:  "sign_commit",
				Metadata:   map[string]string{"sshsig_namespace": "file"},
			},
			wantAction: protocol.ActionDeny,
			wantRule:   "",
		},
		{
			name: "unmatched capability default deny",
			req: protocol.Request{
				Capability: "unknown",
				Operation:  "op",
				Target:     "target",
			},
			wantAction: protocol.ActionDeny,
			wantRule:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.Evaluate(tc.req)
			if res.Action != tc.wantAction {
				t.Fatalf("got action %q, want %q (reason: %s)", res.Action, tc.wantAction, res.Reason)
			}
			if res.RuleName != tc.wantRule {
				t.Fatalf("got rule %q, want %q", res.RuleName, tc.wantRule)
			}
		})
	}
}

func TestRulePrecedence(t *testing.T) {
	eng := NewEngine([]Rule{
		{
			Name:         "deny-first",
			Capability:   "sudo",
			Operation:    "exec",
			TargetPrefix: "nixos-rebuild",
			Action:       protocol.ActionDeny,
		},
		{
			Name:         "allow-second",
			Capability:   "sudo",
			Operation:    "exec",
			TargetPrefix: "nixos-rebuild test",
			Action:       protocol.ActionAllow,
		},
	})

	res := eng.Evaluate(protocol.Request{
		Capability: "sudo",
		Operation:  "exec",
		Target:     "nixos-rebuild test",
	})
	if res.Action != protocol.ActionDeny || res.RuleName != "deny-first" {
		t.Fatalf("expected first matching rule to win, got %+v", res)
	}
}

func TestParseConfigValidation(t *testing.T) {
	_, err := ParseConfig([]byte(`
rules:
  - name: bad
    action: maybe
`))
	if err == nil {
		t.Fatal("expected error for invalid action")
	}

	cfg, err := ParseConfig([]byte(`
default_timeout_sec: 45
rules:
  - name: ok
    capability: ssh
    operation: ssh_auth
    action: ask
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DefaultTimeoutSec != 45 {
		t.Fatalf("got timeout %d, want 45", cfg.DefaultTimeoutSec)
	}

	t.Setenv("VOUCH_WEB_ROOT", "/srv/vouch")
	httpCfg, err := ParseConfig([]byte(`
http_api:
  listen: "127.0.0.1:8745"
  token_env: "VOUCH_API_TOKEN"
  web_dir: "$VOUCH_WEB_ROOT/web"
  cors_origins:
    - "http://localhost:*"
`))
	if err != nil {
		t.Fatalf("unexpected error parsing http_api: %v", err)
	}
	if httpCfg.HTTPAPI.Listen != "127.0.0.1:8745" {
		t.Fatalf("got listen %q, want 127.0.0.1:8745", httpCfg.HTTPAPI.Listen)
	}
	if httpCfg.HTTPAPI.TokenEnv != "VOUCH_API_TOKEN" {
		t.Fatalf("got token_env %q, want VOUCH_API_TOKEN", httpCfg.HTTPAPI.TokenEnv)
	}
	if httpCfg.HTTPAPI.WebDir != "/srv/vouch/web" {
		t.Fatalf("got web_dir %q, want /srv/vouch/web", httpCfg.HTTPAPI.WebDir)
	}
	if len(httpCfg.HTTPAPI.CORSOrigins) != 1 || httpCfg.HTTPAPI.CORSOrigins[0] != "http://localhost:*" {
		t.Fatalf("unexpected cors_origins: %+v", httpCfg.HTTPAPI.CORSOrigins)
	}
}
