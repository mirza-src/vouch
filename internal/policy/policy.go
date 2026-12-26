package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mirza-src/vouch/internal/protocol"
	"gopkg.in/yaml.v3"
)

// Config is the top-level YAML configuration for vouchd.
type Config struct {
	SocketPath        string         `yaml:"socket_path"`
	AuditLog          string         `yaml:"audit_log"`
	DefaultTimeoutSec int            `yaml:"default_timeout_sec"`
	SSHProxy          SSHProxyConfig `yaml:"ssh_proxy"`
	Telegram          TelegramConfig `yaml:"telegram"`
	HTTPAPI           HTTPAPIConfig  `yaml:"http_api"`
	Rules             []Rule         `yaml:"rules"`
}

// HTTPAPIConfig configures the optional HTTP + SSE approval API.
type HTTPAPIConfig struct {
	Listen      string   `yaml:"listen"`
	TokenEnv    string   `yaml:"token_env"`
	WebDir      string   `yaml:"web_dir"`
	CORSOrigins []string `yaml:"cors_origins"`
}

// SSHProxyConfig configures the filtering SSH agent proxy.
type SSHProxyConfig struct {
	ListenSocket        string   `yaml:"listen_socket"`
	UpstreamSocket      string   `yaml:"upstream_socket"`
	AllowedFingerprints []string `yaml:"allowed_fingerprints"`
}

// TelegramConfig configures the Telegram Bot approval channel.
type TelegramConfig struct {
	BotTokenEnv    string  `yaml:"bot_token_env"`
	AllowedChatIDs []int64 `yaml:"allowed_chat_ids"`
}

// Rule is a single ordered policy rule.
type Rule struct {
	Name         string            `yaml:"name"`
	Capability   string            `yaml:"capability"`
	Operation    string            `yaml:"operation"`
	TargetExact  string            `yaml:"target_exact"`
	TargetPrefix string            `yaml:"target_prefix"`
	TargetGlob   string            `yaml:"target_glob"`
	Metadata     map[string]string `yaml:"metadata"`
	Action       protocol.Action   `yaml:"action"`
	Reason       string            `yaml:"reason"`
}

// LoadConfig reads and parses a YAML configuration file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig parses YAML bytes into a Config and applies defaults and path expansion.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	if cfg.DefaultTimeoutSec <= 0 {
		cfg.DefaultTimeoutSec = 120
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = protocol.DefaultSocketPath()
	} else {
		cfg.SocketPath = expandPath(cfg.SocketPath)
	}
	if cfg.AuditLog != "" {
		cfg.AuditLog = expandPath(cfg.AuditLog)
	}
	if cfg.SSHProxy.ListenSocket != "" {
		cfg.SSHProxy.ListenSocket = expandPath(cfg.SSHProxy.ListenSocket)
	}
	if cfg.SSHProxy.UpstreamSocket != "" {
		cfg.SSHProxy.UpstreamSocket = expandPath(cfg.SSHProxy.UpstreamSocket)
	}
	if cfg.HTTPAPI.WebDir != "" {
		cfg.HTTPAPI.WebDir = expandPath(cfg.HTTPAPI.WebDir)
	}
	for i, r := range cfg.Rules {
		switch r.Action {
		case protocol.ActionAllow, protocol.ActionAsk, protocol.ActionDeny:
		default:
			return nil, fmt.Errorf("rule %d (%q): invalid action %q", i, r.Name, r.Action)
		}
	}
	return &cfg, nil
}

func expandPath(p string) string {
	p = os.ExpandEnv(p)
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// Result is the outcome of evaluating a request against the policy engine.
type Result struct {
	Action   protocol.Action
	RuleName string
	Reason   string
}

// Engine evaluates approval requests against an ordered list of rules.
// If no rule matches, it fails closed with ActionDeny.
type Engine struct {
	rules []Rule
}

// NewEngine creates a policy engine from an ordered slice of rules.
func NewEngine(rules []Rule) *Engine {
	copied := make([]Rule, len(rules))
	copy(copied, rules)
	return &Engine{rules: copied}
}

// Evaluate returns the first matching rule's action, or ActionDeny if none match.
func (e *Engine) Evaluate(req protocol.Request) Result {
	for _, r := range e.rules {
		if matchesRule(r, req) {
			reason := r.Reason
			if reason == "" {
				if r.Name != "" {
					reason = fmt.Sprintf("matched rule %q", r.Name)
				} else {
					reason = "matched policy rule"
				}
			}
			return Result{
				Action:   r.Action,
				RuleName: r.Name,
				Reason:   reason,
			}
		}
	}
	return Result{
		Action: protocol.ActionDeny,
		Reason: "no matching policy rule (default deny)",
	}
}

func matchesRule(r Rule, req protocol.Request) bool {
	if r.Capability != "" && r.Capability != "*" && r.Capability != req.Capability {
		return false
	}
	if r.Operation != "" && r.Operation != "*" && r.Operation != req.Operation {
		return false
	}
	if r.TargetExact != "" && req.Target != r.TargetExact {
		return false
	}
	if r.TargetPrefix != "" && !strings.HasPrefix(req.Target, r.TargetPrefix) {
		return false
	}
	if r.TargetGlob != "" {
		if !matchGlob(r.TargetGlob, req.Target) {
			return false
		}
	}
	for k, v := range r.Metadata {
		if req.Metadata == nil {
			return false
		}
		if req.Metadata[k] != v {
			return false
		}
	}
	return true
}

// matchGlob matches s against pattern supporting '*' (any sequence including '/')
// and '?' (any single rune).
func matchGlob(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0

	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
