package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mirza-src/vouch/internal/protocol"
)

// Approver requests human or policy approval from the vouchd broker.
type Approver interface {
	RequestApproval(ctx context.Context, req protocol.Request) (protocol.Response, error)
}

// CmdSpec describes a command to execute.
type CmdSpec struct {
	Name string
	Args []string
	Dir  string
	Env  []string // Additional KEY=VALUE entries overriding the inherited environment.
}

// CmdResult holds captured output and exit status of a command.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes external commands.
type Runner interface {
	Run(ctx context.Context, spec CmdSpec) (CmdResult, error)
}

// ExecRunner executes commands using os/exec.
type ExecRunner struct{}

// Run executes spec using os/exec.CommandContext.
func (ExecRunner) Run(ctx context.Context, spec CmdSpec) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := CmdResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}
	return res, nil
}

// Config configures the privileged toolset.
type Config struct {
	SSHAuthSock string
	SudoBin     string // Defaults to "sudo" (invoked with -n). If set to another binary (e.g. "vouch-sudo"), invoked directly.
}

// Definition describes an MCP tool and its JSON Schema input.
type Definition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// CallResult is the structured result of a tool invocation.
type CallResult struct {
	Text    string
	IsError bool
}

// Toolbox exposes structured privileged tools backed by an Approver and Runner.
type Toolbox struct {
	approver Approver
	runner   Runner
	cfg      Config
}

// NewToolbox constructs a Toolbox. If runner is nil, ExecRunner is used.
func NewToolbox(approver Approver, runner Runner, cfg Config) *Toolbox {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Toolbox{
		approver: approver,
		runner:   runner,
		cfg:      cfg,
	}
}

// Definitions returns the MCP tool definitions for all supported tools.
func (t *Toolbox) Definitions() []Definition {
	return []Definition{
		{
			Name:        "git_commit",
			Description: "Create a git commit in a repository after broker approval.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"description": "Path to the git repository.",
					},
					"message": map[string]any{
						"type":        "string",
						"description": "Commit message.",
					},
					"stage_all": map[string]any{
						"type":        "boolean",
						"description": "Stage all changes (git add -A) before committing.",
					},
				},
				"required":             []string{"repo", "message"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "git_push",
			Description: "Push commits to a git remote after broker approval.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"description": "Path to the git repository.",
					},
					"remote": map[string]any{
						"type":        "string",
						"description": "Remote name (default: origin).",
					},
					"branch": map[string]any{
						"type":        "string",
						"description": "Branch name to push (default: current branch HEAD).",
					},
				},
				"required":             []string{"repo"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "system_rebuild",
			Description: "Run nixos-rebuild (build, test, switch, or boot) after broker approval.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"build", "test", "switch", "boot"},
						"description": "nixos-rebuild action.",
					},
					"flake": map[string]any{
						"type":        "string",
						"description": "Optional flake URI (e.g. .#hostname).",
					},
				},
				"required":             []string{"action"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "service_restart",
			Description: "Restart a systemd service unit after broker approval.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"unit": map[string]any{
						"type":        "string",
						"description": "Systemd unit name (e.g. nginx.service).",
					},
					"user_scope": map[string]any{
						"type":        "boolean",
						"description": "Restart a user systemd unit (systemctl --user) instead of a system unit.",
					},
				},
				"required":             []string{"unit"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "request_approval",
			Description: "Request human-in-the-loop approval from the vouch broker for an arbitrary capability.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"capability": map[string]any{
						"type":        "string",
						"description": "Capability category (e.g. ssh, sudo, git, generic).",
					},
					"operation": map[string]any{
						"type":        "string",
						"description": "Operation name.",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "Target resource or command.",
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Human-readable description of the request.",
					},
				},
				"required":             []string{"capability", "operation", "target"},
				"additionalProperties": false,
			},
		},
	}
}

// Call dispatches a named tool with JSON-encoded arguments.
func (t *Toolbox) Call(ctx context.Context, name string, rawArgs json.RawMessage) (CallResult, error) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	switch name {
	case "git_commit":
		var args gitCommitArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return CallResult{Text: fmt.Sprintf("invalid arguments: %v", err), IsError: true}, nil
		}
		return t.gitCommit(ctx, args), nil
	case "git_push":
		var args gitPushArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return CallResult{Text: fmt.Sprintf("invalid arguments: %v", err), IsError: true}, nil
		}
		return t.gitPush(ctx, args), nil
	case "system_rebuild":
		var args systemRebuildArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return CallResult{Text: fmt.Sprintf("invalid arguments: %v", err), IsError: true}, nil
		}
		return t.systemRebuild(ctx, args), nil
	case "service_restart":
		var args serviceRestartArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return CallResult{Text: fmt.Sprintf("invalid arguments: %v", err), IsError: true}, nil
		}
		return t.serviceRestart(ctx, args), nil
	case "request_approval":
		var args requestApprovalArgs
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return CallResult{Text: fmt.Sprintf("invalid arguments: %v", err), IsError: true}, nil
		}
		return t.requestApproval(ctx, args), nil
	default:
		return CallResult{}, fmt.Errorf("unknown tool: %s", name)
	}
}

func (t *Toolbox) requireApproval(ctx context.Context, req protocol.Request) (protocol.Response, error) {
	if t.approver == nil {
		return protocol.Response{Decision: protocol.DecisionDeny, Reason: "no approver configured"}, errors.New("no approver configured")
	}
	resp, err := t.approver.RequestApproval(ctx, req)
	if err != nil {
		return protocol.Response{Decision: protocol.DecisionDeny, Reason: err.Error()}, err
	}
	if resp.Decision != protocol.DecisionAllow {
		reason := resp.Reason
		if reason == "" {
			reason = "request denied"
		}
		return resp, fmt.Errorf("denied: %s", reason)
	}
	return resp, nil
}

func (t *Toolbox) gitEnv() []string {
	if t.cfg.SSHAuthSock != "" {
		return []string{"SSH_AUTH_SOCK=" + t.cfg.SSHAuthSock}
	}
	return nil
}

func (t *Toolbox) sudoCommand(cmdName string, cmdArgs ...string) (string, []string) {
	sudoBin := strings.TrimSpace(t.cfg.SudoBin)
	if sudoBin == "" || filepath.Base(sudoBin) == "sudo" {
		if sudoBin == "" {
			sudoBin = "sudo"
		}
		args := append([]string{"-n", cmdName}, cmdArgs...)
		return sudoBin, args
	}
	args := append([]string{cmdName}, cmdArgs...)
	return sudoBin, args
}

func formatCmdOutput(res CmdResult, err error) CallResult {
	var parts []string
	if s := strings.TrimSpace(res.Stdout); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(res.Stderr); s != "" {
		parts = append(parts, s)
	}
	if err != nil {
		if len(parts) == 0 {
			return CallResult{Text: fmt.Sprintf("command failed: %v", err), IsError: true}
		}
		return CallResult{Text: fmt.Sprintf("command failed (%v):\n%s", err, strings.Join(parts, "\n")), IsError: true}
	}
	if len(parts) == 0 {
		return CallResult{Text: "ok"}
	}
	return CallResult{Text: strings.Join(parts, "\n")}
}

type gitCommitArgs struct {
	Repo     string `json:"repo"`
	Message  string `json:"message"`
	StageAll bool   `json:"stage_all"`
}

func (t *Toolbox) gitCommit(ctx context.Context, args gitCommitArgs) CallResult {
	repo := strings.TrimSpace(args.Repo)
	message := strings.TrimSpace(args.Message)
	if repo == "" {
		return CallResult{Text: "validation error: repo is required", IsError: true}
	}
	if message == "" {
		return CallResult{Text: "validation error: message is required", IsError: true}
	}

	req := protocol.Request{
		Capability: "git",
		Operation:  "commit",
		Target:     repo,
		Summary:    fmt.Sprintf("git commit in %s: %s", repo, message),
		Metadata: map[string]string{
			"message":   message,
			"stage_all": fmt.Sprintf("%t", args.StageAll),
		},
	}
	if _, err := t.requireApproval(ctx, req); err != nil {
		return CallResult{Text: fmt.Sprintf("approval %v", err), IsError: true}
	}

	env := t.gitEnv()
	if args.StageAll {
		res, err := t.runner.Run(ctx, CmdSpec{
			Name: "git",
			Args: []string{"-C", repo, "add", "-A"},
			Env:  env,
		})
		if err != nil {
			return formatCmdOutput(res, err)
		}
	}

	res, err := t.runner.Run(ctx, CmdSpec{
		Name: "git",
		Args: []string{"-C", repo, "commit", "-m", message},
		Env:  env,
	})
	return formatCmdOutput(res, err)
}

type gitPushArgs struct {
	Repo   string `json:"repo"`
	Remote string `json:"remote"`
	Branch string `json:"branch"`
}

func (t *Toolbox) gitPush(ctx context.Context, args gitPushArgs) CallResult {
	repo := strings.TrimSpace(args.Repo)
	remote := strings.TrimSpace(args.Remote)
	branch := strings.TrimSpace(args.Branch)
	if repo == "" {
		return CallResult{Text: "validation error: repo is required", IsError: true}
	}
	if remote == "" {
		remote = "origin"
	}
	if strings.HasPrefix(remote, "-") {
		return CallResult{Text: "validation error: invalid remote name", IsError: true}
	}
	if strings.HasPrefix(branch, "-") {
		return CallResult{Text: "validation error: invalid branch name", IsError: true}
	}

	targetBranch := branch
	if targetBranch == "" {
		targetBranch = "HEAD"
	}

	req := protocol.Request{
		Capability: "git",
		Operation:  "push",
		Target:     repo,
		Summary:    fmt.Sprintf("git push %s %s in %s", remote, targetBranch, repo),
		Metadata: map[string]string{
			"remote": remote,
			"branch": targetBranch,
		},
	}
	if _, err := t.requireApproval(ctx, req); err != nil {
		return CallResult{Text: fmt.Sprintf("approval %v", err), IsError: true}
	}

	res, err := t.runner.Run(ctx, CmdSpec{
		Name: "git",
		Args: []string{"-C", repo, "push", remote, targetBranch},
		Env:  t.gitEnv(),
	})
	return formatCmdOutput(res, err)
}

type systemRebuildArgs struct {
	Action string `json:"action"`
	Flake  string `json:"flake"`
}

var validRebuildActions = map[string]bool{
	"build":  true,
	"test":   true,
	"switch": true,
	"boot":   true,
}

func (t *Toolbox) systemRebuild(ctx context.Context, args systemRebuildArgs) CallResult {
	action := strings.TrimSpace(args.Action)
	flake := strings.TrimSpace(args.Flake)
	if !validRebuildActions[action] {
		return CallResult{Text: fmt.Sprintf("validation error: invalid action %q (must be build, test, switch, or boot)", action), IsError: true}
	}
	if strings.HasPrefix(flake, "-") {
		return CallResult{Text: "validation error: invalid flake reference", IsError: true}
	}

	req := protocol.Request{
		Capability: "sudo",
		Operation:  "rebuild_" + action,
		Target:     flake,
		Summary:    fmt.Sprintf("nixos-rebuild %s %s", action, flake),
	}
	if _, err := t.requireApproval(ctx, req); err != nil {
		return CallResult{Text: fmt.Sprintf("approval %v", err), IsError: true}
	}

	rebuildArgs := []string{action}
	if flake != "" {
		rebuildArgs = append(rebuildArgs, "--flake", flake)
	}

	var name string
	var cmdArgs []string
	if action == "build" {
		name = "nixos-rebuild"
		cmdArgs = rebuildArgs
	} else {
		name, cmdArgs = t.sudoCommand("nixos-rebuild", rebuildArgs...)
	}

	res, err := t.runner.Run(ctx, CmdSpec{
		Name: name,
		Args: cmdArgs,
	})
	return formatCmdOutput(res, err)
}

type serviceRestartArgs struct {
	Unit      string `json:"unit"`
	UserScope bool   `json:"user_scope"`
}

var validUnitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]*$`)

func (t *Toolbox) serviceRestart(ctx context.Context, args serviceRestartArgs) CallResult {
	unit := strings.TrimSpace(args.Unit)
	if unit == "" || !validUnitName.MatchString(unit) {
		return CallResult{Text: fmt.Sprintf("validation error: invalid systemd unit name %q", args.Unit), IsError: true}
	}

	req := protocol.Request{
		Capability: "sudo",
		Operation:  "service_restart",
		Target:     unit,
		Summary:    fmt.Sprintf("restart systemd unit %s (user_scope=%t)", unit, args.UserScope),
		Metadata: map[string]string{
			"user_scope": fmt.Sprintf("%t", args.UserScope),
		},
	}
	if _, err := t.requireApproval(ctx, req); err != nil {
		return CallResult{Text: fmt.Sprintf("approval %v", err), IsError: true}
	}

	var name string
	var cmdArgs []string
	if args.UserScope {
		name = "systemctl"
		cmdArgs = []string{"--user", "restart", unit}
	} else {
		name, cmdArgs = t.sudoCommand("systemctl", "restart", unit)
	}

	res, err := t.runner.Run(ctx, CmdSpec{
		Name: name,
		Args: cmdArgs,
	})
	return formatCmdOutput(res, err)
}

type requestApprovalArgs struct {
	Capability string `json:"capability"`
	Operation  string `json:"operation"`
	Target     string `json:"target"`
	Summary    string `json:"summary"`
}

func (t *Toolbox) requestApproval(ctx context.Context, args requestApprovalArgs) CallResult {
	capability := strings.TrimSpace(args.Capability)
	operation := strings.TrimSpace(args.Operation)
	target := strings.TrimSpace(args.Target)
	summary := strings.TrimSpace(args.Summary)
	if capability == "" || operation == "" || target == "" {
		return CallResult{Text: "validation error: capability, operation, and target are required", IsError: true}
	}

	if t.approver == nil {
		return CallResult{Text: `{"decision":"deny","reason":"no approver configured"}`, IsError: true}
	}

	resp, err := t.approver.RequestApproval(ctx, protocol.Request{
		Capability: capability,
		Operation:  operation,
		Target:     target,
		Summary:    summary,
	})
	if err != nil {
		resp = protocol.Response{
			Decision: protocol.DecisionDeny,
			Reason:   err.Error(),
		}
	}
	if resp.Decision != protocol.DecisionAllow {
		resp.Decision = protocol.DecisionDeny
	}

	b, _ := json.Marshal(resp)
	return CallResult{
		Text:    string(b),
		IsError: err != nil,
	}
}
