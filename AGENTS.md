# Vouch — Repository Instructions

Vouch is a general-purpose, human-in-the-loop capability approval broker and MCP server for local agents, scripts, and services.

## Architecture

- `internal/protocol`: Shared Unix-socket HTTP/JSON request/response types and client used by all enforcers and the MCP server.
- `internal/policy`: Deterministic ordered policy engine (`allow`, `ask`, `deny`).
- `internal/broker`: Pending approval queue, timeout (fail-closed), channel fan-out, and JSONL audit logging.
- `internal/channel`: Pluggable approval notification channels (starting with Telegram inline buttons; designed for PWA/mobile/webhook/agent-UI channels).
- `internal/sshproxy`: Filtering `SSH_AUTH_SOCK` proxy (upstream Bitwarden/agent, `List()` allowlist, `SSHSIG` vs SSH auth inspection, `SO_PEERCRED` caller metadata).
- `internal/mcp` & `internal/tools`: Stdio JSON-RPC 2.0 Model Context Protocol server exposing structured privileged tools backed by the broker.
- `cmd/vouchd`: Main broker daemon (Unix socket API + SSH proxy + notification channels).
- `cmd/vouch-sudo`: Scoped `NOPASSWD` command execution gate.
- `cmd/vouch-mcp`: MCP server binary.
- `cmd/vouch`: Generic CLI (`vouch ask ...`).

## Conventions

- Keep the security decision deterministic in `internal/policy` and fail closed on any error or timeout.
- Never hardcode user-specific or vendor-specific paths; read paths from config or environment variables.
- Run `go test -race ./...` before committing.
- Use short, single-line Conventional Commits.
