# vouch

A general-purpose, human-in-the-loop capability approval broker and Model Context Protocol (MCP) server for local agents, scripts, and services.

## Components

- **`vouchd`** (`cmd/vouchd`): Core approval broker daemon with deterministic ordered YAML policy (`allow`, `ask`, `deny`, fail-closed by default), Unix socket API (`POST /v1/approve`), JSONL audit log, filtering `SSH_AUTH_SOCK` proxy (for Bitwarden or any upstream SSH agent), and pluggable approval channels (starting with Telegram inline buttons).
- **`vouch-mcp`** (`cmd/vouch-mcp`): Stdio JSON-RPC 2.0 MCP server exposing structured privileged tools (`git_commit`, `git_push`, `system_rebuild`, `service_restart`, `request_approval`) backed by `vouchd`.
- **`vouch-sudo`** (`cmd/vouch-sudo`): Scoped `NOPASSWD` command execution gate that checks `vouchd` before `exec`ing a command.
- **`vouch`** (`cmd/vouch`): Generic CLI (`vouch ask ...`) for requesting human approval from any script or workflow.

## Quick Start

```bash
go test -race ./...
go build ./...
```

Copy `config.example.yaml` to `~/.config/vouch/config.yaml`, set `VOUCH_TELEGRAM_BOT_TOKEN`, and start `vouchd`:

```bash
./vouchd -config ~/.config/vouch/config.yaml
```

Wire `vouch-mcp` into any MCP-compatible agent:

```yaml
mcp_servers:
  vouch:
    command: vouch-mcp
    args: []
```
