"""Hermes plugin for managing Vouch capability approvals via the vouchd HTTP API."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_API_URL = "http://127.0.0.1:8787"
DEFAULT_API_TOKEN_ENV = "VOUCH_API_TOKEN"
DEFAULT_TIMEOUT = 10.0

_DECISION_MAP = {
    "allow": "allow",
    "approve": "allow",
    "deny": "deny",
    "reject": "deny",
}

__all__ = [
    "DEFAULT_API_TOKEN_ENV",
    "DEFAULT_API_URL",
    "TOOL_SCHEMAS",
    "register",
    "vouch_audit",
    "vouch_decide",
    "vouch_list_pending",
]


def _resolve_api_url(api_url: str | None = None) -> str:
    raw = (api_url or os.environ.get("VOUCH_API_URL") or DEFAULT_API_URL).strip()
    return raw.rstrip("/")


def _resolve_api_token(
    api_token: str | None = None,
    api_token_env: str | None = None,
) -> str:
    if api_token is not None:
        return api_token.strip()
    env_name = (api_token_env or DEFAULT_API_TOKEN_ENV).strip()
    return os.environ.get(env_name, "").strip()


def _request_json(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    api_url: str | None = None,
    api_token: str | None = None,
    api_token_env: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    base_url = _resolve_api_url(api_url)
    url = f"{base_url}{path}"
    token = _resolve_api_token(api_token, api_token_env)

    headers = {"Accept": "application/json"}
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            payload = json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            if err_body:
                try:
                    parsed = json.loads(err_body)
                    if isinstance(parsed, dict):
                        detail = str(parsed.get("error") or parsed.get("message") or err_body)
                    else:
                        detail = err_body
                except ValueError:
                    detail = err_body
        except Exception:
            detail = exc.reason or ""
        finally:
            exc.close()
        message = f"vouchd HTTP {exc.code}" + (f": {detail}" if detail else "")
        return {"ok": False, "status": exc.code, "error": message}
    except urllib.error.URLError as exc:
        return {
            "ok": False,
            "error": f"vouchd unreachable at {base_url}: {exc.reason}",
        }
    except (TimeoutError, OSError) as exc:
        return {
            "ok": False,
            "error": f"vouchd unreachable at {base_url}: {exc}",
        }
    except ValueError as exc:
        return {
            "ok": False,
            "error": f"invalid JSON response from vouchd: {exc}",
        }

    if isinstance(payload, dict):
        result = {"ok": True}
        result.update(payload)
        return result
    return {"ok": True, "data": payload}


def vouch_list_pending(
    *,
    api_url: str | None = None,
    api_token: str | None = None,
    api_token_env: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """List pending approval requests from vouchd."""
    return _request_json(
        "GET",
        "/api/v1/pending",
        api_url=api_url,
        api_token=api_token,
        api_token_env=api_token_env,
        timeout=timeout,
    )


def vouch_decide(
    request_id: str,
    decision: str,
    reason: str = "",
    *,
    api_url: str | None = None,
    api_token: str | None = None,
    api_token_env: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Approve or deny a pending Vouch approval request."""
    req_id = str(request_id or "").strip()
    if not req_id:
        return {"ok": False, "error": "request_id is required"}

    normalized = _DECISION_MAP.get(str(decision or "").strip().lower())
    if normalized is None:
        return {
            "ok": False,
            "error": f"invalid decision '{decision}': expected allow, approve, deny, or reject",
        }

    encoded_id = urllib.parse.quote(req_id, safe="")
    payload: dict[str, Any] = {"decision": normalized}
    if reason:
        payload["reason"] = str(reason)

    return _request_json(
        "POST",
        f"/api/v1/pending/{encoded_id}/decide",
        body=payload,
        api_url=api_url,
        api_token=api_token,
        api_token_env=api_token_env,
        timeout=timeout,
    )


def vouch_audit(
    limit: int = 20,
    *,
    api_url: str | None = None,
    api_token: str | None = None,
    api_token_env: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Fetch recent audit log entries from vouchd."""
    try:
        parsed_limit = int(limit)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"invalid limit '{limit}': expected a positive integer"}
    if parsed_limit < 1:
        return {"ok": False, "error": "limit must be at least 1"}

    query = urllib.parse.urlencode({"limit": parsed_limit})
    return _request_json(
        "GET",
        f"/api/v1/audit?{query}",
        api_url=api_url,
        api_token=api_token,
        api_token_env=api_token_env,
        timeout=timeout,
    )


TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "vouch_list_pending": {
        "name": "vouch_list_pending",
        "description": "List pending human-in-the-loop approval requests waiting in vouchd.",
        "parameters": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    "vouch_decide": {
        "name": "vouch_decide",
        "description": "Approve or deny a pending Vouch approval request by ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "request_id": {
                    "type": "string",
                    "description": "ID of the pending approval request.",
                },
                "decision": {
                    "type": "string",
                    "enum": ["allow", "deny", "approve", "reject"],
                    "description": "Approval decision to record.",
                },
                "reason": {
                    "type": "string",
                    "description": "Optional human-readable reason for the decision.",
                    "default": "",
                },
            },
            "required": ["request_id", "decision"],
            "additionalProperties": False,
        },
    },
    "vouch_audit": {
        "name": "vouch_audit",
        "description": "Retrieve recent Vouch approval audit log entries.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of audit entries to return.",
                    "default": 20,
                    "minimum": 1,
                },
            },
            "additionalProperties": False,
        },
    },
}


def register(ctx: Any) -> None:
    """Register Vouch approval tools with a Hermes plugin context."""
    register_tool = getattr(ctx, "register_tool", None)
    if not callable(register_tool):
        return

    config = getattr(ctx, "config", None)
    api_url = config.get("api_url") if isinstance(config, dict) else None
    api_token_env = config.get("api_token_env") if isinstance(config, dict) else None

    def _list_pending_handler(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
        del args, kwargs
        return json.dumps(vouch_list_pending(api_url=api_url, api_token_env=api_token_env))

    def _decide_handler(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
        params = dict(args or {})
        params.update(kwargs)
        result = vouch_decide(
            request_id=str(params.get("request_id", "")),
            decision=str(params.get("decision", "")),
            reason=str(params.get("reason", "")),
            api_url=api_url,
            api_token_env=api_token_env,
        )
        return json.dumps(result)

    def _audit_handler(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
        params = dict(args or {})
        params.update(kwargs)
        result = vouch_audit(
            limit=params.get("limit", 20),
            api_url=api_url,
            api_token_env=api_token_env,
        )
        return json.dumps(result)

    handlers = {
        "vouch_list_pending": _list_pending_handler,
        "vouch_decide": _decide_handler,
        "vouch_audit": _audit_handler,
    }

    for name, schema in TOOL_SCHEMAS.items():
        register_tool(
            name=name,
            toolset="vouch",
            schema=schema,
            handler=handlers[name],
        )
