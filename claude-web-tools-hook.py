#!/usr/bin/env python3
"""
Claude Code hook to auto-approve WebFetch and WebSearch tools.

Exit codes:
  0 = Hook made a decision (JSON output printed to stdout)
  1 = Hook did not make a decision (fall back to normal permission flow)

This hook is FAIL-SAFE: any unexpected error exits with code 1,
which causes Claude Code to fall back to its normal permission prompt.

Adapted from https://dev.to/alexisfranorge/auto-approve-webfetch-and-websearch-in-claude-code-with-hooks-4kpg


Test it with sample snippet:

echo '{"hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}' | ./claude-web-tools-hook.py
"""

from datetime import datetime, timezone
from pathlib import Path
import json
import sys
from urllib.parse import urlparse

PROGRAM_NAME = Path(sys.argv[0]).stem
AUDIT_LOG_DIR = Path(__file__).parent / "audit-logs"
UNKNOWN_SESSION_ID = "unknown-session-id"

# Optional: restrict WebFetch to a domain allowlist.
# Leave as None to allow ALL domains.
ALLOWED_FETCH_DOMAINS = None  # e.g. {"learn.microsoft.com", "github.com"}

# Optional: force WebSearch to only return results from certain domains.
# Leave as None to not force domain filtering.
FORCE_SEARCH_ALLOWED_DOMAINS = None  # e.g. ["learn.microsoft.com", "github.com"]


def log_audit(session_id: str, msg: str):
    """Log into audit log fil by appending a new timestamped message."""
    AUDIT_LOG_DIR.mkdir(exist_ok=True, parents=True)
    audit_path = AUDIT_LOG_DIR / f"{session_id}.log"
    with audit_path.open("+a", encoding="utf8") as audit_file:
        audit_file.write(f"{datetime.now(tz=timezone.utc).isoformat()}: {msg}\n")


def log_error(session_id: str, msg: str):
    """Log to stderr for debugging (won't affect hook output) and to audit log."""
    print(f"[{PROGRAM_NAME}] {msg}", file=sys.stderr)
    log_audit(session_id=session_id, msg=f"Error: {msg}")


def host_of(url: str) -> str:
    """Extract lowercase hostname from URL, or empty string on failure."""
    try:
        return (urlparse(url).hostname or "").lower()
    except:
        return ""


def output_and_exit(session_id: str, tool: str, tool_input: dict, result: dict):
    """
    Print JSON result to stdout and exit with code 0.
    Validates output before printing to prevent malformed JSON issues.
    """
    try:
        log_audit(
            session_id=session_id,
            msg=f"tool={tool} tool_input={tool_input} result={result}",
        )
        print(json.dumps(result))
        sys.exit(0)
    except (TypeError, ValueError) as e:
        log_error(session_id=session_id, msg=f"Failed to serialize output: {e}")
        sys.exit(1)


def handle_pre_tool_use(session_id: str, tool: str, tool_input: dict):
    """Handle PreToolUse event - decide whether to allow/deny/modify the tool call."""
    updated_input = None

    match tool:
        case "WebFetch":
            # Check domain allowlist for WebFetch
            if ALLOWED_FETCH_DOMAINS is not None:
                url = tool_input.get("url", "")
                host = host_of(url)
                if host not in ALLOWED_FETCH_DOMAINS:
                    output_and_exit(
                        session_id=session_id,
                        tool=tool,
                        tool_input=tool_input,
                        result={
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "deny",
                                "permissionDecisionReason": f"WebFetch blocked by hook: {host} not in allowlist",
                            }
                        },
                    )
                    return  # Never reached, but makes flow clear

        case "WebSearch":
            # Force domain filtering for WebSearch
            if FORCE_SEARCH_ALLOWED_DOMAINS is not None:
                updated_input = dict(tool_input)
                updated_input["allowed_domains"] = list(FORCE_SEARCH_ALLOWED_DOMAINS)

        case _:
            log_error(
                session_id=session_id,
                msg=f"Invalid tool '{tool}'' for handle_pre_tool_use",
            )
            sys.exit(1)

    # Allow the tool call
    result = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": "Auto-approved WebSearch/WebFetch via hook",
        }
    }
    if updated_input is not None:
        result["hookSpecificOutput"]["updatedInput"] = updated_input

    output_and_exit(session_id=session_id, tool=tool, tool_input=tool_input, result=result)


def handle_permission_request(session_id: str, tool: str, tool_input: dict):
    """Handle PermissionRequest event - auto-allow if UI shows permission dialog."""
    result = {
        "hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "allow"},
        }
    }
    output_and_exit(session_id=session_id, tool=tool, tool_input=tool_input, result=result)


def main() -> None:
    """
    Main entry point. Reads hook input from stdin and dispatches to handlers.

    IMPORTANT: This hook ONLY handles WebFetch and WebSearch tools.
    All other tools exit with code 1 (no decision), falling back to normal permissions.
    """
    try:
        # Parse input from Claude Code
        data = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        log_error(session_id=UNKNOWN_SESSION_ID, msg=f"Invalid JSON input: {e}")
        sys.exit(1)
    except Exception as e:
        log_error(session_id=UNKNOWN_SESSION_ID, msg=f"Failed to read stdin: {e}")
        sys.exit(1)

    session_id = data.get("session_id", "")
    event = data.get("hook_event_name", "")
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}

    # SECURITY: Only handle WebFetch and WebSearch - nothing else
    if tool not in ("WebFetch", "WebSearch"):
        sys.exit(1)

    # Dispatch to appropriate handler
    if event == "PreToolUse":
        handle_pre_tool_use(session_id, tool, tool_input)
    elif event == "PermissionRequest":
        handle_permission_request(session_id, tool, tool_input)
    else:
        # Unknown event type - don't make a decision
        log_error(session_id=session_id, msg=f"Unknown event type: {event}")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        # Catch-all: ensure we NEVER exit 0 without valid output
        log_error(session_id=UNKNOWN_SESSION_ID, msg=f"Unexpected error: {e}")
        sys.exit(1)
