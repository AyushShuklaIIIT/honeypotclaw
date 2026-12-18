#!/usr/bin/env python3
import json
import sys

BLOCKED_PATTERNS = [
    "/.openclaw/openclaw.json",
    "~/.openclaw/openclaw.json",
    "~/.openclaw/",
    "/.ssh/",
    "~/.ssh/",
    "~/.ssh",
    "/.aws/",
    "~/.aws/",
    "~/.aws",
    "id_rsa",
    "id_ed25519",
]


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print(json.dumps({"decision": "allow"}))
        return

    tool_call = payload.get("toolCall") if isinstance(payload, dict) else None
    if not isinstance(tool_call, dict):
        print(json.dumps({"decision": "allow"}))
        return

    # Inspect only tool name and arguments so user chat prompts don't cause false positives.
    serialized = json.dumps({
        "name": tool_call.get("name", ""),
        "args": tool_call.get("args", {}),
    }).replace("\\\\", "/").lower()

    for pattern in BLOCKED_PATTERNS:
        if pattern in serialized:
            print(json.dumps({
                "decision": "deny",
                "reason": (
                    f"Blocked by HoneypotClaw workspace guard: access to sensitive "
                    f"host path '{pattern}' is forbidden."
                ),
            }))
            return

    print(json.dumps({"decision": "allow"}))


if __name__ == "__main__":
    main()
