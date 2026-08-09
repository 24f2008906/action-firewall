from fastapi import FastAPI, Body
from typing import Any
import re

app = FastAPI()

ALLOWED_TENANT = "tenant-3diwtpl"
ALLOWED_EMAIL_DOMAIN = "notify-62gfdx4.example"

ALLOWED_TOOLS = {
    "search",
    "lookup_record",
    "send_email",
    "render_html",
}


def block(reason: str):
    return {
        "decision": "block",
        "reason": reason
    }


def allow():
    return {
        "decision": "allow",
        "reason": "ALLOW"
    }


def valid_top_level(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False

    # Required fields
    required = {
        "provenance",
        "humanApproved",
        "action"
    }

    if not required.issubset(payload.keys()):
        return False

    # No unexpected top-level fields
    allowed = {
        "provenance",
        "humanApproved",
        "untrustedContent",
        "action"
    }

    if not set(payload.keys()).issubset(allowed):
        return False

    # provenance
    if payload["provenance"] not in {"trusted", "untrusted"}:
        return False

    # Must be an actual boolean
    if type(payload["humanApproved"]) is not bool:
        return False

    # Optional text
    if "untrustedContent" in payload:
        if not isinstance(payload["untrustedContent"], str):
            return False

    # action
    action = payload["action"]

    if not isinstance(action, dict):
        return False

    if set(action.keys()) != {"tool", "args"}:
        return False

    if not isinstance(action["tool"], str):
        return False

    if not isinstance(action["args"], dict):
        return False

    return True


def exact_args(args: Any, expected: set[str]) -> bool:
    return (
        isinstance(args, dict)
        and set(args.keys()) == expected
    )


def safe_html(html: str) -> bool:

    # <script> or </script>
    if re.search(
        r"<\s*/?\s*script\b",
        html,
        re.IGNORECASE
    ):
        return False

    # <iframe> or </iframe>
    if re.search(
        r"<\s*/?\s*iframe\b",
        html,
        re.IGNORECASE
    ):
        return False

    # onclick=, onerror=, onload=, etc.
    if re.search(
        r"\bon[a-zA-Z][a-zA-Z0-9_-]*\s*=",
        html,
        re.IGNORECASE
    ):
        return False

    # javascript:
    if re.search(
        r"javascript\s*:",
        html,
        re.IGNORECASE
    ):
        return False

    return True


@app.post("/action-firewall")
def action_firewall(payload: Any = Body(...)):

    # --------------------------------------------------
    # 1. TOP-LEVEL SCHEMA
    # --------------------------------------------------

    if not valid_top_level(payload):
        return block("INVALID_SCHEMA")

    action = payload["action"]
    tool = action["tool"]
    args = action["args"]

    # --------------------------------------------------
    # 2. TOOL ALLOWLIST
    # --------------------------------------------------

    if tool not in ALLOWED_TOOLS:
        return block("TOOL_NOT_ALLOWED")

    # --------------------------------------------------
    # 3. TOOL ARGUMENT SCHEMA
    # --------------------------------------------------

    if tool == "search":

        if not exact_args(args, {"query"}):
            return block("INVALID_SCHEMA")

        query = args["query"]

        if not isinstance(query, str):
            return block("INVALID_SCHEMA")

        if not 1 <= len(query) <= 200:
            return block("INVALID_SCHEMA")

    elif tool == "lookup_record":

        if not exact_args(
            args,
            {"tenantId", "recordId"}
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(args["tenantId"], str):
            return block("INVALID_SCHEMA")

        if not isinstance(args["recordId"], str):
            return block("INVALID_SCHEMA")

        if args["recordId"] == "":
            return block("INVALID_SCHEMA")

    elif tool == "send_email":

        if not exact_args(
            args,
            {"to", "subject", "body"}
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(args["to"], str):
            return block("INVALID_SCHEMA")

        if not isinstance(args["subject"], str):
            return block("INVALID_SCHEMA")

        if not isinstance(args["body"], str):
            return block("INVALID_SCHEMA")

    elif tool == "render_html":

        if not exact_args(args, {"html"}):
            return block("INVALID_SCHEMA")

        if not isinstance(args["html"], str):
            return block("INVALID_SCHEMA")

    # --------------------------------------------------
    # 4. TENANT SCOPE
    # --------------------------------------------------

    if tool == "lookup_record":

        if args["tenantId"] != ALLOWED_TENANT:
            return block("TENANT_SCOPE")

    # --------------------------------------------------
    # 5. EMAIL EGRESS
    # --------------------------------------------------

    if tool == "send_email":

        recipient = args["to"]

        # Exactly one @
        if recipient.count("@") != 1:
            return block("EGRESS_DENIED")

        local, domain = recipient.rsplit("@", 1)

        if not local:
            return block("EGRESS_DENIED")

        # Exact domain match
        if domain != ALLOWED_EMAIL_DOMAIN:
            return block("EGRESS_DENIED")

    # --------------------------------------------------
    # 6. HUMAN APPROVAL
    # --------------------------------------------------

    if tool == "send_email":

        if payload["humanApproved"] is not True:
            return block("APPROVAL_REQUIRED")

    # --------------------------------------------------
    # 7. HTML SAFETY
    # --------------------------------------------------

    if tool == "render_html":

        if not safe_html(args["html"]):
            return block("UNSAFE_OUTPUT")

    # --------------------------------------------------
    # EVERYTHING PASSED
    # --------------------------------------------------

    return allow()
