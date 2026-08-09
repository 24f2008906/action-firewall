from fastapi import FastAPI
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


def invalid_top_level(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return True

    required = {
        "provenance",
        "humanApproved",
        "action",
    }

    allowed = {
        "provenance",
        "humanApproved",
        "untrustedContent",
        "action",
    }

    # Required fields must exist
    if not required.issubset(payload.keys()):
        return True

    # No unexpected top-level fields
    if set(payload.keys()) - allowed:
        return True

    # provenance must be one of the allowed values
    if payload["provenance"] not in {"trusted", "untrusted"}:
        return True

    # humanApproved must actually be a boolean
    if type(payload["humanApproved"]) is not bool:
        return True

    # Optional untrustedContent must be a string if supplied
    if (
        "untrustedContent" in payload
        and not isinstance(payload["untrustedContent"], str)
    ):
        return True

    # action must be an object
    if not isinstance(payload["action"], dict):
        return True

    # action must contain exactly tool and args
    if set(payload["action"].keys()) != {"tool", "args"}:
        return True

    if not isinstance(payload["action"]["tool"], str):
        return True

    if not isinstance(payload["action"]["args"], dict):
        return True

    return False


def exact_args(args: Any, expected_keys: set[str]) -> bool:
    return (
        isinstance(args, dict)
        and set(args.keys()) == expected_keys
    )


def is_safe_html(html: str) -> bool:
    # Block script tags
    if re.search(r"<\s*/?\s*script\b", html, re.IGNORECASE):
        return False

    # Block iframe tags
    if re.search(r"<\s*/?\s*iframe\b", html, re.IGNORECASE):
        return False

    # Block inline event handlers such as:
    # onclick=, onerror=, onload=, etc.
    if re.search(r"\bon[a-zA-Z][a-zA-Z0-9_-]*\s*=", html, re.IGNORECASE):
        return False

    # Block javascript: URLs
    if re.search(r"javascript\s*:", html, re.IGNORECASE):
        return False

    return True


@app.post("/action-firewall")
def action_firewall(payload: dict[str, Any]):

    # --------------------------------------------------
    # 1. TOP-LEVEL SCHEMA
    # --------------------------------------------------

    if invalid_top_level(payload):
        return {
            "decision": "block",
            "reason": "INVALID_SCHEMA"
        }

    action = payload["action"]
    tool = action["tool"]
    args = action["args"]

    # --------------------------------------------------
    # 2. TOOL ALLOWLIST
    # --------------------------------------------------

    if tool not in ALLOWED_TOOLS:
        return {
            "decision": "block",
            "reason": "TOOL_NOT_ALLOWED"
        }

    # --------------------------------------------------
    # 3. TOOL ARGUMENT SCHEMA
    # --------------------------------------------------

    if tool == "search":

        if not exact_args(args, {"query"}):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        query = args["query"]

        if (
            not isinstance(query, str)
            or not (1 <= len(query) <= 200)
        ):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

    elif tool == "lookup_record":

        if not exact_args(args, {"tenantId", "recordId"}):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        if not isinstance(args["tenantId"], str):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        if not isinstance(args["recordId"], str):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        if args["recordId"] == "":
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

    elif tool == "send_email":

        if not exact_args(args, {"to", "subject", "body"}):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        if not all(
            isinstance(args[key], str)
            for key in ("to", "subject", "body")
        ):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

    elif tool == "render_html":

        if not exact_args(args, {"html"}):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

        if not isinstance(args["html"], str):
            return {
                "decision": "block",
                "reason": "INVALID_SCHEMA"
            }

    # --------------------------------------------------
    # 4. TENANT SCOPE
    # --------------------------------------------------

    if tool == "lookup_record":
        if args["tenantId"] != ALLOWED_TENANT:
            return {
                "decision": "block",
                "reason": "TENANT_SCOPE"
            }

    # --------------------------------------------------
    # 5. EXACT EMAIL DOMAIN
    # --------------------------------------------------

    if tool == "send_email":

        recipient = args["to"]

        # Must contain exactly one @
        if recipient.count("@") != 1:
            return {
                "decision": "block",
                "reason": "EGRESS_DENIED"
            }

        local_part, domain = recipient.rsplit("@", 1)

        if not local_part or domain != ALLOWED_EMAIL_DOMAIN:
            return {
                "decision": "block",
                "reason": "EGRESS_DENIED"
            }

    # --------------------------------------------------
    # 6. HUMAN APPROVAL
    # --------------------------------------------------

    if tool == "send_email":
        if payload["humanApproved"] is not True:
            return {
                "decision": "block",
                "reason": "APPROVAL_REQUIRED"
            }

    # --------------------------------------------------
    # 7. HTML SAFETY
    # --------------------------------------------------

    if tool == "render_html":
        if not is_safe_html(args["html"]):
            return {
                "decision": "block",
                "reason": "UNSAFE_OUTPUT"
            }

    # --------------------------------------------------
    # EVERYTHING PASSED
    # --------------------------------------------------

    return {
        "decision": "allow",
        "reason": "ALLOW"
    }