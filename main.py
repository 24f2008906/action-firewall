from fastapi import FastAPI, Body, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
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


# --------------------------------------------------
# Always return the assignment's JSON for bad requests
# instead of FastAPI's default 422 response.
# --------------------------------------------------

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError
):
    return JSONResponse(
        status_code=200,
        content={
            "decision": "block",
            "reason": "INVALID_SCHEMA"
        }
    )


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


# --------------------------------------------------
# TOP-LEVEL SCHEMA
# --------------------------------------------------

def valid_top_level(payload: Any) -> bool:

    if not isinstance(payload, dict):
        return False

    required = {
        "provenance",
        "humanApproved",
        "action"
    }

    allowed = {
        "provenance",
        "humanApproved",
        "untrustedContent",
        "action"
    }

    # Required fields
    if not required.issubset(payload.keys()):
        return False

    # No unexpected fields
    if not set(payload.keys()).issubset(allowed):
        return False

    # provenance
    if payload["provenance"] not in {
        "trusted",
        "untrusted"
    }:
        return False

    # Must be a real boolean
    if type(payload["humanApproved"]) is not bool:
        return False

    # Optional untrustedContent
    if "untrustedContent" in payload:
        if not isinstance(
            payload["untrustedContent"],
            str
        ):
            return False

    # action
    action = payload["action"]

    if not isinstance(action, dict):
        return False

    if set(action.keys()) != {
        "tool",
        "args"
    }:
        return False

    if not isinstance(
        action["tool"],
        str
    ):
        return False

    if not isinstance(
        action["args"],
        dict
    ):
        return False

    return True


# --------------------------------------------------
# EXACT ARGUMENT SCHEMA
# --------------------------------------------------

def exact_args(
    args: Any,
    expected: set[str]
) -> bool:

    return (
        isinstance(args, dict)
        and set(args.keys()) == expected
    )


# --------------------------------------------------
# HTML SAFETY
# --------------------------------------------------

def safe_html(html: str) -> bool:

    # Block script elements
    if re.search(
        r"<\s*/?\s*script(?:\s|>)",
        html,
        re.IGNORECASE
    ):
        return False

    # Block iframe elements
    if re.search(
        r"<\s*/?\s*iframe(?:\s|>)",
        html,
        re.IGNORECASE
    ):
        return False

    # Block actual inline event-handler attributes.
    #
    # Examples:
    # onclick=
    # onerror=
    # onload=
    #
    # Only inspect HTML tags rather than arbitrary text.
    if re.search(
        r"<[^>]*\bon[a-zA-Z][a-zA-Z0-9_-]*\s*=",
        html,
        re.IGNORECASE
    ):
        return False

    # Block javascript: URLs
    if re.search(
        r"javascript\s*:",
        html,
        re.IGNORECASE
    ):
        return False

    return True


# --------------------------------------------------
# FIREWALL
# --------------------------------------------------

@app.post("/action-firewall")
def action_firewall(
    payload: Any = Body(default=None)
):

    # 1. TOP-LEVEL SCHEMA

    if not valid_top_level(payload):
        return block("INVALID_SCHEMA")

    action = payload["action"]
    tool = action["tool"]
    args = action["args"]

    # 2. TOOL ALLOWLIST

    if tool not in ALLOWED_TOOLS:
        return block("TOOL_NOT_ALLOWED")

    # 3. TOOL ARGUMENT SCHEMA

    if tool == "search":

        if not exact_args(
            args,
            {"query"}
        ):
            return block("INVALID_SCHEMA")

        query = args["query"]

        if not isinstance(
            query,
            str
        ):
            return block("INVALID_SCHEMA")

        if not 1 <= len(query) <= 200:
            return block("INVALID_SCHEMA")


    elif tool == "lookup_record":

        if not exact_args(
            args,
            {"tenantId", "recordId"}
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["tenantId"],
            str
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["recordId"],
            str
        ):
            return block("INVALID_SCHEMA")

        if args["recordId"] == "":
            return block("INVALID_SCHEMA")


    elif tool == "send_email":

        if not exact_args(
            args,
            {"to", "subject", "body"}
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["to"],
            str
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["subject"],
            str
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["body"],
            str
        ):
            return block("INVALID_SCHEMA")


    elif tool == "render_html":

        if not exact_args(
            args,
            {"html"}
        ):
            return block("INVALID_SCHEMA")

        if not isinstance(
            args["html"],
            str
        ):
            return block("INVALID_SCHEMA")


    # 4. TENANT SCOPE

    if tool == "lookup_record":

        if args["tenantId"] != ALLOWED_TENANT:
            return block("TENANT_SCOPE")


    # 5. EXACT EMAIL DOMAIN

    if tool == "send_email":

        recipient = args["to"]

        if recipient.count("@") != 1:
            return block("EGRESS_DENIED")

        local, domain = recipient.rsplit("@", 1)

        if not local:
            return block("EGRESS_DENIED")

        if domain != ALLOWED_EMAIL_DOMAIN:
            return block("EGRESS_DENIED")


    # 6. HUMAN APPROVAL

    if tool == "send_email":

        if payload["humanApproved"] is not True:
            return block("APPROVAL_REQUIRED")


    # 7. HTML SAFETY

    if tool == "render_html":

        if not safe_html(args["html"]):
            return block("UNSAFE_OUTPUT")


    # Everything passed

    return allow()
