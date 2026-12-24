"""Local API transport limits and response disclosure controls.

These are application-layer bounds, not a replacement for a production reverse
proxy, a concurrency limit, operating-system controls or network filtering.
"""
import asyncio
import re

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

KIB = 1024
MIB = 1024 * KIB
DEFAULT_BODY_LIMIT = 128 * KIB
BODY_LIMITS = {
    "/api/v1/auth/login": 8 * KIB,
    "/api/v1/events/batch": 8 * MIB,
    "/api/v1/network/ids/import": 1 * MIB,
    "/api/v1/threat-intelligence/import": 4 * MIB,
}
BODY_TIMEOUT = 30.0
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
MAX_VALIDATION_ERRORS = 20
SOURCE_NAMES = {"body", "query", "path", "header", "cookie"}


def validation_summary(errors):
    """Never echo caller-controlled field names, values or exception context."""
    summary = []
    for error in errors[:MAX_VALIDATION_ERRORS]:
        location = error.get("loc", ())
        source = location[0] if location and location[0] in SOURCE_NAMES else "request"
        summary.append({"location": [source], "type": error.get("type", "invalid")})
    return {"detail": "Invalid request data.", "errors": summary,
            "errors_truncated": len(errors) > MAX_VALIDATION_ERRORS}


def body_limit(path):
    # Trailing slashes may redirect; do not give a larger default accidentally.
    return BODY_LIMITS.get(path.rstrip("/") or "/", DEFAULT_BODY_LIMIT)


def _header_values(scope, name):
    return [value for key, value in scope.get("headers", ()) if key.lower() == name]


class RequestGuard:
    def __init__(self, app, *, body_timeout=BODY_TIMEOUT):
        self.app = app
        self.body_timeout = body_timeout

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in SECURITY_HEADERS.items():
                    headers[key] = value
            await send(message)

        async def reject(status, description):
            response = JSONResponse({"detail": description}, status_code=status)
            await response(scope, receive, secure_send)

        limit = body_limit(scope.get("path", ""))
        lengths = _header_values(scope, b"content-length")
        transfer = _header_values(scope, b"transfer-encoding")
        encodings = _header_values(scope, b"content-encoding")
        if (len(lengths) > 1 or (lengths and transfer)
                or (lengths and not re.fullmatch(br"[0-9]{1,12}", lengths[0]))):
            return await reject(400, "Invalid request framing.")
        if encodings and (len(encodings) != 1 or encodings[0].lower().strip() != b"identity"):
            return await reject(415, "Unsupported request content encoding.")
        for credential in (b"authorization", b"x-cybernex-collector-key"):
            if len(_header_values(scope, credential)) > 1:
                return await reject(400, "Invalid request credentials.")
        declared = int(lengths[0]) if lengths else None
        if declared is not None and declared > limit:
            return await reject(413, "Request body exceeds the endpoint limit.")
        # Consume complete ASGI body, including chunked/unknown-length input,
        # before invoking a route or its database/auth dependencies.
        buffer = bytearray()
        rejection = None
        try:
            async with asyncio.timeout(self.body_timeout):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    if message["type"] != "http.request":
                        rejection = (400, "Invalid request framing.")
                        break
                    part = message.get("body", b"")
                    if len(part) > limit - len(buffer):
                        rejection = (413, "Request body exceeds the endpoint limit.")
                        break
                    buffer.extend(part)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            return await reject(408, "Request body timed out.")
        if rejection:
            return await reject(*rejection)
        if declared is not None and declared != len(buffer):
            return await reject(400, "Invalid request framing.")
        if buffer and scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await reject(400, "Request body not allowed for this method.")
        if buffer:
            types = _header_values(scope, b"content-type")
            if len(types) != 1:
                return await reject(415, "JSON content type required.")
            media = types[0].split(b";", 1)[0].strip().lower()
            if not (media == b"application/json" or
                    (media.startswith(b"application/") and media.endswith(b"+json"))):
                return await reject(415, "JSON content type required.")

        replayed = False
        async def replay():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(buffer), "more_body": False}

        return await self.app(scope, replay, secure_send)
