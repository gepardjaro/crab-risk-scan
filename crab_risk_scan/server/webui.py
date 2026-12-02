"""Serve the built WebUI with an SPA fallback to index.html for non-API paths."""

try:
    from ntpath import isreserved as windows_reserved
except ImportError:  # Python 3.11 and 3.12
    from pathlib import PureWindowsPath

    def windows_reserved(part):
        return part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()

from fastapi import Request
from fastapi.responses import HTMLResponse
from starlette.exceptions import HTTPException
from starlette.staticfiles import StaticFiles

from .service import ApiError

PLACEHOLDER = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CRAB server</title></head>
<body style="font-family: sans-serif; max-width: 40rem; margin: 3rem auto">
<h1>CRAB server is running</h1>
<p>The WebUI assets are not installed. The API is available under <code>/api/v1</code>.</p>
<p>Build the WebUI from a source checkout, then restart the server:</p>
<pre>cd web
npm ci
npm run build</pre>
<p>The build writes to <code>crab_risk_scan/server/static/</code>. Release wheels and the server image include it.</p>
</body></html>
"""
IMMUTABLE = {"Cache-Control": "public, max-age=31536000, immutable"}
NO_CACHE = {"Cache-Control": "no-cache"}


def register(app, static_dir):
    files = StaticFiles(directory=static_dir, check_dir=False, follow_symlink=False)

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    async def webui(path: str, request: Request):
        # The router supplies decoded URL paths. Reject filesystem syntax before any lookup.
        if (path == "api" or path.startswith(("api/", "/")) or "\\" in path or ":" in path
                or "\x00" in path or any(part == ".." or windows_reserved(part) for part in path.split("/"))):
            raise ApiError(404, "Not Found")
        try:
            index = await files.get_response("index.html", request.scope)
        except HTTPException as error:
            if error.status_code != 404:
                raise
            if not path:
                return HTMLResponse(PLACEHOLDER)
            raise ApiError(404, "Not Found") from None

        if path:
            try:
                response = await files.get_response(path, request.scope)
            except HTTPException as error:
                if error.status_code != 404 or path.startswith("assets/"):
                    raise
            else:
                response.headers.update(IMMUTABLE if path.startswith("assets/") else NO_CACHE)
                return response
        index.headers.update(NO_CACHE)
        return index
