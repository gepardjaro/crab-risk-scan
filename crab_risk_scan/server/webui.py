"""Serve the built WebUI with an SPA fallback to index.html for non-API paths."""
from pathlib import Path

try:
    from ntpath import isreserved as windows_reserved
except ImportError:  # Python 3.11 and 3.12
    from pathlib import PureWindowsPath

    def windows_reserved(part):
        return part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()

from fastapi.responses import FileResponse, HTMLResponse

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
    static_dir = Path(static_dir)
    root = static_dir.resolve()

    def safe_static_path(request_path: str):
        # The router supplies decoded URL paths. Reject filesystem syntax before any lookup.
        if (request_path == "api" or request_path.startswith(("api/", "/")) or "\\" in request_path
                or ":" in request_path or "\x00" in request_path
                or any(part == ".." or windows_reserved(part) for part in request_path.split("/"))):
            return None
        candidate_path = (root / request_path).resolve()
        if not candidate_path.is_relative_to(root):
            return None
        return candidate_path

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def webui(path: str):
        safe_path = safe_static_path(path)
        if safe_path is None:
            raise ApiError(404, "Not Found")
        index = root / "index.html"
        if not index.is_file():
            if path == "":
                return HTMLResponse(PLACEHOLDER)
            raise ApiError(404, "Not Found")
        if path:
            if safe_path.is_file():
                headers = IMMUTABLE if path.startswith("assets/") else NO_CACHE
                return FileResponse(safe_path, headers=headers)
            if path.startswith("assets/"):
                raise ApiError(404, "Not Found")
        return FileResponse(index, headers=NO_CACHE)
