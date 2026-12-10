"""A bounded reader of `text/event-stream` answers (server-sent events) for the Responses API stream.

Yields `(event name, JSON object)` per event, following the WHATWG event stream interpretation: lines end with CR,
LF or CRLF, a blank line dispatches the event, comment lines are skipped, multi-line `data` fields are joined, and
`id`/`retry` fields are ignored. An event is complete only at its blank line, so data still pending when the stream
ends belongs to an interrupted event and is discarded. Reads take whatever has arrived (`read1`), so an event is
handled as soon as its blank line is in, even while the server keeps the stream open. Each line and the event count
are bounded; the total size is bounded by the transport's response limit. Data that is not a JSON object is a
malformed stream (`invalid_response`). Standard library only.
"""
import re

from ..remote.base import error, parse_object

LINE_LIMIT = 1024 * 1024
EVENT_LIMIT = 100_000
CHUNK = 64 * 1024
_BREAK = re.compile(rb"\r\n|\r|\n")


def _lines(response, limit):
    """The stream's lines without their endings, each at most `limit` bytes. A CR ends its line at once, so nothing
    waits for more data; when the next read starts with the LF of that CRLF, the LF is dropped. A line still open
    when the stream ends is dropped."""
    pending, after_cr = b"", False
    while chunk := response.read1(CHUNK):
        if after_cr and chunk.startswith(b"\n"):
            chunk = chunk[1:]
        data = pending + chunk if pending else chunk
        start = 0
        for match in _BREAK.finditer(data):
            if match.start() - start > limit:
                raise error("invalid_response")
            yield data[start:match.start()]
            start = match.end()
        pending = data[start:]
        after_cr = not pending and data.endswith(b"\r")
        if len(pending) > limit:
            raise error("invalid_response")


def events(response, *, line_limit=LINE_LIMIT, event_limit=EVENT_LIMIT):
    name, data, count, first = None, [], 0, True
    for raw in _lines(response, line_limit):
        if first:
            raw, first = raw.removeprefix(b"\xef\xbb\xbf"), False
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            line = None
        if line is None:  # raised outside the except block: no exception context keeps the server's bytes
            raise error("invalid_response")
        if not line:
            if data:
                count += 1
                document = parse_object("\n".join(data).encode("utf-8"))
                if count > event_limit or document is None:
                    raise error("invalid_response")
                yield name or "message", document
            name, data = None, []
        elif not line.startswith(":"):
            field, _, value = line.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if field == "event":
                name = value
            elif field == "data":
                data.append(value)
