from flask import request

from fetcher import search


def preview():
    term = request.args.get("q")
    return search(term)
