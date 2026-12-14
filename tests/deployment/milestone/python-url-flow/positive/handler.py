from flask import request

from fetcher import fetch


def preview():
    target = request.args.get("url")
    return fetch(target)
