import urllib.request

import httpx
import requests
from flask import request

API = "https://api.example.com/search"


def positional():
    target = request.args.get("url")
    return requests.get(target, timeout=5)


def keyword():
    target = request.args.get("url")
    return httpx.post(url=target, timeout=5)


def method_first():
    target = request.args.get("url")
    return requests.request("GET", target, timeout=5)


def streamed():
    target = request.args.get("url")
    with httpx.stream("GET", target, timeout=5) as response:
        return response.read()


def opened():
    target = request.args.get("url")
    return urllib.request.urlopen(target, timeout=5)


def query_only():
    term = request.args.get("q")
    return requests.get(API, params={"q": term}, timeout=5)


def method_from_input():
    verb = request.args.get("method")
    return requests.request(verb, API, timeout=5)
