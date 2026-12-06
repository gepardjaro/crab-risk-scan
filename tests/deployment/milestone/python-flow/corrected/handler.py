from flask import request
from database import lookup

def search(cursor):
    item = request.args.get("name")
    lookup(cursor, item)
