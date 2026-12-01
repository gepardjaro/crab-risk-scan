from flask import request

import database


def list_items(cursor):
    column = request.args.get("sort")
    database.sorted_items(cursor, column)


def find_item(cursor):
    name = request.args.get("name")
    database.named_item(cursor, name)


def list_allowed_items(cursor):
    choice = request.args.get("sort")
    if choice == "newest":
        column = "created_at"
    elif choice == "alphabetical":
        column = "name"
    else:
        return
    database.allowed_items(cursor, column)
