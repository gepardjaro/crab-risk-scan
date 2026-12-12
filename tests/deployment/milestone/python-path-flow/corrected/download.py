from flask import request, send_from_directory

UPLOAD_DIR = "/srv/uploads"


def download():
    name = request.args.get("name")
    return send_from_directory(UPLOAD_DIR, name)
