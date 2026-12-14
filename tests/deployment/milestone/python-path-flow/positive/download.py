import os

from flask import request, send_file

UPLOAD_DIR = "/srv/uploads"


def download():
    name = request.args.get("name")
    return send_file(os.path.join(UPLOAD_DIR, name))
