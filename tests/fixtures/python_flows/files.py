import io
import os
import zipfile
from pathlib import Path

from flask import request, send_file, send_from_directory
from werkzeug.security import safe_join
from werkzeug.utils import secure_filename

UPLOAD_DIR = "/srv/uploads"


def joined():
    name = request.args.get("name")
    return send_file(os.path.join(UPLOAD_DIR, name))


def opened():
    name = request.args.get("name")
    with open(name, encoding="utf-8") as handle:
        return handle.read()


def path_method():
    name = request.args.get("name")
    return (Path(UPLOAD_DIR) / name).read_text(encoding="utf-8")


def directory_from_input():
    folder = request.args.get("folder")
    return send_from_directory(folder, "index.html")


def joined_on_variable_base(base):
    name = request.args.get("name")
    return send_file(safe_join(base, name))


def filename_only():
    name = request.args.get("name")
    return send_from_directory(UPLOAD_DIR, name)


def cleaned():
    name = secure_filename(request.args.get("name"))
    return send_file(os.path.join(UPLOAD_DIR, name))


def safely_joined():
    name = request.args.get("name")
    return send_file(safe_join(UPLOAD_DIR, name))


def sent_by_keyword():
    name = request.args.get("name")
    return send_file(path_or_file=name)


def opened_by_keyword():
    name = request.args.get("name")
    with open(file=name, encoding="utf-8") as handle:
        return handle.read()


def directory_by_keyword():
    folder = request.args.get("folder")
    return send_from_directory(directory=folder, path="index.html")


def joined_on_request_base():
    BASE = request.args.get("folder")
    return send_file(safe_join(BASE, "index.html"))


def joined_on_parameter_base(BASE):
    name = request.args.get("name")
    return send_file(safe_join(BASE, name))


def read_before_cleaning():
    name = request.args.get("name")
    return secure_filename(Path(name).read_text(encoding="utf-8"))


def path_in_helper():
    return read(Path(UPLOAD_DIR).joinpath(request.args.get("name")))


def read(path):
    return path.read_bytes()


def only_built():
    name = request.args.get("name")
    return Path(name).suffix


def archive_member():
    data = request.args.get("archive")
    return zipfile.ZipFile(io.BytesIO(data.encode())).open("manifest.json").read()
