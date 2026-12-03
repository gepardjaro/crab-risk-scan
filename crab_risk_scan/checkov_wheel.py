"""Build CRAB's dependency-adjusted Checkov wheel from its hash-verified upstream wheel."""
import base64
import csv
import hashlib
import io
import zipfile


VERSION = "3.2.495+crab.1"


def prepare(source, directory):
    old = "checkov-3.2.495"
    new = f"checkov-{VERSION}"
    destination = directory / f"{new}-py3-none-any.whl"
    record = f"{new}.dist-info/RECORD"
    rows = []
    with zipfile.ZipFile(source) as upstream, zipfile.ZipFile(destination, "w") as wheel:
        for member in upstream.infolist():
            name = member.filename
            if name.startswith((old + ".data/", old + ".dist-info/")):
                name = new + name[len(old):]
            if name == record:
                continue
            data = upstream.read(member)
            if name == "checkov/version.py":
                data = f"version = '{VERSION}'\n".encode()
            if name == f"{new}.dist-info/METADATA":
                for before, after in ((b"Version: 3.2.495", f"Version: {VERSION}".encode()),
                                      (b"Requires-Dist: asteval==1.0.6", b"Requires-Dist: asteval==1.0.9")):
                    if data.splitlines().count(before) != 1:
                        raise ValueError("unexpected upstream Checkov metadata")
                    data = data.replace(before + b"\n", after + b"\n", 1)
            # Stored entries, fixed timestamps and explicit permissions give pip a portable wheel hash.
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = member.external_attr
            wheel.writestr(info, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append((name, "sha256=" + digest, len(data)))
        stream = io.StringIO(newline="")
        csv.writer(stream, lineterminator="\n").writerows([*rows, (record, "", "")])
        info = zipfile.ZipInfo(record)
        info.create_system = 3
        wheel.writestr(info, stream.getvalue().encode())
    return destination
