# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Pause a real RPC at the upstream lookup, then commit a change on another connection."""
import base64
from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time

from integration import ADMIN, METHOD, client, digest, server

KEY = secrets.token_hex(32)


def write(stream, value):
    stream.write(json.dumps(value).encode() + b"\n")


@contextmanager
def paused(listener, target, user, op, record):
    host, port = target.split(":")
    with socket.create_connection((host, int(port)), timeout=7) as conn, conn.makefile("rwb", buffering=0) as rpc:
        rpc.write(b"OEHASHEQUIV 1.1\n\n")
        write(rpc, {"auth": {"username": user["username"], "token": user["token"]}})
        assert json.loads(rpc.readline())["result"]
        write(rpc, {op: record})
        remote, _ = listener.accept()
        remote.settimeout(7)
        with remote, remote.makefile("rwb", buffering=0) as up:
            assert up.readline() == b"OEHASHEQUIV 1.1\n"
            assert up.readline() == b"needs-headers: false\n"
            assert up.readline() == b"\n"
            query = json.loads(up.readline())["get-outhash" if op == "report" else op]
            assert query["taskhash"] == record["taskhash"]
            yield rpc, up


def native(listener, target, admin):
    for change in ("delete", "rotate", "demote", "unchanged"):
        name = secrets.token_hex(12)
        user = admin.new_user(name, ["@read", "@report"])
        task = digest(name)
        row = dict(method=METHOD, taskhash=task, outhash=digest(task), unihash=digest("uni" + task))
        with paused(listener, target, user, "report", row) as (rpc, up):
            if change == "delete":
                admin.delete_user(name)
            elif change == "rotate":
                admin.refresh_token(name)
            elif change == "demote":
                admin.set_user_perms(name, ["@read"])
            write(up, None)
            reply = json.loads(rpc.readline())
            if change == "unchanged":
                assert reply["unihash"] == row["unihash"]
            else:
                assert "revoked" in reply["invoke-error"]["message"], reply
        expected = row["unihash"] if change == "unchanged" else None
        assert admin.get_unihash(METHOD, task) == expected
        if change != "delete":
            admin.delete_user(name)


def fixture(db, sql):
    if isinstance(db, Path):
        with sqlite3.connect(db) as conn:
            conn.executescript(sql)
    else:
        subprocess.run(["psql", "-X", "-v", "ON_ERROR_STOP=1", db], input=sql,
                       text=True, check=True, stdout=subprocess.DEVNULL)


def managed(listener, target, admin, db):
    for change in ("revoke", "disable", "wait", "unchanged"):
        subject = secrets.token_hex(12)
        name, token = "dev-" + subject, secrets.token_hex(32)
        message = b"hashserv-rs/device/v1\0" + name.encode() + b"\0" + token.encode()
        verifier = base64.b64encode(hmac.digest(KEY.encode(), message, "sha256")).decode()
        now = int(time.time())
        fixture(db, f"""
            INSERT INTO hs_grants(subject,checked) VALUES('{subject}',{now});
            INSERT INTO hs_devices(username,subject,label,verifier,expires)
              VALUES('{name}','{subject}','test','{verifier}',{now + 600});
        """)
        task = digest(name)
        query = dict(method=METHOD, taskhash=task, all=True)
        row = dict(method=METHOD, taskhash=task, outhash=digest(task), unihash=digest("uni" + task))
        user = dict(username=name, token=token)
        with paused(listener, target, user, "get", query) as (rpc, up):
            if change == "disable":
                fixture(db, f"UPDATE hs_grants SET active=0 WHERE subject='{subject}';")
            elif change != "unchanged":
                fixture(db, f"UPDATE hs_devices SET revoked=1 WHERE username='{name}';")
            # In the wait case the reply is never supplied. The watchdog must
            # close the connection well before the 15 second upstream timeout.
            if change != "wait":
                write(up, row)
            if change == "unchanged":
                assert json.loads(rpc.readline()) == row
            else:
                assert rpc.readline() == b"", change
        expected = row["unihash"] if change == "unchanged" else None
        assert admin.get_unihash(METHOD, task) == expected
        fixture(db, f"DELETE FROM hs_devices WHERE username='{name}';"
                    f"DELETE FROM hs_grants WHERE subject='{subject}';")


def run(db):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(7)
        upstream = "127.0.0.1:" + str(listener.getsockname()[1])
        with server(db, env=ADMIN) as writer, client(writer) as admin, \
                server(db, "--mixed-auth", "--upstream", upstream, env={"HS_DEVICE_KEY": KEY}) as target:
            native(listener, target, admin)
            managed(listener, target, admin, db)
    print("In-flight reports, replies, cache and unchanged controls passed on",
          "SQLite" if isinstance(db, Path) else "PostgreSQL")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp) / "revocation.db")
    if os.environ.get("TEST_POSTGRES"):
        run(os.environ["TEST_POSTGRES"])
