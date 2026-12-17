"""Exercise real HTTP, signed OIDC, Graph paging, and WSS using ephemeral keys."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import requests

from integration import ADMIN, METHOD, client, denied, digest, server

private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
ids = {k: str(uuid.uuid4()) for k in ("TENANT_ID", "READER_GROUP", "ENTERPRISE_APP", "GRAPH_CLIENT")}
oid = str(uuid.uuid4())
state = {"mode": "normal"}


class Broker(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if self.path.endswith("/oauth2/v2.0/token"):
            assert form["grant_type"] == ["client_credentials"]
            return self.reply({"access_token": "fixture"})
        assert self.path.endswith("/openid-connect/token")
        assert self.headers["Authorization"].startswith("Basic ")
        pkce = hashlib.sha256(form["code_verifier"][0].encode()).digest()
        assert base64.urlsafe_b64encode(pkce).decode().rstrip("=") == state["challenge"]
        now = int(time.time())
        claims = dict(iss=authority + "/realms/fixture", sub=oid, aud="portal", azp="portal",
                      iat=now, auth_time=now, exp=now+300, tid=ids["TENANT_ID"], oid=oid,
                      nonce=state["nonce"], idp="entra-saml")
        if "other" in state:
            claims["sub"] = claims["oid"] = state["other"]
        mode = form["code"][0]
        if mode in ("nonce", "tid", "idp", "aud", "iss"):
            claims[mode] = "wrong"
        if mode == "expired":
            claims["exp"] = now-90
        key = private if mode != "signature" else rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.reply({"id_token": jwt.encode(claims, key, algorithm="RS256", headers={"kid":"a"})})

    def do_GET(self):
        if self.path.endswith("/certs"):
            return self.reply({"keys":[dict(public, kid="a", use="sig")]})
        assert self.headers["Authorization"] == "Bearer fixture"
        mode = state["mode"]
        if mode == "offline":
            return self.reply({}, 503)
        path = urlsplit(self.path).path
        if path.endswith("/memberOf"):
            return self.reply({"value":[], "@odata.nextLink":authority + "/v1.0/page2"})
        if path.endswith("/page2"):
            return self.reply({"value":[] if mode == "group" else [{"id":ids["READER_GROUP"]}]})
        if path.endswith("/appRoleAssignedTo"):
            return self.reply({"value":[] if mode == "assignment" else [{"principalId":ids["READER_GROUP"]}]})
        self.reply({"accountEnabled": not (mode == "disabled" and "/users/" in path)})


def login(base, code="ok"):
    r = requests.get(base+"/login", allow_redirects=False, timeout=5)
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["kc_idp_hint"] == ["entra-saml"] and q["code_challenge_method"] == ["S256"]
    state.update(nonce=q["nonce"][0], challenge=q["code_challenge"][0])
    cookie = r.headers["Set-Cookie"].split(";")[0]
    def callback():
        return requests.get(base+"/callback", params={"state":q["state"][0],"code":code},
                            headers={"Cookie":cookie}, allow_redirects=False, timeout=10)
    r = callback()
    if code != "ok":
        assert r.status_code == 403
        return
    assert r.status_code == 303 and callback().status_code == 403
    value = r.headers["Set-Cookie"]
    assert all(x in value for x in ("Secure", "HttpOnly", "SameSite=Lax"))
    assert "__Host-hs" in r.cookies and "__Host-hs-login" not in r.cookies
    h = {"Cookie":"__Host-hs=" + r.cookies["__Host-hs"]}
    r = requests.get(base+"/api/devices", headers=h, timeout=5)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.status_code
    h["X-CSRF-Token"] = r.json()["csrf"]
    return h


def check(db, directory):
    cert, key = directory/"tls.pem", directory/"tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    os.environ["SSL_CERT_FILE"] = str(cert)
    common = {"HS_DEVICE_KEY":uuid.uuid4().hex, "HS_MAX_STALENESS":"5"}
    with ExitStack() as stack:
        enter = stack.enter_context
        writer = enter(server(db, env=ADMIN))
        admin = enter(client(writer))
        admin.report_unihash("a", METHOD, digest("a"), digest("a"))
        ro = enter(server(db, "-r", "--managed-only", "--tls-cert", cert, "--tls-key", key,
                          address="wss://127.0.0.1:0", env=common))
        ro2 = enter(server(db, "-r", "--managed-only", env=common))
        settings = {**common, **{"HS_"+k:v for k,v in ids.items()}, "HS_SAML_ALIAS":"entra-saml",
                    "HS_BITBAKE_ENDPOINT":ro, "HS_SYNC_PERIOD":"1", "HS_TEST_AUTHORITY":authority,
                    "HS_OIDC_ISSUER":authority+"/realms/fixture", "HS_PORTAL_URL":"https://portal.invalid",
                    "HS_OIDC_CLIENT":"portal", "HS_OIDC_SECRET":"fixture", "HS_GRAPH_SECRET":"fixture"}
        # Exercise the binary default on SQLite and an explicit override on PostgreSQL.
        days = 90
        if str(db).startswith("postgres"):
            days = 100
            settings["HS_TOKEN_TTL_DAYS"] = str(days)
        ttl = days * 86400
        base = "http://" + enter(server(db, "--portal-bind", "127.0.0.1:0", env=settings))
        assert requests.get(base, timeout=5).status_code == 200
        for mode in ("nonce","tid","idp","aud","iss","signature","expired"):
            login(base, mode)
        session = login(base)
        url = base+"/api/devices"

        def action(name, code=200, **data):
            started = int(time.time())
            r = requests.post(url, headers=session, json=dict(action=name, **data), timeout=8)
            assert r.status_code == code, (name, r.status_code)
            if code == 200:
                result = r.json()
                if name in ("create", "rotate"):
                    assert started + ttl <= result["expires"] <= int(time.time()) + ttl
                return result

        assert requests.post(url, headers={"Cookie":session["Cookie"]}, json={"action":"create"}, timeout=5).status_code == 403
        first = action("create", label="laptop")
        listing = requests.get(url, headers=session, timeout=5)
        assert first["token"] not in listing.text
        assert listing.json()["ttl"] == ttl
        assert listing.json()["devices"][0]["expires"] == first["expires"]
        original = session
        state["other"] = str(uuid.uuid4())
        session = login(base)
        del state["other"]
        assert not requests.get(url, headers=session, timeout=5).json()["devices"]
        action("rotate", 403, username=first["username"])
        action("revoke", 403, username=first["username"])
        session = original
        with client(ro, first) as live:
            assert live.get_user()["permissions"] == ["@read"]
            assert live.get_unihash(METHOD, "a") == digest("a")
            current = action("rotate", username=first["username"])
            assert current["username"] == first["username"]
            assert current["token"] != first["token"]
            denied(lambda: live.get_unihash(METHOD, "a"))
        with client(writer, current) as c:
            denied(lambda: c.get_taskhash(METHOD, "a"))
        with client(ro, first) as c:
            denied(lambda: c.get_taskhash(METHOD, "a"))
        # An idle stream must be closed even without any further client query.
        host, port = ro2.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=5) as idle, idle.makefile("rb") as wire:
            auth = {"auth":{"username":current["username"],"token":current["token"]}}
            idle.sendall(b"OEHASHEQUIV 1.1\n\n" + json.dumps(auth).encode() + b'\n{"get-stream":null}\n')
            assert json.loads(wire.readline())["result"]
            assert json.loads(wire.readline()) == "ok"
            action("revoke", username=current["username"])
            assert wire.readline() == b""
        with client(ro, current) as c:
            denied(lambda: c.get_taskhash(METHOD, "a"))
        for mode in ("disabled","group","assignment","offline"):
            session = login(base)
            device = action("create", label="test")
            with client(ro,device) as a, client(ro2,device) as b:
                for reader in (a,b):
                    assert reader.get_unihash(METHOD, "a") == digest("a")
                state["mode"] = mode
                if mode == "offline":
                    action("create", 403, label="fail closed")
                limit = time.monotonic()+12
                while requests.get(url, headers=session, timeout=3).status_code == 200:
                    assert time.monotonic()<limit, "grant remained active"
                    time.sleep(0.25)
                for reader in (a,b):
                    denied(lambda: reader.get_unihash(METHOD, "a"))
                assert admin.report_unihash(mode, METHOD, digest(mode), digest(mode))["unihash"] == digest(mode)
                state["mode"] = "normal"
            if mode != "offline":
                session = login(base)
                with client(ro, device) as c:
                    denied(lambda: c.get_taskhash(METHOD, "a"))
        session = login(base)
        action("revoke-all")
        assert requests.get(url, headers=session, timeout=3).status_code == 401
        if not str(db).startswith("postgres"):
            with sqlite3.connect(db) as c:
                assert first["token"] not in "\n".join(c.iterdump())
                assert c.execute("SELECT count(*) FROM hs_audit WHERE action='deny'").fetchone()[0] >= 3
        print(f"{days}-day token issuance and rotation passed")
        print("OIDC, CSRF, WSS, Graph denial, stale data and live streams on two readers passed")


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1",0), Broker) as httpd, tempfile.TemporaryDirectory() as tmp:
        authority = f"http://127.0.0.1:{httpd.server_port}"
        threading.Thread(target=httpd.serve_forever,daemon=True).start()
        directory = Path(tmp)
        check(directory/"portal.sqlite",directory)
        if "TEST_POSTGRES" in os.environ:
            check(os.environ["TEST_POSTGRES"],directory)
        httpd.shutdown()
