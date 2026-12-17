"""Exercise real HTTP, signed OIDC, SCIM, policy decisions, and WSS using ephemeral keys."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import hashlib
import json
from http.client import HTTPConnection
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit, unquote
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import requests

from integration import ADMIN, METHOD, client, denied, digest, server

private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
principal = "build-user:17"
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
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/access":
            assert self.headers["Authorization"] == "Bearer fixture"
            request = json.loads(body)
            assert request["iss"] == authority + "/issuer"
            assert request["client_id"] == "portal" and request["sub"]
            if state["mode"] == "offline":
                return self.reply({}, 503)
            if state["mode"] == "redirect":
                return self.reply({"allowed":True}, 302)
            return self.reply({"allowed":state["mode"] == "normal"})
        form = parse_qs(body.decode())
        assert self.path == "/sign-in/exchange"
        assert self.headers["Authorization"].startswith("Basic ")
        pkce = hashlib.sha256(form["code_verifier"][0].encode()).digest()
        assert base64.urlsafe_b64encode(pkce).decode().rstrip("=") == state["challenge"]
        now = int(time.time())
        claims = dict(iss=authority + "/issuer", sub=state.get("other", principal),
                      aud="portal", iat=now, auth_time=now, exp=now+300, nonce=state["nonce"])
        mode = form["code"][0]
        if mode in ("nonce", "azp", "aud", "iss"):
            claims[mode] = "wrong"
        if mode == "no-sub":
            del claims["sub"]
        if mode == "expired":
            claims["exp"] = now-90
        key = private if mode != "signature" else rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.reply({"id_token": jwt.encode(claims, key, algorithm="RS256", headers={"kid":"a"})})

    def do_GET(self):
        if self.path == "/issuer/.well-known/openid-configuration":
            return self.reply({"issuer":authority+"/issuer",
                               "authorization_endpoint":authority+"/authorize",
                               "token_endpoint":authority+"/sign-in/exchange",
                               "jwks_uri":authority+"/public-keys"})
        if self.path == "/public-keys":
            return self.reply({"keys":[dict(public, kid="a", use="sig")]})
        assert self.headers["Authorization"] == "Bearer fixture"
        assert self.path.startswith("/scim/v2/Users/")
        mode = state["mode"]
        if mode == "offline":
            return self.reply({}, 503)
        if mode == "deleted":
            return self.reply({}, 404)
        user = unquote(self.path.rsplit("/", 1)[1])
        self.reply({"id":user, "active":mode != "disabled",
                    "groups":[] if mode == "group" else [{"value":"builders"}]},
                   302 if mode == "redirect" else 200)


PROXY = {"X-Real-IP":"192.0.2.2", "X-Forwarded-For":"192.0.2.2:3322"}


def login(base, code="ok"):
    r = requests.get(base+"/login", headers=PROXY, allow_redirects=False, timeout=5)
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert urlsplit(r.headers["location"]).path == "/authorize"
    assert q["code_challenge_method"] == ["S256"]
    state.update(nonce=q["nonce"][0], challenge=q["code_challenge"][0])
    cookie = r.headers["Set-Cookie"].split(";")[0]
    def callback():
        return requests.get(base+"/callback", params={"state":q["state"][0],"code":code},
                            headers={**PROXY, "Cookie":cookie}, allow_redirects=False, timeout=10)
    wrong = requests.get(base+"/callback", params={"state":"mismatch","code":code},
                         headers={**PROXY, "Cookie":cookie}, allow_redirects=False, timeout=5)
    assert wrong.status_code == 403
    r = callback()
    if code != "ok":
        assert r.status_code == 403 and callback().status_code == 403
        return
    assert r.status_code == 303 and callback().status_code == 403
    value = r.headers["Set-Cookie"]
    assert all(x in value for x in ("Secure", "HttpOnly", "SameSite=Lax"))
    assert "__Host-hs" in r.cookies and "__Host-hs-login" not in r.cookies
    h = {**PROXY, "Cookie":"__Host-hs=" + r.cookies["__Host-hs"]}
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
        mixed = enter(server(db, "--mixed-auth", env=common))
        personal = enter(server(db, "--managed-only", env=common))
        settings = {**common, "HS_ACCESS_MODE":"scim", "HS_ACCESS_URL":authority+"/scim/v2",
                    "HS_READER_GROUP":"builders", "HS_ACCESS_TOKEN":"fixture",
                    "HS_BITBAKE_ENDPOINT":ro, "HS_SYNC_PERIOD":"1", "HS_TEST_AUTHORITY":authority,
                    "HS_OIDC_ISSUER":authority+"/issuer", "HS_PORTAL_URL":"https://portal.invalid",
                    "HS_OIDC_CLIENT":"portal", "HS_OIDC_SECRET":"fixture",
                    "HS_ADMIN_SUBJECTS":json.dumps(["operator:17"])}
        # Exercise the binary default on SQLite and an explicit override on PostgreSQL.
        days = 90
        if str(db).startswith("postgres"):
            days = 100
            settings.update(HS_ACCESS_MODE="policy", HS_ACCESS_URL=authority+"/access")
            settings["HS_TOKEN_TTL_DAYS"] = str(days)
        settings["HS_TRUSTED_PROXY_IPS"] = json.dumps(["127.0.0.1"])
        ttl = days * 86400
        base = "http://" + enter(server(db, "--portal-bind", "127.0.0.1:0", env=settings))
        assert requests.get(base, headers=PROXY, timeout=5).status_code == 200
        assert requests.get(base+"/ready", headers=PROXY, timeout=5).status_code == 404
        assert requests.get(base+"/login", allow_redirects=False, timeout=5).status_code == 400
        # Expect/continue must decline an unsigned POST before reading JSON.
        conn = HTTPConnection(base.removeprefix("http://"), timeout=5)
        try:
            conn.putrequest("POST", "/api/devices")
            conn.putheader("X-Real-IP", PROXY["X-Real-IP"])
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", "2")
            conn.putheader("Expect", "100-continue")
            conn.endheaders()
            response = conn.getresponse()
            assert response.status == 403 and response.will_close
        finally:
            conn.close()
        # A bounded fixture checks that a second source can complete PKCE and consume its state.
        for n in range(33):
            r = requests.get(base+"/login", headers={"X-Real-IP":"192.0.2.1"},
                             allow_redirects=False, timeout=5)
            assert r.status_code == (303 if n < 32 else 429)
        for mode in ("nonce","azp","no-sub","aud","iss","signature","expired"):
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

        assert requests.post(url, headers={**PROXY, "Cookie":session["Cookie"]}, json={"action":"create"}, timeout=5).status_code == 403
        state["mode"] = "redirect"
        action("create", 403, label="refuse unexpected status")
        state["mode"] = "normal"
        first = action("create", label="laptop")
        listing = requests.get(url, headers=session, timeout=5)
        assert first["token"] not in listing.text
        assert listing.json()["ttl"] == ttl
        assert listing.json()["devices"][0]["expires"] == first["expires"]
        with client(mixed) as publisher, client(mixed, first) as reader:
            publisher.report_unihash("ci", METHOD, digest("ci"), digest("ci"))
            assert reader.get_unihash(METHOD, "ci") == digest("ci")
            assert reader.report_unihash("user", METHOD, digest("ci"), digest("other"))["unihash"] == digest("ci")
            assert publisher.get_unihash(METHOD, "user") is None
            denied(lambda: reader.refresh_token())
        # Authority is independent of the order in which users first sign in.
        users = base + "/api/admin/users"
        stats = base + "/api/stats"
        assert not listing.json()["admin"] and listing.json()["role"] == "reader"
        assert listing.json()["devices"][0]["scope"] == "read"
        assert requests.get(stats, headers=PROXY, timeout=5).status_code == 401
        assert requests.get(users, headers=session, timeout=5).status_code == 403
        action("create", 403, scope="write", label="forbidden")
        action("rotate", 403, username=first["username"], scope="write")
        state["other"] = "operator:17"
        operator = login(base)
        del state["other"]
        assert requests.get(url, headers=operator, timeout=5).json()["admin"]

        def roster():
            return requests.get(users, headers=operator, timeout=5).json()["users"]

        target = next(u for u in roster() if u["subject"] == principal)
        assert not target["admin"] and target["role"] == "reader"

        def assign(role, headers=operator, status=200):
            r = requests.post(users, headers=headers, json={"id":target["id"],"role":role}, timeout=8)
            assert r.status_code == status, r.status_code

        assign("publisher", session, 403)
        assign("publisher", {**PROXY, "Cookie": operator["Cookie"]}, 403)
        assign("admin", status=403)
        assign("publisher")
        assert requests.get(url, headers=session, timeout=5).json()["role"] == "publisher"
        assert next(u["role"] for u in roster() if u["subject"] == principal) == "publisher"
        # An existing token and a new unscoped token remain read-only.
        default = action("create", label="default")
        for device in (first, default):
            with client(mixed, device) as c:
                assert c.get_user()["permissions"] == ["@read"]
        write = action("create", label="publisher", scope="write")
        write = action("rotate", username=write["username"])
        with client(mixed, write) as c:
            assert c.get_user()["permissions"] == ["@read", "@report"]
            c.report_unihash("published", METHOD, digest("published"), digest("published"))
            assert admin.get_taskhash(METHOD, "published", True)["owner"] == write["username"]
            denied(lambda: c.new_user("forbidden", ["@all"]))
        with client(ro, write) as c:
            assert c.get_user()["permissions"] == ["@read"]
            c.report_unihash("blocked", METHOD, digest("blocked"), digest("blocked"))
            assert admin.get_unihash(METHOD, "blocked") is None
        with client(personal, write) as c:
            c.report_unihash_equiv("duplicate", METHOD, digest("published"))
            assert admin.get_unihash(METHOD, "duplicate") == digest("published")
            assign("reader")
            denied(lambda: c.get_taskhash(METHOD, "published"))
        with client(mixed, first) as c:
            assert c.get_unihash(METHOD, "published") == digest("published")
        assign("publisher")
        with client(mixed, write) as c:
            denied(lambda: c.get_taskhash(METHOD, "published"))
        assign("reader")
        action("create", 403, label="blocked", scope="write")
        action("revoke", username=default["username"])
        counts = requests.get(stats, headers=session, timeout=8).json()
        assert set(counts) == {"mappings","outputs","unihashes","methods","asOf"}
        assert counts["mappings"] >= 4 and counts["methods"] >= 1
        assert counts["outputs"] >= 3 and counts["unihashes"] >= 3
        if days == 90:
            assert (counts["mappings"], counts["outputs"], counts["unihashes"], counts["methods"]) == (4,3,3,1)
            with sqlite3.connect(db) as c:
                assert c.execute("SELECT count(*) FROM hs_audit WHERE action='grant-publisher'").fetchone()[0] == 2
        print("Role assignment, personal reports, read-only cap, demotion and hash counts passed")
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
        failures = ["disabled","group","deleted","offline"] if days == 90 else ["assignment","offline"]
        for mode in failures:
            session = login(base)
            if mode == failures[0]:
                assign("publisher")
                device = action("create", label="test", scope="write")
            else:
                device = action("create", label="test")
            with client(ro,device) as a, client(mixed,device) as b:
                for reader in (a,b):
                    assert reader.get_unihash(METHOD, "a") == digest("a")
                state["mode"] = mode
                if mode == "offline":
                    action("create", 403, label="fail closed")
                limit = time.monotonic()+12
                while requests.get(url, headers=session, timeout=3).status_code == 200:
                    assert time.monotonic()<limit, "grant remained active"
                    time.sleep(0.25)
                assert requests.get(stats, headers=session, timeout=5).status_code == 401
                for reader in (a,b):
                    denied(lambda: reader.get_unihash(METHOD, "a"))
                assert admin.report_unihash(mode, METHOD, digest(mode), digest(mode))["unihash"] == digest(mode)
                state["mode"] = "normal"
            if mode != "offline":
                session = login(base)
                assert requests.get(url, headers=session, timeout=5).json()["role"] == "reader"
                action("create", 403, label="lost access", scope="write")
                with client(ro, device) as c:
                    denied(lambda: c.get_taskhash(METHOD, "a"))
        session = login(base)
        action("revoke-all")
        assert requests.get(url, headers=session, timeout=3).status_code == 401
        if not str(db).startswith("postgres"):
            with sqlite3.connect(db) as c:
                assert first["token"] not in "\n".join(c.iterdump())
                assert c.execute("SELECT count(*) FROM hs_audit WHERE action='deny'").fetchone()[0] >= 3
        # A second worker shares the DB and starts a new subject with tiny limits.
        state["other"] = str(uuid.uuid4())
        limited = {**settings, "HS_TOKEN_CHANGES_PER_MINUTE":"4", "HS_DEVICE_ROWS":"1",
                   "HS_AUDIT_ROWS":"2", "HS_PROXY_HEADER":"x-forwarded-for"}
        address = "http://" + enter(server(db, "--portal-bind", "127.0.0.1:0", env=limited))
        for j in range(32):
            headers = {"X-Forwarded-For":f"203.0.113.{j}, 192.0.2.1:1234"}
            assert requests.get(address+"/login",headers=headers,allow_redirects=False,timeout=5).status_code == 303
        assert requests.get(address+"/login", headers=headers, allow_redirects=False, timeout=5).status_code == 429
        url=address+"/api/devices"
        session=login(address)
        old=action("create",label="old")
        action("revoke",username=old["username"])
        replacement=action("create",label="replacement")
        assert old["username"] != replacement["username"]
        action("rotate",username=replacement["username"])
        action("rotate",403,username=replacement["username"])
        action("revoke",username=replacement["username"])
        assert requests.get(url,headers=session,timeout=5).json()["devices"] == []
        del state["other"]
        print("Proxy attribution, state preservation, durable token limits and revocation passed")
        print(f"{days}-day token issuance and rotation passed")
        print(settings["HS_ACCESS_MODE"], "OIDC, CSRF, WSS, revocation, stale data and mixed access passed")


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1",0), Broker) as httpd, tempfile.TemporaryDirectory() as tmp:
        authority = f"http://127.0.0.1:{httpd.server_port}"
        threading.Thread(target=httpd.serve_forever,daemon=True).start()
        directory = Path(tmp)
        check(directory/"portal.sqlite",directory)
        if "TEST_POSTGRES" in os.environ:
            check(os.environ["TEST_POSTGRES"],directory)
        httpd.shutdown()
