#!/usr/bin/env python3
"""Exercise a disposable shared SQLite pair with the reference BitBake client.

The only optional target is a local executable with the bitbake-hashserv CLI.
No external host, user-supplied secret or existing database is accepted.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import hashserv
from bb.asyncrpc import InvokeError

BIN = Path(hashserv.__file__).resolve().parents[2] / "bin"
METHOD = "fixture.v1"

def check(ok, description):
    if not ok:
        raise AssertionError(description)

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def throwaway_env(directory):
    return {"PATH":os.environ["PATH"], "HOME":str(directory), "LANG":"C.UTF-8",
            "PYTHONNOUSERSITE":"1", "NO_PROXY":"127.0.0.1,localhost"}

@contextlib.contextmanager
def start(binary, directory, transport, admin_secret=None):
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port = s.getsockname()[1]
    address = ("ws://" if transport == "ws" else "") + f"127.0.0.1:{port}"
    env = throwaway_env(directory)
    cmd = [str(binary), "--bind",address,"--database",str(directory/"fixture.sqlite"),
           "--anon-perms","@none"]
    if admin_secret:
        env.update(HASHSERVER_ADMIN_USER="operator",HASHSERVER_ADMIN_PASSWORD=admin_secret)
    else:
        cmd.append("--read-only")
    with subprocess.Popen(cmd,cwd=directory,env=env,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as p:
        try:
            for _ in range(200):
                if p.poll() is not None:
                    raise RuntimeError("Disposable server exited at startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("Server did not bind on loopback")
            yield address
        finally:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

def run(binary, transport, expect):
    with tempfile.TemporaryDirectory(prefix="hashserv-test-") as temp, contextlib.ExitStack() as stack:
        directory = Path(temp)
        bootstrap = secrets.token_hex(32)
        rw = stack.enter_context(start(binary,directory,transport,bootstrap))
        admin = stack.enter_context(hashserv.create_client(rw,"operator",bootstrap))
        user = admin.new_user("reader", ["@read"])
        writer = admin.new_user("builder", ["@read","@report"])
        ro = stack.enter_context(start(binary,directory,transport))
        def authenticated(endpoint, account):
            return hashserv.create_client(endpoint, account["username"], account["token"])
        with hashserv.create_client(ro) as guest:
            try:
                guest.get_taskhash(METHOD, digest("t1"))
            except InvokeError:
                pass
            else:
                raise AssertionError("Unauthenticated query should fail")
        netrc = directory/".netrc"
        with netrc.open("x") as f:
            netrc.chmod(0o600)
            f.write(f"machine {ro} login reader password {user['token']}\n")
        cli = subprocess.run([sys.executable,str(BIN/"bitbake-hashclient"),"--address",ro,"get-user"],
            cwd=directory,env=throwaway_env(directory),capture_output=True,timeout=20,text=True)
        check(cli.returncode==0 and "reader" in cli.stdout and "@read" in cli.stdout,
              "bitbake-hashclient get-user did not authenticate with .netrc")
        netrc.unlink()
        wr = stack.enter_context(authenticated(rw,writer))
        rd = stack.enter_context(authenticated(ro,user))
        t1,t2,t3,o1,o2,u1,u2 = map(digest,("t1","t2","t3","o1","o2","u1","u2"))
        saved = wr.report_unihash(t1,METHOD,o1,u1,{"owner":"ignored","PN":"test"})
        check(saved["unihash"]==u1,"First report")
        check(rd.get_taskhash(METHOD,t1,True)["owner"]=="builder","Owner attribution")
        check(rd.report_unihash(t2,METHOD,o1,u2)["unihash"]==u1,"Read-only report hit")
        check(rd.report_unihash(t3,METHOD,o2,u2)["unihash"]==u2,"Read-only report miss")
        check(wr.get_unihash_batch([(METHOD,k) for k in (t1,t2,t3,t1)])==[u1,None,None,u1],
              "Read-only isolation or stream order")
        check(rd.get_unihash(METHOD,t1)==u1,"Open a read stream")
        admin.delete_user("reader")
        try:
            continued = rd.get_unihash(METHOD,t1)
            check(continued==u1,"Unexpected miss on a known key after user deletion")
            old = "allowed"
        except (InvokeError,ConnectionError):
            old = "denied"
        with authenticated(ro,user) as fresh:
            try:
                fresh.get_taskhash(METHOD,t1)
            except InvokeError:
                fresh_denied = True
            else:
                fresh_denied = False
        check(fresh_denied,"Deleted user's new authentication should fail")
        result = dict(transport=transport,netrc_get_user=True,anonymous_data_denied=True,
                      owner_from_login=True,read_only_hit_and_miss=True,read_only_no_insert=True,
                      ordered_batch=True,after_deletion_existing_stream=old,
                      after_deletion_new_connection="denied")
        print(json.dumps(result,sort_keys=True), flush=True)
        check(old==expect,"Unexpected immediate post-delete behavior for this profile")

if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server",type=Path,default=BIN/"bitbake-hashserv")
    p.add_argument("--expect-open",choices=["allowed","denied"],default="allowed",
                   help="Expected result of the immediate post-delete query")
    args=p.parse_args()
    for transport in ("tcp","ws"):
        run(args.server.resolve(strict=True),transport,args.expect_open)
