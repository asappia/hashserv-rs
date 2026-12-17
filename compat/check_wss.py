#!/usr/bin/env python3
"""Check the exact WSS address lookup with a temporary certificate on loopback."""
import asyncio
import contextlib
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import json
from urllib.parse import urlsplit
from probe import start, check, BIN, throwaway_env, hashserv, digest, METHOD
import argparse

async def main(binary, folder):
    cert, key = folder/"fixture.pem",folder/"fixture.key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1",
                    "-keyout",str(key),"-out",str(cert)],cwd=folder,check=True,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert),str(key))
    async def relay(reader,writer):
        try:
            while data:=await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()
    async def connection(reader,writer):
        upstream,sender=await asyncio.open_connection("127.0.0.1",local_port)
        await asyncio.gather(relay(reader,sender),relay(upstream,writer))
    async def cli():
        child=await asyncio.create_subprocess_exec(sys.executable,str(BIN/"bitbake-hashclient"),
            "--address",address,"get-user",cwd=folder,env=env,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            out,_=await asyncio.wait_for(child.communicate(),timeout=25)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
        return (child.returncode, out)
    with contextlib.ExitStack() as stack:
        bootstrap=secrets.token_hex(32)
        rw=stack.enter_context(start(binary,folder,"ws",bootstrap))
        async with await hashserv.create_async_client(rw,"operator",bootstrap) as admin:
            account=await admin.new_user("reader",["@read"])
            await admin.report_unihash(digest("t1"),METHOD,digest("o1"),digest("u1"))
        ro=stack.enter_context(start(binary,folder,"ws"))
        local_port=urlsplit(ro).port
        async with await asyncio.start_server(connection,"127.0.0.1",0,ssl=ctx) as gateway:
            address=f"wss://127.0.0.1:{gateway.sockets[0].getsockname()[1]}/ws"
            env=throwaway_env(folder)
            env["SSL_CERT_FILE"]=str(cert)
            f=folder/".netrc"
            def write_entry(machine):
                with f.open("w") as stream:
                    f.chmod(0o600)
                    stream.write(f"machine {machine} login reader password {account['token']}\n")
            write_entry("127.0.0.1")
            status,out=await cli()
            check(status!=0 and b'@read' not in out,"Bare host unexpectedly authenticated")
            write_entry(address)
            status,out=await cli()
            check(status==0 and b'reader' in out and b'@read' in out,"WSS CLI exact address failed")
            f.unlink()
            os.environ["SSL_CERT_FILE"]=str(cert)
            async with await hashserv.create_async_client(address,"reader",account['token']) as cli_user:
                got=await cli_user.get_unihash(METHOD,digest("t1"))
                check(got==digest("u1"),"WSS lookup failed")
            print(json.dumps({"scheme":"wss","path":"/ws","verified_test_certificate":True,
              "netrc_host_only_rejected":True,"netrc_exact_get_user":True,"stream_lookup":True}))
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server",type=Path,default=BIN/"bitbake-hashserv")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hashserv-wss-") as d:
        asyncio.run(main(args.server.resolve(strict=True),Path(d)))
