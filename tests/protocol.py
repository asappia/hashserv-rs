"""Boundary frames, wire errors and streamed replies over real sockets."""
import json
from pathlib import Path
import socket
import tempfile
from integration import digest, server


def connect(addr):
    host, port = addr.rsplit(":", 1)
    return socket.create_connection((host.strip("[]"), int(port)), timeout=5)


def read(io):
    line = io.readline()
    assert line, "unexpected disconnect"
    reply = json.loads(line)
    if reply == {"chunk-stream":None}:
        parts = []
        while True:
            line = io.readline()
            assert line
            if line == b"\n":
                break
            parts.append(line[:-1])
        return json.loads(b"".join(parts))
    return reply


def test(addr):
    with connect(addr) as sock:
        sock.sendall(b"OEHASHEQUIV 2.0\n\n")
        assert sock.recv(1) == b""
    with connect(addr) as sock, sock.makefile("rb") as io:
        sock.sendall(b"OEHASHEQUIV 1.1\nneeds-headers: true\n\n")
        assert io.readline() == b"\n"
        for length in (32766, 32767, 32768, 140000):
            task = str(length)
            data = dict(method="m",taskhash=task,outhash=task,unihash=digest(task),outhash_siginfo="")
            data["outhash_siginfo"] = "X" * (length - len(json.dumps({"report":data})))
            text = json.dumps({"report":data}).encode()
            assert length == len(text)
            if length >= 32767:
                sock.sendall(b'{"chunk-stream": null}\n')
                for i in range(0,length,32766):
                    sock.sendall(text[i:i+32766] + b"\n")
                sock.sendall(b"\n")
            else:
                sock.sendall(text+b"\n")
            assert read(io)["unihash"] == digest(task)
            sock.sendall(json.dumps({"get":{"method":"m","taskhash":task,"all":True}}).encode()+b"\n")
            assert read(io)["outhash_siginfo"] == data["outhash_siginfo"]
        data.update(taskhash="unicode",outhash="new",outhash_siginfo="ñ☃📦 " * 8000)
        sock.sendall(b'{"chunk-stream":null}\n')
        text = json.dumps({"report":data}, ensure_ascii=False)
        for i in range(0,len(text),4096):
            sock.sendall(text[i:i+4096].encode()+b"\n")
        sock.sendall(b'\n{"get":{"method":"m","taskhash":"unicode","all":true}}\n')
        assert read(io)["taskhash"] == "unicode"
        assert read(io)["outhash_siginfo"] == data["outhash_siginfo"]
        sock.sendall(b'{"get-stream":null}\nm absent\nm 32767\nEND\n{"ping":{}}\n')
        assert read(io) == "ok"
        assert io.readline() == b"\n"
        assert io.readline().strip().decode() == digest("32767")
        assert io.readline().strip() == b"ok"
        assert read(io) == {"alive":True}
        sock.sendall(b'{"reset-stats":null}\n{"get-stats":null}\n')
        assert read(io)["requests"]["num"] > 0
        assert read(io)["requests"]["num"] == 1


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for i, address in enumerate(("127.0.0.1:0","[::1]:0")):
            with server(Path(tmp)/str(i), "--anon-perms", "@read,@report,@db-admin", address=address) as addr:
                test(addr)
        print("IPv4, IPv6, headers, stream transitions, chunks and UTF-8 passed")
