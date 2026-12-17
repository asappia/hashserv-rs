from contextlib import contextmanager, ExitStack
import os
import subprocess
import time
import socket
from integration import client, ADMIN, port, digest, METHOD


@contextmanager
def service(name):
    address = port()
    local = address.split(":")[1]
    with subprocess.Popen(["kubectl","port-forward","service/"+name,local+":8686"],
                          stdout=subprocess.DEVNULL) as p:
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1",int(local)),timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError(name)
            yield "ws://" + address
        finally:
            p.terminate()


ADMIN["HASHSERVER_ADMIN_PASSWORD"] = os.environ["CI_ADMIN"]
with ExitStack() as stack:
    enter = stack.enter_context
    writer = enter(service("local-hashserv-writer"))
    admin = enter(client(writer))
    user = admin.new_user("ci-read", ["@read"])
    admin.report_unihash("a",METHOD,digest("out"),digest("u"))
    for name in ("local-hashserv-reader", "remote-hashserv-shared"):
        endpoint = enter(service(name))
        reader = enter(client(endpoint, user))
        assert reader.get_unihash(METHOD,"a") == digest("u")
        assert reader.report_unihash("b",METHOD,digest("out"),digest("v"))["unihash"] == digest("u")
        assert admin.get_unihash(METHOD,"b") is None
    with client(endpoint) as shared:
        shared.report_unihash("c", METHOD, digest("new"), digest("new"))
        assert admin.get_unihash(METHOD, "c") == digest("new")
    print("Paired and single-server Helm deployments passed read and write isolation checks")
