# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Run an original BitBake client through Traefik on an ephemeral Linux runner."""
from pathlib import Path
from websockets.sync.client import connect
from websockets.exceptions import InvalidStatus
import subprocess
import tempfile
import time

from integration import ADMIN, METHOD, client, digest, port, server

# Official Traefik 3.8.2 multi-platform image.
IMAGE = "traefik@sha256:941d9c397e4e3a22376d0c7d188c441375f42ff6314330a67ab9ea5a21c32968"


def check(directory):
    # The client enters over IPv6 and the trusted proxy uses IPv4 to reach
    # the backend. No external listener, forwarded header fixture or cloud DB.
    frontend = int(port().split(":")[1])
    settings = {**ADMIN, "HS_TRUSTED_PROXY_IPS": '["127.0.0.1"]',
                "HS_PROXY_HEADER": "x-forwarded-for", "HS_PENDING_PER_IP": "1"}
    with server(directory/"fixture.sqlite", address="ws://127.0.0.1:0", env=settings) as addr:
        route = directory/"dynamic.yml"
        route.write_text(f"""http:
  routers:
    bitbake:
      entryPoints: [bitbake]
      rule: PathPrefix(`/`)
      service: hashserv
  services:
    hashserv:
      loadBalancer:
        servers:
          - url: "{addr.replace('ws://', 'http://')}"
""")
        route.chmod(0o644)
        cid = subprocess.check_output([
            "docker", "run", "-d", "--read-only", "--cap-drop=ALL", "--network=host",
            "--security-opt=no-new-privileges", "--user=65532:65532",
            "-v", f"{route}:/dynamic.yml:ro", IMAGE,
            f"--entrypoints.bitbake.address=[::1]:{frontend}",
            "--providers.file.filename=/dynamic.yml", "--providers.file.watch=false",
            "--global.checknewversion=false", "--global.sendanonymoususage=false",
        ], text=True).strip()
        try:
            # The entry point can start accepting TCP before routes are ready.
            endpoint = f"ws://[::1]:{frontend}/ws"
            for _ in range(100):
                try:
                    with connect(endpoint, open_timeout=1, close_timeout=1, proxy=None):
                        break
                except (OSError, InvalidStatus):
                    time.sleep(0.1)
            else:
                raise TimeoutError("Traefik startup")
            with client(endpoint) as c:
                task, out, uni = map(digest, ("task", "output", "result"))
                assert c.report_unihash(task, METHOD, out, uni)["unihash"] == uni
                assert c.get_unihash_batch([(METHOD, task), (METHOD, "missing")]) == [uni, None]
            print("Traefik WebSocket upgrade, native BitBake login, report and batch passed")
        except Exception:
            subprocess.run(["docker", "logs", "--tail=15", cid], check=False)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", cid], check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        check(Path(temp))
