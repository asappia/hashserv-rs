# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Stage a small, explicit set of public inputs. Run from the repository root."""
import csv
from pathlib import Path
import re
import shutil

stage = Path("target/guide-src")
if stage.exists():
    shutil.rmtree(stage)
shutil.copytree("docs/guide", stage)
images = stage / "screens"
images.mkdir()
for name in ("1440-login", "1440-create", "1440-devices", "390-devices",
             "1440-admin", "1440-publisher"):
    shutil.copyfile(f"target/screenshots/guide-{name}.png", images / f"{name}.png")

# Keep operational instructions and public sample configuration in one place.
for name in ("identity.md", "single-values.yaml", "portal-values.yaml", "mixed-values.yaml",
             "personal-values.yaml", "split-values.yaml", "external-values.yaml",
             "grants.sql", "dashboard.json", "aks-ingress.yaml", "aks-traefik.yaml"):
    path = Path("deploy") / name
    (stage / path).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, stage / path)
chart = Path("charts/hashserv-rs/values.yaml")
(stage / chart).parent.mkdir(parents=True)
shutil.copyfile(chart, stage / chart)
shutil.copyfile("deploy/README.md", stage / "deploy/index.md")

# Test code and CI configuration stay in the repository.
repo = "https://github.com/asappia/hashserv-rs"
def source_link(match):
    if match[1].startswith(("https://", "http://", "#")):
        return match[0]
    path = (Path("tests") / match[1]).resolve().relative_to(Path.cwd())
    if not path.exists():
        raise FileNotFoundError(path)
    kind = "tree" if path.is_dir() else "blob"
    return f"]({repo}/{kind}/main/{path})"

(stage / "tests").mkdir()
inventory = Path("tests/README.md").read_text()
(stage / "tests/index.md").write_text(re.sub(r"\]\(([^)]+)\)", source_link, inventory))

# Generate a searchable reference from the same matrix used for compatibility.
with Path("compat/Protocol_matrix.csv").open(newline="") as matrix:
    rows = list(csv.reader(matrix))[1:]
assert len(rows) == len({row[0] for row in rows}) == 26
with (stage / "protocol.md").open("w") as out:
    print("# BitBake RPCs\n", file=out)
    print("The OEHASHEQUIV 1.1 matrix targets BitBake 2.20.0. The reader and writer "
          "columns describe upstream command registration. Authentication and token "
          "scope can further restrict a command.\n", file=out)
    print("| Command | Reader | Writer | Permission |\n|---|---|---|---|", file=out)
    for op, reader, writer, permission, *_ in rows:
        print(f"| [`{op}`](#{op}) | {reader} | {writer} | {permission} |", file=out)
    for op, _, _, permission, request, reply, checks in rows:
        print(f"\n## {op}\n\n**Request** `{request}`  \n**Reply** `{reply}`  "
              f"\n**Access** {permission}\n\n{checks}", file=out)
