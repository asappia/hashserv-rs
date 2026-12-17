# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Smoke-test the static site using the GitHub project Pages URL layout."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit, unquote

from playwright.sync_api import sync_playwright, expect

site = Path("target/site").resolve()
output = Path("target/guide-preview")
output.mkdir(exist_ok=True)
prefix = "/hashserv-rs/"
pages = ["", "migration/", "security/", "quickstart/", "tokens/", "roles/", "deploy/", "deploy/identity/",
         "rust/", "protocol/", "tests/"]
references = {
    "api/hashserv_rs/": "rpc/index.html",
    "api/hashserv_model/": "struct.Store.html",
}
assert len(list((site / "screens").glob("*.png"))) == 6
assert not any(path.is_symlink() for path in site.rglob("*"))
assert not any(path.name.endswith(("-issued.png", "-long-label.png")) for path in site.rglob("*"))


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def check_links(page):
    links = page.locator("a[href], img[src], script[src], link[rel=stylesheet]")
    for link in links.evaluate_all("els => els.map(e => e.href || e.currentSrc || e.src)"):
        url = urlsplit(link)
        if url.hostname != "127.0.0.1":
            continue
        assert url.path.startswith(prefix), (page.url, link)
        path = site / unquote(url.path[len(prefix):])
        if path.is_dir():
            path = path / "index.html"
        assert path.is_file(), (page.url, link)
        if url.fragment and url.path == urlsplit(page.url).path:
            assert page.evaluate("id => !!document.getElementById(id)", unquote(url.fragment)), link


def check(browser, base, width):
    page = browser.new_page(viewport={"width": width, "height": 940})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("response", lambda r: errors.append(r.url) if r.status >= 400 else None)
    page.on("request", lambda r: errors.append(r.url) if not r.url.startswith(base)
            and r.url.startswith(("http:", "https:")) else None)
    for route in [*pages, *references]:
        response = page.goto(base + route)
        assert response.ok, route
        expect(page.locator("body")).to_contain_text("2026 Alessandro Sappia")
        if route in references:
            item = references[route]
            expect(page.locator(f'main a[href="{item}"]').first).to_be_visible()
            continue
        if width == 1280:
            check_links(page)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), route
        assert page.evaluate("Array.from(document.images).every(i => i.naturalWidth > 0)"), route
        if route == "migration/":
            article = page.locator("article")
            for term in ("--migrate-only", "--no-migrate", "get-user", "Rollback"):
                expect(article).to_contain_text(term)
        if route == "tokens/":
            image = page.locator(".device-shot img").evaluate("img => img.currentSrc")
            assert image.endswith("390-devices.png" if width == 390 else "1440-devices.png")
        if route in ("", "tokens/", "roles/", "rust/"):
            name = route.rstrip("/") or "overview"
            page.screenshot(path=output/f"{name}-{width}.png", full_page=True)
    assert not errors, errors
    page.close()
    print(f"{width}px: guide, screenshots and both Rust references passed")


with TemporaryDirectory() as root, sync_playwright() as pw:
    (Path(root) / "hashserv-rs").symlink_to(site, target_is_directory=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=root))
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        chrome = shutil.which("google-chrome") or shutil.which("chromium")
        browser = pw.chromium.launch(executable_path=chrome)
        for width in (1280, 390):
            check(browser, f"http://127.0.0.1:{server.server_port}{prefix}", width)
        browser.close()
    finally:
        server.shutdown()
        server.server_close()
