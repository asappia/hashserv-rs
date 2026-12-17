# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Finish the two standalone rustdoc trees and validate their local links."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class CheckLinks(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.page = page

    def handle_starttag(self, tag, attrs):
        if tag not in {"a", "link", "script", "img"}:
            return
        values = dict(attrs)
        ref = values.get("href") or values.get("src") or ""
        url = urlsplit(ref)
        if url.scheme in {"https", "http", "mailto", "javascript"} or not url.path:
            return
        path = self.page.parent / unquote(url.path)
        if path.is_dir():
            path = path / "index.html"
        if not path.is_file():
            raise ValueError(f"Broken link from {self.page} to {ref}")


# With --no-deps, rustdoc copies blanket impl comments without their crate
# context. Resolve only the known tracing links, leaving the source view intact.
tracing = "https://docs.rs/tracing/latest/tracing/"
links = {
    "dispatcher#setting-the-default-subscriber": "dispatcher/index.html#setting-the-default-subscriber",
    "super::Subscriber": "trait.Subscriber.html",
    "super::Span::current()": "struct.Span.html#method.current",
    "crate::Span": "struct.Span.html",
}
for target in ("model", "server"):
    root = Path("target/site/api") / target
    # Rustdoc's Help and Settings pages link back to the directory root.
    index = root / "index.html"
    if not index.exists():
        index.write_text(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="refresh" content="0;url=hashserv_rs/index.html">'
            '<title>hashserv-rs</title><a href="hashserv_rs/index.html">Rust documentation</a>'
            '<p>Copyright © 2026 Alessandro Sappia</p></html>\n'
        )
    for page in root.rglob("*.html"):
        content = page.read_text()
        if page.is_relative_to(root / "hashserv_rs"):
            original = content
            for old, new in links.items():
                content = content.replace(f'href="{old}"', f'href="{tracing}{new}"')
            if content != original:
                page.write_text(content)
        CheckLinks(page).feed(content)
    print(f"Local rustdoc links checked for {target}")
