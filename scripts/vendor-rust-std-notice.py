#!/usr/bin/env python3
"""Refresh scripts/spdx-texts/vendored/rust-std-COPYRIGHT-library.txt (Contract 07 R1, notices).

Converts the active toolchain's share/doc/rust/COPYRIGHT-library.html (the copyright notices of the
Rust standard library, which is linked into every binary) to plain text and records the rustc
version. The page repeats the same licence text under hundreds of files; byte-identical texts are
grouped ("Std text N") the way the crate texts are, while every package header (name, URL, authors,
licence) and every file entry is kept. The generator reads the committed text, so its output does not depend on the machine.
Run this when the pinned toolchain changes, then regenerate THIRD_PARTY_NOTICES.
"""
import hashlib
import html
import html.parser
import re
import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent / "spdx-texts" / "vendored" / "rust-std-COPYRIGHT-library.txt"
BLOCKS = {"p", "div", "br", "li", "h1", "h2", "h3", "pre", "tr", "details", "summary"}


class Text(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        if tag in BLOCKS:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip -= 1
        if tag in BLOCKS:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()


DETAILS = re.compile(
    r"<details>\s*<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>\s*</details>", re.DOTALL
)


def group_texts(page):
    """Replace each <details> block with a reference token; return (page, ordered texts)."""
    texts, index = [], {}

    def ref(match):
        name = html.unescape(match.group(1)).strip()
        body = html.unescape(match.group(2)).replace("\r\n", "\n").strip("\n")
        key = hashlib.sha256(body.encode()).hexdigest()
        if key not in index:
            index[key] = len(texts) + 1
            texts.append(body)
        return f"<p>\x00    {name}: Std text {index[key]}\x00</p>"

    return DETAILS.sub(ref, page), texts


def main():
    version = run("rustc", "-V")
    source = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust/COPYRIGHT-library.html"
    page, texts = group_texts(source.read_text())
    parser = Text()
    parser.feed(page)
    body = re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t]+\n", "\n", "".join(parser.out).replace("\x00", ""))).strip()
    parts = [f"Source: share/doc/rust/COPYRIGHT-library.html of the toolchain {version}", "", body, ""]
    for n, text in enumerate(texts, 1):
        parts += ["", f"--- Std text {n}", "", text]
    OUT.write_text("\n".join(parts) + "\n")
    print(f"wrote {OUT} ({version}, {len(texts)} distinct texts)")


if __name__ == "__main__":
    main()
