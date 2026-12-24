#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Check the handbook articles (Git is the source, man.bashclub.org shows them, built by the workflow man).

  check.py list                  all articles in the order of the handbook: file, parent (the _index.md of the
                                 section, - for a section), title
  check.py check <file>          header with title, no heading of the first level, links to other articles point
                                 to existing files
  check.py blocks <file> [<n>]   the bash blocks of an article (numbered), or only block n, to run them word by
                                 word in a test container or on a test machine

The anchors of the links are checked when the site is built (mkdocs build --strict, workflow man).
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
LINK = re.compile(r"\]\((?!https?://|#|mailto:)([^)#\s]+\.md)(#[^)\s]*)?\)")


def fail(message):
    sys.exit(message)


def read(path):
    """header (dict) and text of an article"""
    with open(path, encoding="utf-8") as f:
        content = f.read()
    m = re.match(r"---\n(.*?)\n---\n", content, re.S)
    if not m:
        fail(f"{rel(path)}: no header (--- title: … ---)")
    head = {}
    for line in m.group(1).splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        head[key.strip()] = value
    if not head.get("title"):
        fail(f"{rel(path)}: no title")
    return head, content[m.end():].lstrip("\n")


def articles():
    """(path, parent path or None) in the order of the handbook"""
    result = []
    for section in sorted(d for d in os.listdir(ROOT) if re.match(r"\d+-", d) and os.path.isdir(os.path.join(ROOT, d))):
        index = os.path.join(ROOT, section, "_index.md")
        if not os.path.isfile(index):
            fail(f"{section}: no _index.md")
        result.append((index, None))
        for name in sorted(n for n in os.listdir(os.path.join(ROOT, section)) if re.match(r"\d+-.*\.md$", n)):
            result.append((os.path.join(ROOT, section, name), index))
    return result


def rel(path):
    return os.path.relpath(path, ROOT)


def check(path):
    text = read(path)[1]
    if re.match(r"# ", text):
        fail(f"{rel(path)}: the text must not start with a heading of the first level, the title comes from the header")
    for m in LINK.finditer(text):
        target = os.path.normpath(os.path.join(os.path.dirname(path), m.group(1)))
        if not os.path.isfile(target):
            fail(f"{rel(path)}: link to a missing file {m.group(1)}")


def blocks(path):
    """the bash code blocks of an article"""
    return re.findall(r"^```bash\n(.*?)^```", read(path)[1], re.S | re.M)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "list":
        for path, parent in articles():
            print("\t".join([rel(path), rel(parent) if parent else "-", read(path)[0]["title"]]))
    elif len(sys.argv) >= 3 and sys.argv[1] == "check":
        check(os.path.abspath(sys.argv[2]))
    elif len(sys.argv) >= 3 and sys.argv[1] == "blocks":
        found = blocks(os.path.abspath(sys.argv[2]))
        if len(sys.argv) >= 4:
            sys.stdout.write(found[int(sys.argv[3]) - 1])
        else:
            for n, block in enumerate(found, 1):
                print(f"### {n}\n{block}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
