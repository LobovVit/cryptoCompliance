#!/usr/bin/env python3
"""Check relative file links in Git-visible Markdown without contacting external sites."""

import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote

DESTINATION = r"<([^<>\n]+)>|((?:\\.|\([^()\s]*\)|[^\s()])+)"
INLINE = re.compile(
    r"(?<!\\)\]\(\s*(?:" + DESTINATION + r''')(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*\)'''
)
REFERENCE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(?:" + DESTINATION + r")")
CODE = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
PUNCTUATION_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
DRIVE = re.compile(r"^[a-z]:[/\\]", re.IGNORECASE)


def links(markdown):
    fence = ""
    for number, line in enumerate(markdown.splitlines(), 1):
        marker = FENCE.match(line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
            continue
        if marker:
            fence = marker[1]
            continue
        line = CODE.sub("", line)
        reference = REFERENCE.match(line)
        matches = [reference] if reference else INLINE.finditer(line)
        for match in matches:
            yield number, PUNCTUATION_ESCAPE.sub(r"\1", match[1] or match[2])


def check_target(root, document, target):
    if target.lower().startswith("file:") or DRIVE.match(target):
        return "use a repository-relative link"
    if target.startswith("//") or SCHEME.match(target):
        return None
    path = unquote(re.split(r"[?#]", target, maxsplit=1)[0])
    if not path:
        return None
    if path.startswith(("/", "\\")) or DRIVE.match(path):
        return "use a repository-relative link"

    destination = document.parent / path
    try:
        resolved = destination.resolve()
        if not resolved.is_relative_to(root):
            return "target is outside the repository"
        if not destination.exists():
            return "target does not exist"
        # Check the spelling used in the link even on a case-insensitive filesystem.
        current = document.parent
        for part in Path(path).parts:
            if part == "..":
                current = current.parent
            else:
                if part not in os.listdir(current):
                    return "target case does not match"
                current /= part
    except (OSError, ValueError, RuntimeError):
        return "target is not a valid path"
    return ""


def main():
    root = Path(__file__).resolve().parent.parent
    entries = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root
    )
    files = sorted({root / os.fsdecode(name) for name in entries.split(b"\0") if name.lower().endswith(b".md")})
    count = 0
    errors = []
    for document in files:
        if not document.is_file():
            continue
        for number, target in links(document.read_text(encoding="utf-8")):
            result = check_target(root, document, target)
            if result is not None:
                count += 1
            if result:
                errors.append(f"{document.relative_to(root)}:{number}: {target} ({result})")
    if errors:
        print("Broken or nonportable documentation links:\n" + "\n".join(errors), file=sys.stderr)
        return 1
    print(f"PASS: {count} local file links in {sum(document.is_file() for document in files)} Markdown documents")
    return 0


if __name__ == "__main__":
    sys.exit(main())
