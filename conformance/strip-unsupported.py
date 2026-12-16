#!/usr/bin/env python3
"""Remove from the conformance case protos the messages that protobuf-c cannot make:
those with groups or delimited encoding (features.message_encoding = DELIMITED).
A file that is only such messages (groups_*.proto) is removed.

usage: strip-unsupported.py CASES-DIR     (changes the files; lists what it removed)
"""
import os
import re
import sys


def top_level_messages(text):
    """(start, end) of each `message X { ... }` at brace depth 0, comments before it kept."""
    out = []
    i = 0
    depth = 0
    start = None
    n = len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if depth == 0 and text.startswith("message ", i) and (i == 0 or text[i - 1] in "\n\t "):
            start = i
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0 and start is not None:
                out.append((start, i + 1))
                start = None
        i += 1
    return out


def main(cases):
    for root, _, files in os.walk(cases):
        for f in files:
            if not f.endswith(".proto"):
                continue
            path = os.path.join(root, f)
            text = open(path).read()
            removed = []
            for (a, b) in reversed(top_level_messages(text)):
                body = text[a:b]
                if re.search(r"\bgroup\b|DELIMITED|message_encoding", body):
                    removed.append(body.split("{")[0].strip())
                    text = text[:a] + text[b:]
            if removed:
                if not top_level_messages(text) and "groups" in f:
                    os.remove(path)
                    print("removed file", path[len(cases) + 1:])
                    continue
                open(path, "w").write(text)
                for r in removed:
                    print("removed", path[len(cases) + 1:], r)


main(sys.argv[1])
