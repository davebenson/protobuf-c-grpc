#!/usr/bin/env python3
"""Run the protovalidate harness against an executor and sort the failures by cause.

usage: classify.py HARNESS EXECUTOR [--list CAUSE]

Causes are what this implementation does not do (yet): CEL, string formats, patterns,
well-known-type rules, and what protobuf-c cannot represent (groups / delimited
encoding). Anything else is `UNEXPLAINED`, and is a bug.
"""
import collections
import re
import subprocess
import sys


def cause(suite, name, rule_ids, got):
    text = name + " " + " ".join(rule_ids) + " " + got
    if "not in this executor" in got:
        return "protobuf-c: groups / delimited encoding"
    if suite in ("custom_rules", "predefined_rules") or suite.startswith("library/"):
        return "CEL (custom and predefined rules, the CEL library)"
    if suite.startswith("standard_rules/well_known_types/") and not suite.endswith("wrapper"):
        return "well-known type rules (Any, Duration, Timestamp, FieldMask)"
    if re.search(r"pattern", text):
        return "string.pattern (regex)"
    if re.search(r"string\.(email|hostname|ip|ipv4|ipv6|uri|uri_ref|address|uuid|tuuid|ulid|"
                 r"host_and_port|protobuf_fqn|protobuf_dot_fqn|well_known_regex|ip_prefix|"
                 r"ipv4_prefix|ipv6_prefix|ipv4_with_prefixlen|ipv6_with_prefixlen)|bytes\.(ip|ipv4|ipv6|uuid)|"
                 r"well_known_regex|strict", text):
        return "string / bytes formats (email, uri, ip, uuid, ...)"
    if re.search(r"(^|\s|')(any|duration|timestamp|field_mask)\.", text):
        return "well-known type rules (Any, Duration, Timestamp, FieldMask)"
    if re.search(r"ignore\.empty|ignore_empty\.|\.proto[23]\.message|cel", text):
        return "CEL (messages with CEL rules)"
    return "UNEXPLAINED"


def main():
    harness, executor = sys.argv[1], sys.argv[2]
    listing = sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--list" else None
    out = subprocess.run([harness, executor], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True).stdout
    total = passed = 0
    for m in re.finditer(r"^(?:--- FAIL|--- PASS): (\S+) \(failed: (\d+), skipped: (\d+), passed: (\d+), total: (\d+)\)", out, re.M):
        pass
    summary = re.search(r"^(?:FAIL|PASS) \(failed: (\d+), skipped: (\d+), passed: (\d+), total: (\d+)\)", out, re.M)
    failed, _, passed, total = (int(x) for x in summary.groups())
    counts = collections.Counter()
    shown = []
    for suite_block in re.split(r"\n(?=--- FAIL: )", out):
        sm = re.match(r"--- FAIL: (\S+) ", suite_block)
        if not sm:
            continue
        suite = sm.group(1)
        for c in re.split(r"\n    --- FAIL: ", suite_block)[1:]:
            name = c.split("\n")[0]
            rid = re.findall(r'rule_id: "([^"]*)"', c)
            got = re.search(r"got: (.*)", c).group(1)
            k = cause(suite, name, rid, got)
            counts[k] += 1
            if listing == k:
                shown.append(f"{suite} {name}  {rid[:2]}  got: {got[:80]}")
    print(f"{passed} of {total} pass, {failed} fail:")
    for k, v in counts.most_common():
        print(f"  {v:5}  {k}")
    for s in shown:
        print("   ", s)
    return 1 if counts.get("UNEXPLAINED") else 0


sys.exit(main())
