#!/usr/bin/env python3
"""Make the .proto of a configuration server from a `services` file.

    gen-services.py services > services.output.proto
    gen-services.py -o services.output.proto services

The input is written by hand:

    // a comment
    import "mygame.proto"            // the files that define the key and value types
    package "mygame"                 // the package of the generated file (and of those types)

    config_server LocationConfig XY -> LocationMetadata;

Each `config_server NAME KEY -> VALUE;` is a table from KEY to VALUE (messages), which is a service NAME and the messages
that it needs (NAME_Entry, NAME_SetRequest, NAME_DeleteRequest, NAME_SetReply; config-meta.proto has Meta, which every table shares):

    service NAME {
      rpc Get(KEY) returns (NAME_Entry);                        // the value of a key, with its metadata
      rpc GetMeta(KEY) returns (config_server.Meta);            // the metadata only
      rpc Set(NAME_SetRequest) returns (NAME_SetReply);
      rpc Delete(NAME_DeleteRequest) returns (NAME_SetReply);
      rpc Watch(KEY) returns (stream NAME_Entry);               // the entry now, and each change
      rpc GetTime(config_server.TimeRequest) returns (config_server.TimeReply);
    }

config_service_implement() (config-service.h) makes the ProtobufCAsyncSvc of such a service.
"""
import argparse
import os
import re
import sys

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
TYPE = r"\.?%s(?:\.%s)*" % (IDENT, IDENT)
WORDS = ("import", "package", "config_server")


class Error(Exception):
    pass


def tokenize(text):
    """(line, token) for the words, quoted strings, `->` and `;` of the input."""
    out = []
    token = re.compile(r'\s+|"[^"\n]*"|->|;|[^\s;"]+')
    for lineno, line in enumerate(text.split("\n"), 1):
        line = re.sub(r"//.*", "", line)
        pos = 0
        while pos < len(line):
            m = token.match(line, pos)
            if m is None:
                raise Error("line %d: unterminated string" % lineno)
            pos = m.end()
            if not m.group(0).isspace():
                out.append((lineno, m.group(0)))
    return out


def unquote(tok):
    return tok[1:-1] if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"' else tok


def parse(text):
    """-> (imports, package, servers); servers is a list of (line, name, key, value)."""
    toks = tokenize(text)
    imports, package, servers = [], None, []
    i = 0

    def statement(i):
        """The tokens after the word at `i`, up to a `;` or the start of another statement
        (so that the `;` after an import or a package is optional), and where the next begins."""
        j = i + 1
        while j < len(toks) and toks[j][1] != ";" and toks[j][1] not in WORDS:
            j += 1
        return toks[i + 1:j], (j + 1 if j < len(toks) and toks[j][1] == ";" else j)

    while i < len(toks):
        line, word = toks[i]
        args, i = statement(i)
        if word == "import":
            if len(args) != 1 or not args[0][1].startswith('"'):
                raise Error('line %d: expected: import "file.proto"' % line)
            imports.append(unquote(args[0][1]))
        elif word == "package":
            if len(args) != 1 or not re.fullmatch(r"%s(?:\.%s)*" % (IDENT, IDENT), unquote(args[0][1])):
                raise Error('line %d: expected: package "name"' % line)
            if package is not None:
                raise Error("line %d: a second package" % line)
            package = unquote(args[0][1])
        elif word == "config_server":
            words = [t for _, t in args]
            if (len(words) != 4 or words[2] != "->" or not re.fullmatch(IDENT, words[0])
                    or not re.fullmatch(TYPE, words[1]) or not re.fullmatch(TYPE, words[3])):
                raise Error("line %d: expected: config_server NAME KEY -> VALUE;" % line)
            servers.append((line, words[0], words[1], words[3]))
        else:
            raise Error('line %d: unknown statement "%s"' % (line, word))
    if not servers:
        raise Error("no config_server")
    seen = {}
    for line, name, _, _ in servers:
        for n in (name, name + "_Entry", name + "_SetRequest", name + "_DeleteRequest", name + "_SetReply"):
            if n in seen:
                raise Error('line %d: "%s" is already defined, by line %d' % (line, n, seen[n]))
            seen[n] = line
    return imports, package, servers


def generate(text, source="services"):
    imports, package, servers = parse(text)
    out = ["// Generated from %s by gen-services.py: do not edit." % os.path.basename(source), "",
           'syntax = "proto2";', "",
           'import "config-meta.proto";']
    for f in imports:
        out.append('import "%s";' % f)
    if package:
        out.append("package %s;" % package)
    for _, name, key, value in servers:
        entry, setreq, delreq, setrep = ("%s_%s" % (name, n) for n in ("Entry", "SetRequest", "DeleteRequest", "SetReply"))
        out += ["",
                "// %s: a table from %s to %s." % (name, key, value),
                "// What a table holds for a key, and what Get, Watch and a file have of it: the value, and its metadata.",
                "message %s {" % entry,
                "  required config_server.Meta meta = 1;",
                "  // absent exactly when meta.deleted",
                "  optional %s value = 2;" % value,
                "}",
                "",
                "message %s {" % setreq,
                "  required %s key = 1;" % key,
                "  required %s value = 2;" % value,
                "  // The time of the write, in microseconds since the epoch (a writer that sends to every node gives it);",
                "  // absent: the server's, which is above the key's version.",
                "  optional uint64 version = 3;",
                "  // Compare-and-set: only if the key is now at this version (0: if it has none).",
                "  optional uint64 expected_version = 4;",
                "}",
                "",
                "message %s {" % delreq,
                "  required %s key = 1;" % key,
                "  optional uint64 version = 2;",
                "  optional uint64 expected_version = 3;",
                "}",
                "",
                "// What Set and Delete answer.",
                "message %s {" % setrep,
                "  // Of the entry that the write made.",
                "  required config_server.Meta meta = 1;",
                "  // The entry that it replaced, if the key had one (a deleted key has one: it is a tombstone).",
                "  optional %s replaced = 2;" % entry,
                "}",
                "",
                "service %s {" % name,
                "  // The value of a key, with its metadata. NOT_FOUND if it has none (never set, or deleted: GetMeta tells which).",
                "  rpc Get(%s) returns (%s);" % (key, entry),
                "  // The metadata only. NOT_FOUND only if the key was never set.",
                "  rpc GetMeta(%s) returns (config_server.Meta);" % key,
                "  // Stores a value. Refused (ALREADY_EXISTS) if the key has an entry that is not older.",
                "  rpc Set(%s) returns (%s);" % (setreq, setrep),
                "  // Removes a value, leaving a tombstone that is itself a version.",
                "  rpc Delete(%s) returns (%s);" % (delreq, setrep),
                "  // The entry that the key has now (a tombstone if it was deleted; nothing if it was never set), and then each change.",
                "  rpc Watch(%s) returns (stream %s);" % (key, entry),
                "  // This node's clock.",
                "  rpc GetTime(config_server.TimeRequest) returns (config_server.TimeReply);",
                "}"]
    return "\n".join(out) + "\n"


def main(argv):
    ap = argparse.ArgumentParser(description="Make the .proto of a configuration server from a `services` file.")
    ap.add_argument("services", help="the file of config_server lines")
    ap.add_argument("-o", "--output", help="where to write the .proto (default: standard output)")
    ap.add_argument("--check", metavar="PROTO",
                    help="write nothing; fail (status 1) if PROTO is not what would be written, as when `services` was "
                         "changed and PROTO was not made again")
    args = ap.parse_args(argv[1:])
    try:
        with open(args.services) as f:
            proto = generate(f.read(), args.services)
        if args.check is not None:
            with open(args.check) as f:
                if f.read() != proto:
                    sys.stderr.write("gen-services.py: %s is not up to date with %s: run  gen-services.py %s -o %s\n"
                                     % (args.check, args.services, args.services, args.check))
                    return 1
            return 0
    except (Error, OSError) as e:
        sys.stderr.write("gen-services.py: %s: %s\n" % (args.services, e))
        return 1
    if args.output is None:
        sys.stdout.write(proto)
    else:
        with open(args.output, "w") as f:
            f.write(proto)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
