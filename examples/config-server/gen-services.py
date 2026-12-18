#!/usr/bin/env python3
"""Make the .proto of a configuration server from a `services` file.

    gen-services.py services > services.output.proto
    gen-services.py -o services.output.proto services

The input is written by hand:

    // a comment
    import "mygame.proto"            // the files that define the key and value types
    package "mygame"                 // the package of the generated file (and of those types)

    config_server LocationConfig XY -> LocationMetadata;

Each `config_server NAME KEY -> VALUE;` is a table from KEY to VALUE (messages), which is
a service NAME with three methods, and the messages that they need:

    service NAME {
      rpc Get(KEY) returns (VALUE);                          // the value of a key
      rpc Watch(KEY) returns (stream VALUE);                 // the value now (if any), and each change
      rpc Set(NAME_KeyValue) returns (NAME_OptionalValue);   // stores a value; says the one it replaced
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
        for n in (name, name + "_KeyValue", name + "_OptionalValue"):
            if n in seen:
                raise Error('line %d: "%s" is already defined, by line %d' % (line, n, seen[n]))
            seen[n] = line
    return imports, package, servers


def generate(text, source="services"):
    imports, package, servers = parse(text)
    out = ["// Generated from %s by gen-services.py: do not edit." % os.path.basename(source), "",
           'syntax = "proto2";', ""]
    for f in imports:
        out.append('import "%s";' % f)
    if package:
        out.append("package %s;" % package)
    for _, name, key, value in servers:
        out += ["",
                "// %s: a table from %s to %s." % (name, key, value),
                "message %s_KeyValue {" % name,
                "  required %s key = 1;" % key,
                "  required %s value = 2;" % value,
                "}",
                "// What Set replaced: absent if the key had no value.",
                "message %s_OptionalValue {" % name,
                "  optional %s value = 1;" % value,
                "}",
                "",
                "service %s {" % name,
                "  rpc Get(%s) returns (%s);" % (key, value),
                "  rpc Watch(%s) returns (stream %s);" % (key, value),
                "  rpc Set(%s_KeyValue) returns (%s_OptionalValue);" % (name, name),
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
