#!/usr/bin/env python3
"""Render Doxygen's XML as a plain, gtk-doc style site.

    doxygen docs/Doxyfile && python3 docs/gen-reference.py

Reads docs/out/xml, writes docs/out/html.  Python's standard library only.
"""
import html
import json
import os
import posixpath
import re
import shutil
import sys
import xml.etree.ElementTree as ET

XML = "docs/out/xml"
OUT = "docs/out/html"
SOURCE_URL = "https://github.com/davebenson/protobuf-c-grpc/blob/main/"
TITLE = "protobuf-c-grpc"

esc = html.escape


def filter_markdown(path):
    """Doxygen's input filter.  It drops relative links to files that it does
    not read, so point those at the repository."""
    here = os.path.relpath(path)

    def one(match):
        url, _, anchor = match.group(1).partition("#")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(here), url))
        is_page = target == "README.md" or (
            posixpath.dirname(target) == "docs" and
            posixpath.splitext(posixpath.basename(target))[0] in GUIDE_ORDER)
        if not url or re.match(r"[a-z]+:", url) or is_page:
            return match.group(0)
        return f"]({SOURCE_URL}{target}{'#' if anchor else ''}{anchor})"
    with open(here, encoding="utf-8") as f:
        sys.stdout.write(re.sub(r"\]\(([^()\s]+)\)", one, f.read()))


GUIDE_ORDER = ["USING", "GUIDES_FOR_C", "AUTH", "TRANSPORTS", "THREADS",
               "LOAD_BALANCING", "EVENTS", "METRICS", "BENCHMARKS", "COMPARISONS"]

if sys.argv[1:2] == ["--filter"]:
    filter_markdown(sys.argv[2])
    sys.exit()


def load():
    compounds = {}
    for entry in ET.parse(f"{XML}/index.xml").getroot().findall("compound"):
        refid = entry.get("refid")
        path = f"{XML}/{refid}.xml"
        if os.path.exists(path):
            compounds[refid] = ET.parse(path).getroot().find("compounddef")
    return compounds


compounds = load()
links = {}   # Doxygen refid -> URL
names = {}   # type name -> URL, to link the types in declarations
search = []  # [name, URL]


def text(element):
    return "" if element is None else "".join(element.itertext()).strip()


def clean_type(element):
    t = text(element).replace("PROTOBUF_C__API", "")
    return " ".join(t.split())


def source_of(compound):
    location = compound.find("location")
    return "" if location is None else location.get("file", "")


def linked(code, own=None):
    """Escaped code, with the names of known types made into links."""
    def one(match):
        word = match.group(0)
        url = names.get(word)
        if url is None or word == own:
            return word
        return f'<a href="{url}">{word}</a>'
    return re.sub(r"[A-Za-z_]\w*", one, esc(code, quote=False))


# ---- descriptions: Doxygen's markup to HTML ---------------------------------

SIMPLE = {
    "para": "p", "itemizedlist": "ul", "orderedlist": "ol", "listitem": "li",
    "computeroutput": "code", "bold": "strong", "emphasis": "em",
    "blockquote": "blockquote", "superscript": "sup", "subscript": "sub",
    "strike": "del", "preformatted": "pre",
}
CHARS = {"ndash": "–", "mdash": "—", "nonbreakablespace": "\u00a0",
         "lsquo": "‘", "rsquo": "’", "ldquo": "“", "rdquo": "”",
         "times": "×", "rarr": "→", "larr": "←", "le": "≤", "ge": "≥"}


def code_line(element):
    out = element.text or ""
    for child in element:
        if child.tag == "sp":
            value = child.get("value")
            out += chr(int(value)) if value else " "
        else:
            out += code_line(child)
        out += child.tail or ""
    return out


def external(url, source):
    """A link out of the site; relative ones go to the file in the repository."""
    if re.match(r"[a-z]+:|#", url):
        return url
    path = posixpath.normpath(posixpath.join(posixpath.dirname(source), url))
    return SOURCE_URL + path


def inner(element, source):
    out = esc(element.text or "", quote=False)
    for child in element:
        out += markup(child, source)
        out += esc(child.tail or "", quote=False)
    return out


def markup(e, source):
    tag = e.tag
    if tag in SIMPLE:
        body = inner(e, source)
        if tag == "para":
            # Doxygen puts lists, listings and tables inside paragraphs.
            blocks = r"(<(ul|ol|pre|table|dl|blockquote)\b.*?</\2>)"
            parts = re.split(blocks, body, flags=re.S)
            out = ""
            for i in range(0, len(parts), 3):
                if parts[i].strip():
                    out += f"<p>{parts[i]}</p>"
                if i + 1 < len(parts):
                    out += parts[i + 1]
            return out
        return f"<{SIMPLE[tag]}>{body}</{SIMPLE[tag]}>"
    if tag == "programlisting":
        code = "\n".join(code_line(line) for line in e.findall("codeline"))
        return f"<pre>{linked(code)}</pre>"
    if tag == "verbatim":
        return f"<pre>{esc(e.text or '', quote=False)}</pre>"
    if tag == "ref":
        url = links.get(e.get("refid"))
        body = inner(e, source)
        return f'<a href="{url}">{body}</a>' if url else body
    if tag == "ulink":
        url = external(e.get("url"), source)
        return f'<a href="{esc(url)}">{inner(e, source)}</a>'
    if tag in ("sect1", "sect2", "sect3", "sect4", "sect5", "sect6"):
        level = min(int(tag[4]) + 1, 6)
        anchor = e.get("id", "").split("_1", 1)[-1]
        body = f'<h{level} id="{anchor}">{inner(e.find("title"), source)}</h{level}>'
        return body + "".join(markup(c, source) for c in e if c.tag != "title")
    if tag == "heading":
        level = min(int(e.get("level", "2")) + 1, 6)
        return f"<h{level}>{inner(e, source)}</h{level}>"
    if tag == "table":
        rows = ""
        for row in e.findall("row"):
            cells = ""
            for entry in row.findall("entry"):
                cell = "th" if entry.get("thead") == "yes" else "td"
                cells += f"<{cell}>{inner(entry, source)}</{cell}>"
            rows += f"<tr>{cells}</tr>"
        return f'<table class="doc">{rows}</table>'
    if tag == "simplesect":
        kind = e.get("kind", "").replace("return", "returns").capitalize()
        body = "".join(markup(c, source) for c in e if c.tag != "title")
        return f'<dl><dt>{kind}</dt><dd>{body}</dd></dl>'
    if tag == "parameterlist":
        rows = ""
        for item in e.findall("parameteritem"):
            who = ", ".join(text(n) for n in item.iter("parametername"))
            what = inner(item.find("parameterdescription"), source)
            rows += f"<dt><code>{esc(who)}</code></dt><dd>{what}</dd>"
        return f"<dl>{rows}</dl>"
    if tag == "linebreak":
        return "<br>"
    if tag == "hruler":
        return "<hr>"
    if tag in ("anchor", "title"):
        return f'<a id="{e.get("id", "").split("_1", 1)[-1]}"></a>' if tag == "anchor" else ""
    if tag in CHARS:
        return CHARS[tag]
    return inner(e, source)


def description(element, source=""):
    out = ""
    for part in ("briefdescription", "detaileddescription", "inbodydescription"):
        found = element.find(part)
        if found is not None:
            out += "".join(markup(c, source) for c in found)
    return out


# ---- declarations ------------------------------------------------------------

def parameters(member):
    out = []
    for p in member.findall("param"):
        kind = clean_type(p.find("type"))
        name = text(p.find("declname")) or text(p.find("defname"))
        array = text(p.find("array"))
        if "(*" in kind:                        # a function pointer
            head, tail = kind.split("(*", 1)
            out.append((head.strip(), "(*", name + tail))
        else:
            base = kind.rstrip("* ")
            out.append((base, kind[len(base):].replace(" ", ""), name + array))
    return out


def split_stars(kind):
    base = kind.rstrip("* ")
    return base, kind[len(base):].replace(" ", "")


def prototype(member):
    name = text(member.find("name"))
    base, stars = split_stars(clean_type(member.find("type")))
    params = parameters(member) or [("void", "", "")]
    width = max(len(p[0]) for p in params)
    stars_width = max(len(p[1]) for p in params)
    lines = [f"{kind.ljust(width)} {s.rjust(stars_width)}{n}".rstrip()
             for kind, s, n in params]
    indent = " " * (len(name) + 2)
    head = f"{base} {stars}".rstrip()
    return f"{head}\n{name} (" + f",\n{indent}".join(lines) + ");"


def declaration(member):
    """A struct member, typedef or variable, as it is written."""
    kind = clean_type(member.find("type"))
    name = text(member.find("name"))
    args = text(member.find("argsstring"))
    if "(*" in kind:
        return f"{kind}{name}{args}"
    space = "" if kind.endswith("*") else " "
    return f"{kind}{space}{name}{args}"


def macro(member):
    out = "#define " + text(member.find("name"))
    if member.findall("param"):
        out += "(" + ", ".join(text(p.find("defname"))
                               for p in member.findall("param")) + ")"
    value = member.find("initializer")
    if value is not None:
        value = "".join(value.itertext()).strip()
        if value.count("\n") < 12:
            out += " " + value
    return out


def include_guard(member):
    name = text(member.find("name"))
    return bool(re.search(r"_H_?$|^PROTOBUF_C_\w*_H__?$", name))


# ---- pages -------------------------------------------------------------------

headers = sorted((c for c in compounds.values()
                  if c.get("kind") == "file" and source_of(c).endswith(".h")),
                 key=source_of)
structs = [c for c in compounds.values() if c.get("kind") in ("struct", "union")
           and "::" not in text(c.find("compoundname"))]
guides = [c for c in compounds.values() if c.get("kind") == "page"]


def header_page(compound):
    return posixpath.basename(source_of(compound))[:-2] + ".html"


def guide_page(compound):
    if compound.get("id") == "indexpage":
        return "index.html"
    stem = posixpath.splitext(posixpath.basename(source_of(compound)))[0]
    return f"guide-{stem}.html"


def anchor_of(refid):
    return refid.split("_1", 1)[-1]


# First pass: where everything is, so that any page can link to any other.
of_header = {source_of(h): {"page": header_page(h), "members": [], "structs": []}
             for h in headers}
struct_names = {text(s.find("compoundname")) for s in structs}

for h in headers:
    entry = of_header[source_of(h)]
    page = entry["page"]
    links[h.get("id")] = page
    search.append([posixpath.basename(source_of(h)), page])

# Members can be listed under a @defgroup rather than the file: go by location.
seen = set()
for c in compounds.values():
    if c.get("kind") not in ("file", "group"):
        continue
    for m in c.iter("memberdef"):
        location = m.find("location")
        if location is None or m.get("id") in seen:
            continue
        where = location.get("declfile") or location.get("file")
        if where not in of_header:
            where = location.get("file")
        if where not in of_header:
            continue
        seen.add(m.get("id"))
        name = text(m.find("name"))
        kind = m.get("kind")
        if kind == "define" and include_guard(m):
            continue
        if name.startswith("protobuf_c_grpc__"):    # internal
            continue
        if kind == "typedef" and name in struct_names:
            links[m.get("id")] = None
            continue
        entry = of_header[where]
        entry["members"].append((int(location.get("line", "0")), kind, m))
        anchor = name if not name.startswith("@") else anchor_of(m.get("id"))
        url = f'{entry["page"]}#{anchor}'
        links[m.get("id")] = url
        for value in m.findall("enumvalue"):
            links[value.get("id")] = url
            search.append([text(value.find("name")), url])
        if not name.startswith("@"):
            search.append([name, url])
            if kind in ("typedef", "enum"):
                names[name] = url

for s in structs:
    where = source_of(s)
    if where not in of_header:
        continue
    name = text(s.find("compoundname"))
    entry = of_header[where]
    url = f'{entry["page"]}#{name}'
    location = s.find("location")
    entry["structs"].append((int(location.get("line", "0")), s))
    links[s.get("id")] = url
    for m in s.iter("memberdef"):
        links[m.get("id")] = url
    names[name] = url
    search.append([name, url])

# A typedef of a struct links to the struct.
for refid, url in list(links.items()):
    if url is None:
        del links[refid]

for g in guides:
    page = guide_page(g)
    links[g.get("id")] = page
    title = text(g.find("title")) or TITLE
    search.append([title, page])
    for e in g.iter():
        if e.tag.startswith("sect") and e.get("id"):
            anchor = anchor_of(e.get("id"))
            links[e.get("id")] = f"{page}#{anchor}"
            search.append([f'{title}: {text(e.find("title"))}', f"{page}#{anchor}"])


def write(page, title, nav, body):
    top = ('<a href="index.html">Top</a><a href="reference.html">Reference</a>'
           + "".join(f'<a href="#{a}">{t}</a>' for a, t in nav))
    with open(f"{OUT}/{page}", "w", encoding="utf-8") as f:
        f.write(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title><link rel="stylesheet" href="style.css"></head>
<body><nav>{top}<span><input id="q" type="search" placeholder="Search" aria-label="Search"><ul id="hits"></ul></span></nav>
<main>{body}</main>
<script src="search-index.js"></script><script src="search.js"></script></body></html>
""")


def summary_row(left, right):
    return f'<tr><td class="ret">{left}</td><td>{right}</td></tr>'


def render_header(compound):
    source = source_of(compound)
    entry = of_header[source]
    short = posixpath.basename(source)[:-2]
    brief = text(compound.find("briefdescription")).removeprefix(f"{short}: ")
    members = sorted(entry["members"], key=lambda x: x[0])
    functions = [m for _, k, m in members if k == "function"]
    others = [(line, k, m) for line, k, m in members if k != "function"]
    types = sorted([(line, "struct", s) for line, s in entry["structs"]] + others,
                   key=lambda x: x[0])

    nav, body = [], f"<h1>{esc(short)}</h1>"
    if brief:
        body += f'<p class="brief">{esc(short)} — {esc(brief)}</p>'
    body += f"<pre>#include &lt;{esc(source)}&gt;</pre>"

    if functions:
        nav.append(("functions", "Functions"))
        rows = ""
        for m in functions:
            name = text(m.find("name"))
            base, stars = split_stars(clean_type(m.find("type")))
            rows += summary_row(f"{linked(base)} {stars}",
                                f'<a href="#{name}">{name}</a> ()')
        body += f'<h2 id="functions">Functions</h2><table class="sum">{rows}</table>'

    if types:
        nav.append(("types", "Types and Values"))
        rows = ""
        for _, kind, m in types:
            if kind == "struct":
                name = text(m.find("compoundname"))
                kind = m.get("kind")
            else:
                name = text(m.find("name"))
                if kind == "define":
                    kind = "#define"
            if name.startswith("@"):
                continue
            rows += summary_row(kind, f'<a href="#{name}">{name}</a>')
        body += f'<h2 id="types">Types and Values</h2><table class="sum">{rows}</table>'

    detail = "".join(markup(c, source)
                     for c in compound.find("detaileddescription"))
    if detail:
        nav.append(("description", "Description"))
        body += f'<h2 id="description">Description</h2>{detail}'

    if functions:
        body += "<h2>Function Details</h2>"
        for m in functions:
            name = text(m.find("name"))
            body += (f'<section id="{name}"><h3>{name} ()</h3>'
                     f"<pre>{linked(prototype(m), name)}</pre>"
                     f"{description(m, source)}</section>")

    if types:
        body += "<h2>Type and Value Details</h2>"
        for _, kind, m in types:
            body += render_type(kind, m, source)
    write(entry["page"], f"{short} — {TITLE}", nav, body)


def render_type(kind, m, source):
    if kind == "struct":
        name = text(m.find("compoundname"))
        kind = m.get("kind")
        fields = [f for f in m.iter("memberdef") if f.get("kind") == "variable"]
        fields.sort(key=lambda f: int(f.find("location").get("line", "0")))
        code = f"{kind} {name} {{\n" + "".join(
            f"    {declaration(f)};\n" for f in fields) + "};"
        notes = ""
        for f in fields:
            note = description(f, source)
            if note:
                notes += f"<dt><code>{esc(text(f.find('name')))}</code></dt><dd>{note}</dd>"
        if notes:
            notes = f'<dl class="fields">{notes}</dl>'
        return (f'<section id="{name}"><h3>{kind} {name}</h3>'
                f"<pre>{linked(code, name)}</pre>{description(m, source)}{notes}</section>")

    name = text(m.find("name"))
    anchor = name
    title = name
    if name.startswith("@"):
        anchor, title = anchor_of(m.get("id")), "(anonymous)"
    if kind == "enum":
        values = ""
        notes = ""
        for v in m.findall("enumvalue"):
            value = text(v.find("initializer"))
            values += f"    {text(v.find('name'))}{' ' + value if value else ''},\n"
            note = description(v, source)
            if note:
                notes += f"<dt><code>{esc(text(v.find('name')))}</code></dt><dd>{note}</dd>"
        code = f"enum {'' if title == '(anonymous)' else name + ' '}{{\n{values}}};"
        if notes:
            notes = f'<dl class="fields">{notes}</dl>'
        return (f'<section id="{anchor}"><h3>enum {title}</h3>'
                f"<pre>{linked(code, name)}</pre>{description(m, source)}{notes}</section>")
    if kind == "define":
        code = macro(m)
    else:
        code = declaration(m) + ";"
        if kind == "typedef":
            code = "typedef " + code
    return (f'<section id="{anchor}"><h3>{title}</h3>'
            f"<pre>{linked(code, name)}</pre>{description(m, source)}</section>")


def guide_rank(compound):
    stem = posixpath.splitext(posixpath.basename(source_of(compound)))[0]
    return GUIDE_ORDER.index(stem) if stem in GUIDE_ORDER else len(GUIDE_ORDER)


def guide_list():
    return "".join(
        f'<li><a href="{guide_page(g)}">{esc(text(g.find("title")))}</a></li>'
        for g in sorted(guides, key=guide_rank) if g.get("id") != "indexpage")


def render_guide(g):
    source = source_of(g)
    title = text(g.find("title")) or TITLE
    body = "".join(markup(c, source) for c in g.find("detaileddescription"))
    extra = ""
    if g.get("id") == "indexpage":
        extra = (f'<h2>Documentation</h2><ul>{guide_list()}'
                 '<li><a href="reference.html">API reference</a></li></ul>')
    write(guide_page(g), title, [], f"<h1>{esc(title)}</h1>{body}{extra}")


# The groups of the reference page, in order: headers, by their names without
# "protobuf-c-", and what the page calls them.
GROUPS = [
    ("Core", {
        "grpc": "This Library", "grpc-server": "Server",
        "grpc-client": "Client", "grpc-retry": "Retry Policies",
        "grpc-common": "Common",
        "grpc-synchronous": "Synchronous Clients",
        "grpc-conn": "Raw Connections",
        "grpc-svc-descriptor": "Service Descriptors",
        "grpc-async-svc": "Async Services", "grpc-sync-svc": "Sync Services",
        "grpc-streams": "Streams", "grpc-error": "Errors",
        "grpc-status": "Status", "grpc-main": "Global Main Loop"}),
    ("Hard Core", {"grpc-server-call": "Server Call Details",
                   "grpc-client-call": "Client Call Details"}),
    ("Load Balancing", {"grpc-lb": "Client-Side Load Balancing"}),
    ("IO Systems", {
        "grpc-io": "Plugin Interfaces", "grpc-poll": "poll",
        "grpc-epoll": "epoll", "grpc-uring": "io_uring", "grpc-uv": "libuv",
        "grpc-glib": "GLib", "grpc-dispatch": "Dispatch"}),
    ("TLS", {"grpc-openssl": "OpenSSL", "grpc-gnutls": "GnuTLS"}),
    ("Authentication", {
        "grpc-auth": "Credentials and Authenticators",
        "grpc-password": "Password Checkers", "grpc-oauth": "OAuth 2.0",
        "grpc-gcp": "Google Cloud Service Accounts"}),
    ("Validation", {
        "grpc-validator": "Validators",
        "grpc-protovalidate": "Protovalidate"}),
    ("Compression", {
        "grpc-compress": "Compressor Interface", "grpc-zlib": "zlib",
        "grpc-snappy": "Snappy", "grpc-zstd": "Zstandard"}),
    ("Observers (Metrics, Logging and Tracing)", {
        "grpc-events": "Events", "grpc-stats": "Statistics",
        "grpc-log": "Logging", "grpc-prometheus": "Prometheus",
        "grpc-otlp": "OpenTelemetry Export"}),
    ("Formats", {"json": "JSON", "text": "Text Format", "yaml": "YAML"}),
    ("Utilities", {
        "registry": "Type Registry",
        "registry-reflection": "Registry from Reflection",
        "grpc-describe": "Descriptor Messages",
        "message-unpack": "Unpacking with Options",
        "secure-buffer": "Secure Buffer", "grpc-file": "Message Files",
        "grpc-pipe": "Stream Pipes", "grpc-threadpool": "Thread Pool",
        "grpc-features": "protobuf-c Features",
        "grpc-http1": "HTTP/1.1 Client"}),
]


def render_reference():
    by_name = {posixpath.basename(source_of(h))[:-2].removeprefix("protobuf-c-"): h
               for h in headers}
    groups = [(title, [(label, by_name.pop(n))
                       for n, label in members.items() if n in by_name])
              for title, members in GROUPS]
    if by_name:
        print(f"warning: in no group of the reference page: {', '.join(by_name)}")
        groups.append(("Other", list(by_name.items())))
    nav, body = [], "<h1>API Reference</h1>"
    for title, members in groups:
        if not members:
            continue
        short_title = title.split(" (")[0]
        anchor = short_title.lower().replace(" ", "-")
        nav.append((anchor, short_title))
        rows = ""
        for label, h in members:
            short = posixpath.basename(source_of(h))[:-2]
            brief = text(h.find("briefdescription")).removeprefix(short + ": ")
            rows += (f'<tr><td><a href="{header_page(h)}" title="{esc(short)}.h">'
                     f"{esc(label)}</a></td>"
                     f"<td>{esc(brief)}</td></tr>")
        body += f'<h2 id="{anchor}">{title}</h2><table class="index">{rows}</table>'
    write("reference.html", f"Reference — {TITLE}", nav, body)


STYLE = """\
body { font-family: Helvetica, Arial, sans-serif; line-height: 1.45; margin: 0;
       color: #000; background: #fff; }
nav { position: sticky; top: 0; display: flex; flex-wrap: wrap; align-items: center;
      gap: 0 18px; background: #e2e2e2; border-bottom: 1px solid #bbb;
      padding: 6px 12px; font-size: 13px; }
nav a { color: #204a87; }
nav span { margin-left: auto; position: relative; }
#hits { position: absolute; right: 0; margin: 2px 0; padding: 0; list-style: none;
        background: #fff; max-height: 70vh; overflow: auto; }
#hits li a { display: block; padding: 3px 10px; white-space: nowrap; }
#hits:not(:empty) { border: 1px solid #bbb; }
main { max-width: 900px; margin-left: 9vw; padding: 0 16px 80px 0; }
@media (max-width: 700px) { main { margin-left: 16px; } }
h1 { font-size: 24px; }
h2 { font-size: 22px; margin-top: 44px; }
h3 { font-size: 17px; margin-top: 28px; }
section { border-bottom: 1px solid #ddd; padding-bottom: 8px; }
section, h2[id] { scroll-margin-top: 44px; }
a { color: #3465a4; text-decoration: none; }
a:hover { text-decoration: underline; }
pre { background: #f4f4f4; padding: 10px 14px; font-size: 13px; overflow-x: auto; }
code { font-size: 0.92em; }
table { border-collapse: collapse; }
table.sum td { padding: 1px 6px 1px 0; vertical-align: baseline; }
table.sum td.ret { text-align: right; color: #777; padding-left: 24px; }
table.index td { padding: 4px 16px 4px 0; vertical-align: top; }
table.index td:first-child { min-width: 270px; white-space: nowrap; }
table.doc td, table.doc th { border: 1px solid #ddd; padding: 4px 9px;
                             text-align: left; vertical-align: top; }
dd { margin-bottom: 6px; }
"""

SEARCH = """\
var q = document.getElementById("q"), hits = document.getElementById("hits");
q.addEventListener("input", function () {
  var want = q.value.trim().toLowerCase();
  hits.textContent = "";
  if (want.length < 2) return;
  SEARCH_INDEX.filter(function (e) { return e[0].toLowerCase().indexOf(want) >= 0; })
    .sort(function (a, b) { return a[0].length - b[0].length; })
    .slice(0, 30)
    .forEach(function (e) {
      var li = document.createElement("li"), a = document.createElement("a");
      a.href = e[1];
      a.textContent = e[0];
      li.appendChild(a);
      hits.appendChild(li);
    });
});
q.addEventListener("keydown", function (e) {
  var first = hits.querySelector("a");
  if (e.key === "Enter" && first) location.href = first.href;
});
"""

shutil.rmtree(OUT, ignore_errors=True)
os.makedirs(OUT)
for h in headers:
    render_header(h)
for g in guides:
    render_guide(g)
render_reference()
with open(f"{OUT}/style.css", "w") as f:
    f.write(STYLE)
with open(f"{OUT}/search.js", "w") as f:
    f.write(SEARCH)
with open(f"{OUT}/search-index.js", "w") as f:
    f.write("var SEARCH_INDEX = " + json.dumps(search) + ";\n")
print(f"{OUT}: {len(headers)} headers, {len(guides)} guides, {len(search)} names")
