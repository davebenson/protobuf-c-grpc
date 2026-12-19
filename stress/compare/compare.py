#!/usr/bin/env python3
"""Measure the gRPC implementations of the stress test and write COMPARISONS.md.

Linux only, usually in Docker: see run-docker.sh, and README.md here.

    compare.py [--quick | --check] [--langs L,...] [--work DIR] [--out FILE]
"""
import argparse, ctypes, datetime, glob, os, platform, re, resource, select
import shutil, socket, statistics, subprocess, sys, sysconfig, time, tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
STRESS = os.path.dirname(HERE)
ROOT = os.path.dirname(STRESS)
BOOK = os.path.join(STRESS, "addresses.tsv")
NATIVE = ["c", "cpp", "rust", "go"]
# the others run on a runtime of their own, and are measured if it is there
OTHERS = {"java": ("mvn", "java"), "python": ("python3",), "node": ("node", "npm"),
          "dotnet": ("dotnet",)}
LANGS = list(NATIVE)      # main() adds those of OTHERS that can be built
NAME = {"c": "C (protobuf-c-grpc)", "cpp": "C++ (gRPC)",
        "rust": "Rust (tonic)", "go": "Go (grpc-go)", "java": "Java (grpc-java)",
        "python": "Python (grpcio)", "node": "Node (grpc-js)", "dotnet": "C# (.NET gRPC)"}
# Python makes fewer calls: it takes some ten times as long over each
SCALE = {"python": 10}
RUNTIME = {}              # language: bytes of the runtime its programs need
DEPLOY = {}               # (language, role): (program files, library files)
# how to hold a server to one thread, where there is a sane way
# The server runs on one physical core, and the clients and the load generator
# on another (CPU numbers of the hardware threads; see main()).
SERVER_CPUS, OTHER_CPUS = None, None
# ---------------------------------------------------------------- process use

class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]

libc = ctypes.CDLL(None)

def usage(pid):
    """(CPU seconds, resident MB, private dirty MB) of a running process, or None."""
    clock, now = ctypes.c_int(), Timespec()
    if libc.clock_getcpuclockid(pid, ctypes.byref(clock)) != 0 or \
            libc.clock_gettime(clock, ctypes.byref(now)) != 0:
        return None
    try:
        text = open("/proc/%d/smaps_rollup" % pid).read()
    except OSError:
        return None
    kb = dict((k, int(v)) for k, v in re.findall(r"^(\w+):\s+(\d+) kB", text, re.M))
    if "Rss" not in kb:
        return None
    # dirty only: whether a clean page of a library counts as private depends
    # on who else has it mapped, such as the load generator
    private = kb["Private_Dirty"] + kb.get("Swap", 0)
    return now.sec + now.nsec / 1e9, kb["Rss"] / 1024, private / 1024

def threads(pid):
    status = open("/proc/%d/status" % pid).read()
    return int(re.search(r"^Threads:\s+(\d+)", status, re.M).group(1))

# ---------------------------------------------------------------- children

class Child:
    """A program that talks in lines over one socket, as the stress driver does."""
    def __init__(self, argv, cpus=None):
        mine, theirs = socket.socketpair()
        pin = (lambda: os.sched_setaffinity(0, cpus)) if cpus else None
        self.proc = subprocess.Popen(argv, stdin=theirs, stdout=theirs, preexec_fn=pin)
        theirs.close()
        self.sock, self.buf, self.pid = mine, b"", self.proc.pid

    def line(self, timeout=300, each=None):
        end = time.time() + timeout
        while b"\n" not in self.buf:
            if select.select([self.sock], [], [], 0.02)[0]:
                got = self.sock.recv(4096)
                if not got:
                    raise RuntimeError("%s ended early" % self.proc.args[0])
                self.buf += got
            if each:
                each()
            if time.time() > end:
                raise RuntimeError("%s: timed out" % self.proc.args[0])
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode()

    def say(self, text):
        self.sock.sendall(text.encode() + b"\n")

    def kill(self):
        if self.proc.returncode is None:
            self.proc.kill()
            self.proc.wait()
        self.sock.close()

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

# ---------------------------------------------------------------- building

def run(*argv, cwd=None, env=None):
    p = subprocess.run(argv, cwd=cwd, env=dict(os.environ, **(env or {})),
                       capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit("failed: %s\n%s%s" % (" ".join(argv), p.stdout[-3000:], p.stderr[-3000:]))
    return p.stdout

def pkg(*args):
    return run("pkg-config", *args).split()

def build(work):
    protoc = os.environ.get("PROTOC", "protoc")
    gen_c = os.environ.get("PROTOC_GEN_C", "protoc-gen-c")
    grpc = os.environ.get("GRPCPP_PREFIX")
    if not grpc:
        sys.exit("set GRPCPP_PREFIX to where gRPC C++ is installed")
    prefix, gen, bin = (os.path.join(work, d) for d in ("prefix", "gen", "bin"))
    for d in (prefix, gen, bin):
        os.makedirs(d, exist_ok=True)
    jobs = str(os.cpu_count())

    print("building protobuf-c-grpc", flush=True)
    run("cmake", "-S", ROOT, "-B", os.path.join(work, "grpc"), "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=ON", "-DBUILD_TESTS=OFF", "-DBUILD_EXAMPLES=OFF", "-DCMAKE_INSTALL_PREFIX=" + prefix,
        "-DCMAKE_INSTALL_RPATH=" + os.path.join(prefix, "lib"),
        "-DCMAKE_INSTALL_LIBDIR=lib")
    run("cmake", "--build", os.path.join(work, "grpc"), "-j", jobs)
    run("cmake", "--install", os.path.join(work, "grpc"))
    os.environ["PKG_CONFIG_PATH"] = os.path.join(prefix, "lib/pkgconfig") + ":" + \
        os.environ.get("PKG_CONFIG_PATH", "")

    print("building C", flush=True)
    run(protoc, "--plugin=protoc-gen-c=" + shutil.which(gen_c), "-I", STRESS,
        "--c_out=" + gen, "stress.proto")
    libs = ["libprotobuf-c-grpc-epoll", "libprotobuf-c-grpc"]
    rpaths = ["-Wl,-rpath," + d[2:] for d in pkg("--libs-only-L", *libs)]
    cflags = ["-O2", "-I", gen, "-I", STRESS, "-I", ROOT, "-I", os.path.join(ROOT, "t")] + \
        pkg("--cflags", *libs)
    cflags += ["-D_GNU_SOURCE"]
    ldflags = pkg("--libs", *libs) + rpaths + ["-lm"]
    pbc = os.path.join(gen, "stress.pb-c.c")
    for name in ("server", "client"):
        run("cc", *cflags, os.path.join(HERE, "min-c", name + ".c"), pbc,
            "-o", os.path.join(bin, "min-c-" + name), *ldflags)
    common = os.path.join(STRESS, "common.c")
    run("cc", *cflags, os.path.join(HERE, "stress-main.c"), common,
        os.path.join(STRESS, "impl-c.c"), os.path.join(ROOT, "t/loop-backend-epoll.c"), pbc,
        "-o", os.path.join(bin, "stress-c"), *ldflags)
    for backend in ("poll", "uring"):       # the C server on the other loops
        blibs = ["libprotobuf-c-grpc-" + backend, "libprotobuf-c-grpc"]
        run("cc", *cflags, os.path.join(HERE, "stress-main.c"), common,
            os.path.join(STRESS, "impl-c.c"),
            os.path.join(ROOT, "t/loop-backend-%s.c" % backend), pbc,
            "-o", os.path.join(bin, "stress-c" + backend), *pkg("--cflags", *blibs),
            *pkg("--libs", *blibs), *rpaths, "-lm")
    run("cc", *cflags, os.path.join(HERE, "load.c"), common, pbc,
        "-o", os.path.join(bin, "load"), *ldflags)

    print("building C++", flush=True)
    pc = {"PKG_CONFIG_PATH": os.environ["PKG_CONFIG_PATH"] + ":" + os.path.join(grpc, "lib/pkgconfig")}
    run(os.path.join(grpc, "bin/protoc"), "--plugin=protoc-gen-grpc=" +
        os.path.join(grpc, "bin/grpc_cpp_plugin"), "-I", STRESS,
        "--cpp_out=" + gen, "--grpc_out=" + gen, "stress.proto")
    gflags = run("pkg-config", "--cflags", "grpc++", "protobuf", env=pc).split()
    glibs = run("pkg-config", "--libs", "grpc++", "protobuf", env=pc).split() + \
        ["-Wl,-rpath," + os.path.join(grpc, "lib")]
    cxx = ["c++", "-std=c++17", "-O2", "-DNDEBUG", "-I", gen, "-I", STRESS, "-I", ROOT] + gflags
    pbs = [os.path.join(gen, f) for f in ("stress.pb.cc", "stress.grpc.pb.cc")]
    for name in ("server", "client"):
        run(*cxx, os.path.join(HERE, "min-cpp", name + ".cc"), *pbs,
            "-o", os.path.join(bin, "min-cpp-" + name), *glibs)
    objs = []
    for src, extra in ((os.path.join(HERE, "stress-main.c"), ["-DCOMPARE_CPP"]), (common, [])):
        obj = os.path.join(gen, os.path.basename(src) + ".o")
        run("cc", "-c", "-O2", "-D_GNU_SOURCE", "-DSTRESS_HAVE_CPP=1", "-I", STRESS, "-I", ROOT,
            "-I", os.path.join(ROOT, "t"), *extra, src, "-o", obj)
        objs.append(obj)
    run(*cxx, "-DSTRESS_HAVE_CPP=1", os.path.join(STRESS, "impl-cpp.cc"), *pbs, *objs,
        "-o", os.path.join(bin, "stress-cpp"), *glibs)

    print("building Go", flush=True)
    go = os.path.join(STRESS, "go")
    run(os.path.join(go, "build.sh"), os.path.join(bin, "stress-go"), env={"PROTOC": protoc})
    for name in ("server", "client"):
        run("go", "build", "-ldflags=-s -w", "-o", os.path.join(bin, "min-go-" + name),
            "./min-" + name, cwd=go)

    print("building Rust", flush=True)
    target = os.path.join(work, "rust")
    run("cargo", "build", "--release", "--manifest-path", os.path.join(STRESS, "rust/Cargo.toml"),
        env={"CARGO_TARGET_DIR": target, "PROTOC": shutil.which(protoc)})
    for src, dst in (("stress-rust", "stress-rust"), ("min-server", "min-rust-server"),
                     ("min-client", "min-rust-client")):
        shutil.copy2(os.path.join(target, "release", src), os.path.join(bin, dst))
    for lang in LANGS:
        if lang in OTHERS:
            print("building " + NAME[lang], flush=True)
            globals()["build_" + lang](work, bin)
    return bin, gen, target

def wrapper(bin, name, argv, env=None):
    """A program `name` that runs argv, in the same process."""
    path = os.path.join(bin, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n")
        for k, v in (env or {}).items():
            f.write("export %s='%s'\n" % (k, v))
        f.write("exec %s \"$@\"\n" % " ".join("'%s'" % a for a in argv))
    os.chmod(path, 0o755)

def files_under(top, skip=()):
    out = []
    for here, dirs, files in os.walk(top):
        dirs[:] = [d for d in dirs if d not in skip]
        out += [os.path.join(here, f) for f in files]
    return out

def total_size(paths):
    return sum(os.path.getsize(p) for p in {os.path.realpath(p) for p in paths})

def build_python(work, bin):
    src, dst = os.path.join(STRESS, "python"), os.path.join(work, "python")
    gen = os.path.join(dst, "gen")
    shutil.rmtree(dst, ignore_errors=True)
    os.makedirs(gen)
    # one environment with the generator, one with only what a program needs
    tools, venv = os.path.join(work, "python-tools"), os.path.join(dst, "venv")
    versions = dict(l.strip().split("==") for l in open(os.path.join(src, "requirements.txt")))
    run(sys.executable, "-m", "venv", tools)
    run(os.path.join(tools, "bin/pip"), "install", "-q", "-r", os.path.join(src, "requirements.txt"))
    run(os.path.join(tools, "bin/python"), "-m", "grpc_tools.protoc", "-I", STRESS,
        "--python_out=" + gen, "--grpc_python_out=" + gen, "stress.proto")
    freeze = run(os.path.join(tools, "bin/pip"), "freeze").split()
    protobuf = [l for l in freeze if l.startswith("protobuf==")][0]
    run(sys.executable, "-m", "venv", venv)
    run(os.path.join(venv, "bin/pip"), "install", "-q", "grpcio==" + versions["grpcio"], protobuf)
    python = os.path.join(venv, "bin/python")
    for f in ("stress.py", "min_server.py", "min_client.py"):
        shutil.copy(os.path.join(src, f), dst)
    env = {"PYTHONPATH": gen}
    wrapper(bin, "stress-python", [python, os.path.join(dst, "stress.py")], env)
    site = glob.glob(os.path.join(venv, "lib/python*/site-packages"))[0]
    libs = [f for f in files_under(site, ("__pycache__",))
            if not re.search(r"site-packages/(pip|setuptools)", f)]
    stdlib = sysconfig.get_path("stdlib")
    exe = os.path.realpath(sys.executable)
    RUNTIME["python"] = total_size([exe] + libraries(exe) + files_under(
        stdlib, ("__pycache__", "test", "site-packages", "dist-packages")))
    for role in ("server", "client"):
        script = os.path.join(dst, "min_%s.py" % role)
        wrapper(bin, "min-python-" + role, [python, script], env)
        DEPLOY["python", role] = ([script] + glob.glob(os.path.join(gen, "*.py")), libs)

def build_node(work, bin):
    src, dst = os.path.join(STRESS, "node"), os.path.join(work, "node")
    os.makedirs(dst, exist_ok=True)
    for f in ("package.json", "stress.js", "min-server.js", "min-client.js"):
        shutil.copy(os.path.join(src, f), dst)
    run("npm", "install", "--omit=dev", "--no-audit", "--no-fund", cwd=dst)
    proto = os.path.join(STRESS, "stress.proto")
    env = {"STRESS_PROTO": proto}
    node = os.path.realpath(shutil.which("node"))
    wrapper(bin, "stress-node", [node, os.path.join(dst, "stress.js")], env)
    libs = files_under(os.path.join(dst, "node_modules"))
    RUNTIME["node"] = total_size([node] + libraries(node))
    for role in ("server", "client"):
        script = os.path.join(dst, "min-%s.js" % role)
        wrapper(bin, "min-node-" + role, [node, script], env)
        DEPLOY["node", role] = ([script, proto], libs)

def build_java(work, bin):
    dst = os.path.join(work, "java")
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(os.path.join(STRESS, "java"), os.path.join(dst, "java"),
                    ignore=shutil.ignore_patterns("target"))
    shutil.copy(os.path.join(STRESS, "stress.proto"), dst)
    run("mvn", "-q", "-B", "package", "dependency:copy-dependencies",
        "-DincludeScope=runtime", cwd=os.path.join(dst, "java"))
    target = os.path.join(dst, "java/target")
    jar = os.path.join(target, "stress-java-0.1.0.jar")
    libs = glob.glob(os.path.join(target, "dependency/*.jar"))
    # the runtime to run on (and to count): a JRE, if one is named
    home = os.environ.get("JAVA_RUNTIME") or os.path.dirname(os.path.dirname(
        os.path.realpath(shutil.which("java"))))
    java = os.path.join(home, "bin/java")
    cp = jar + ":" + os.path.join(target, "dependency/*")
    wrapper(bin, "stress-java", [java, "-cp", cp, "impl.StressMain"])
    RUNTIME["java"] = total_size(files_under(home))
    for role in ("server", "client"):
        wrapper(bin, "min-java-" + role, [java, "-cp", cp, "impl.Min" + role.title()])
        DEPLOY["java", role] = ([jar], libs)

def build_dotnet(work, bin):
    dst = os.path.join(work, "dotnet")
    dotnet = os.path.realpath(shutil.which("dotnet"))
    root = os.path.dirname(dotnet)
    for project, names in (("Stress", ["stress-dotnet"]), ("MinServer", ["min-dotnet-server"]),
                           ("MinClient", ["min-dotnet-client"])):
        out = os.path.join(dst, "publish", project)
        run("dotnet", "publish", os.path.join(STRESS, "dotnet", project), "-c", "Release",
            "-o", out, "--artifacts-path", os.path.join(dst, "artifacts", project))
        wrapper(bin, names[0], [dotnet, os.path.join(out, project + ".dll")])
        if project != "Stress":
            role = "server" if project == "MinServer" else "client"
            files = files_under(out)
            own = [f for f in files if os.path.basename(f).startswith(project)]
            DEPLOY["dotnet", role] = (own, [f for f in files if f not in own])
    shared = [os.path.join(root, "shared", n) for n in ("Microsoft.NETCore.App",
                                                       "Microsoft.AspNetCore.App")]
    RUNTIME["dotnet"] = total_size([dotnet] + files_under(os.path.join(root, "host")) +
                                   [f for d in shared for f in files_under(d)])

def check_minimal(bin):
    """Every minimal client against every minimal server gives the same records."""
    first = open(BOOK).read()
    row = next(l.split("\t") for l in first.splitlines() if l and l[0] != "#")
    want = None
    for s in LANGS:
        port = free_port()
        server = subprocess.Popen([os.path.join(bin, "min-%s-server" % s), str(port), BOOK])
        try:
            for _ in range(1200):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.1).close()
                    break
                except OSError:
                    time.sleep(0.05)
            for c in LANGS:
                got = subprocess.run([os.path.join(bin, "min-%s-client" % c), str(port), "", row[1]],
                                     capture_output=True, text=True, timeout=120)
                want = want or got.stdout
                if got.returncode != 0 or not got.stdout or got.stdout != want:
                    sys.exit("minimal %s client / %s server: wrong answer\n%s%s"
                             % (c, s, got.stdout, got.stderr))
        finally:
            server.kill()
            server.wait()

def check_stress(bin):
    """Every method of every stress implementation, as server of the C client
    and as client of the C server; the clients check each reply."""
    bad = []
    for lang in LANGS:
        for s, c in ((lang, "c"), ("c", lang)):
            if (s, c) == ("c", "c") and lang != "c":
                continue
            port = free_port()
            server = Child(server_argv(bin, s, port))
            client = None
            try:
                if server.line() != "ready":
                    raise RuntimeError("server not ready")
                client = Child([os.path.join(bin, "stress-" + c), "client", "--port", str(port),
                                "--method", "mixed", "--pending", "10", "--requests", "500",
                                "--duration-ms", "2", "--echo-count", "4", "--book", BOOK])
                if client.line() != "ready":
                    raise RuntimeError("client not ready")
                client.say("go")
                result = client.line()
                if client.proc.wait(60) != 0 or "completed=500 errors=0 " not in result:
                    raise RuntimeError(result)
                print("check: %s client, %s server: ok" % (c, s), flush=True)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                bad.append("%s client, %s server: %s" % (c, s, e))
                print("check FAILED: " + bad[-1], flush=True)
            finally:
                if client:
                    client.kill()
                server.kill()
    if bad:
        sys.exit("stress checks failed:\n  " + "\n  ".join(bad))

# ---------------------------------------------------------------- code size

def python_lines(path):
    """Lines of code: without comments and docstrings."""
    lines, last = set(), tokenize.INDENT
    with open(path, "rb") as f:
        for t in tokenize.tokenize(f.readline):
            if t.type in (tokenize.COMMENT, tokenize.NL, tokenize.ENCODING):
                continue
            docstring = t.type == tokenize.STRING and last in (
                tokenize.INDENT, tokenize.NEWLINE, tokenize.DEDENT)
            if not docstring and t.type not in (tokenize.NEWLINE, tokenize.INDENT,
                                                tokenize.DEDENT, tokenize.ENDMARKER):
                lines.update(range(t.start[0], t.end[0] + 1))
            last = t.type
    return len(lines)

def code_lines(paths):
    token = re.compile(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', re.S)
    n = 0
    for p in paths:
        if p.endswith(".py"):
            n += python_lines(p)
            continue
        text = token.sub(lambda m: m.group(1) or "", open(p).read())
        n += sum(1 for l in text.splitlines() if l.strip())
    return n

def sources(work, gen, target):
    g = lambda *names: [os.path.join(gen, n) for n in names]
    hand = {"c": ("min-c/server.c", "min-c/client.c"), "cpp": ("min-cpp/server.cc", "min-cpp/client.cc")}
    out = {k: [[os.path.join(HERE, f)] for f in v] for k, v in hand.items()}
    out["rust"] = [[os.path.join(STRESS, "rust/src/bin/min-%s.rs" % n)] for n in ("server", "client")]
    out["go"] = [[os.path.join(STRESS, "go/min-%s/main.go" % n)] for n in ("server", "client")]
    generated = {
        "c": g("stress.pb-c.c", "stress.pb-c.h"),
        "cpp": g("stress.pb.cc", "stress.pb.h", "stress.grpc.pb.cc", "stress.grpc.pb.h"),
        "rust": sorted(glob.glob(os.path.join(target, "release/build/stress-rust-*/out/stress.rs")),
                       key=os.path.getmtime)[-1:],
        "go": glob.glob(os.path.join(STRESS, "go/pb/*.go")),
    }
    s = lambda *names: [[os.path.join(STRESS, n)] for n in names]
    out["java"] = s(*["java/src/main/java/impl/Min%s.java" % n for n in ("Server", "Client")])
    out["python"] = s("python/min_server.py", "python/min_client.py")
    out["node"] = s("node/min-server.js", "node/min-client.js")
    out["dotnet"] = s("dotnet/MinServer/Program.cs", "dotnet/MinClient/Program.cs")
    deep = lambda *parts: glob.glob(os.path.join(work, *parts), recursive=True)
    generated["java"] = deep("java/java/target/generated-sources/protobuf/**/*.java")
    generated["python"] = deep("python/gen/*.py")
    generated["node"] = []      # the .proto file is read at run time
    generated["dotnet"] = [f for f in deep("dotnet/artifacts/Stress/obj/**/Stress*.cs")
                           if os.path.basename(f) in ("Stress.cs", "StressGrpc.cs")]
    return out, generated

# ---------------------------------------------------------------- binary size

def libraries(exe):
    """The shared libraries `exe` loads that are not part of the system."""
    found = re.findall(r"=> (/\S+)", run("ldd", exe))
    return sorted({os.path.realpath(p) for p in found
                   if not re.match(r"(libc|libm|libdl|librt|libpthread|libstdc\+\+|libgcc_s)\.so",
                                   os.path.basename(p))})

def stripped_size(path, work):
    copy = os.path.join(work, "strip.tmp")
    shutil.copyfile(path, copy)
    subprocess.run(["strip", copy], capture_output=True)
    n = os.path.getsize(copy)
    os.remove(copy)
    return n

def text_size(path):
    m = re.search(r"^\.text\s+(\d+)", run("size", "-A", path), re.M)
    return int(m.group(1)) if m else 0

def binary_sizes(exe, work):
    libs = libraries(exe)
    return {"exe": stripped_size(exe, work),
            "libs": sum(stripped_size(l, work) for l in libs), "n_libs": len(libs),
            "exe_text": text_size(exe), "lib_text": sum(text_size(l) for l in libs)}

# ---------------------------------------------------------------- servers

def server_argv(bin, lang, port):
    return [os.path.join(bin, "stress-" + lang), "server", "--port", str(port), "--book", BOOK]

def throttle(sample):
    """Reading a process's memory takes its address space lock: do that no
    more than a few times a second."""
    last = [0.0]
    def now_and_then():
        if time.time() - last[0] > 0.25:
            last[0] = time.time()
            sample()
    return now_and_then

def server_run(bin, lang, cpus, conns, pending, calls, rate):
    """A fresh server, loaded by `load`: its memory and CPU."""
    port = free_port()
    server = Child(server_argv(bin, lang, port), cpus)
    load = None
    try:
        if server.line() != "ready":
            raise RuntimeError("server not ready")
        time.sleep(1)
        idle = usage(server.pid)
        load = Child([os.path.join(bin, "load"), str(port), BOOK, str(conns), str(pending),
                      str(calls), str(rate)], cpus=OTHER_CPUS)
        if load.line() != "ready":
            raise RuntimeError("load not ready")
        time.sleep(1)
        connected = usage(server.pid)
        peak = [connected[1], connected[2]]
        def sample():
            u = usage(server.pid)
            peak[0], peak[1] = max(peak[0], u[1]), max(peak[1], u[2])
        load.say("go")
        done = load.line(each=throttle(sample))
        after = usage(server.pid)
        n_threads = threads(server.pid)
        m = re.match(r"done completed=(\d+) errors=(\d+) seconds=([\d.]+)", done)
        if int(m.group(1)) != calls or int(m.group(2)) != 0:
            raise RuntimeError("load: " + done)
        return {"idle_rss": idle[1], "idle_fp": idle[2],
                "conn_rss": connected[1], "conn_fp": connected[2],
                "load_rss": peak[0], "load_fp": peak[1],
                "cpu_us": (after[0] - connected[0]) / calls * 1e6,
                "rate": calls / float(m.group(3)), "threads": n_threads}
    finally:
        if load:
            load.kill()
        server.kill()

# ---------------------------------------------------------------- clients

def client_run(bin, lang, calls, pending):
    """A client of one connection against the C server: its memory and CPU."""
    port = free_port()
    server = Child(server_argv(bin, "c", port), SERVER_CPUS)
    client = None
    try:
        server.line()
        client = Child([os.path.join(bin, "stress-" + lang), "client", "--port", str(port),
                        "--method", "lookup", "--pending", str(pending), "--requests", str(calls),
                        "--duration-ms", "0", "--echo-count", "0", "--book", BOOK],
                       cpus=OTHER_CPUS)
        if client.line() != "ready":
            raise RuntimeError("client not ready")
        start = usage(client.pid)
        peak = [start[1], start[2]]
        def sample():
            u = usage(client.pid)
            if u:
                peak[0], peak[1] = max(peak[0], u[1]), max(peak[1], u[2])
        client.say("go")
        result = client.line(each=throttle(sample))
        _, status, ru = os.wait4(client.pid, 0)
        client.proc.returncode = os.waitstatus_to_exitcode(status)
        if client.proc.returncode != 0 or "errors=0 " not in result:
            raise RuntimeError("client failed: " + result)
        return {"conn_rss": start[1], "conn_fp": start[2], "load_rss": peak[0], "load_fp": peak[1],
                "cpu_us": (ru.ru_utime + ru.ru_stime - start[0]) / calls * 1e6}
    finally:
        if client:
            client.kill()
        server.kill()

def repeat(n, fn):
    """n runs: for each measure (median, min, max)."""
    runs = [fn() for _ in range(n)]
    return {k: (statistics.median(r[k] for r in runs), min(r[k] for r in runs),
                max(r[k] for r in runs)) for k in runs[0]}

# ---------------------------------------------------------------- the report

def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join(["---"] + ["--:"] * (len(head) - 1)) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out) + "\n"

def kb(n):
    return "{:,.0f}".format(n / 1024)

def mb(v):
    return "%.1f" % v[0]

def spread(v):
    return "%.2f (%.2f–%.2f)" % v

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="one short run of each, to try the script")
    ap.add_argument("--work", default=os.path.join(ROOT, "build-compare"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "COMPARISONS.md"))
    ap.add_argument("--check", action="store_true", help="build, check, and stop")
    ap.add_argument("--langs", help="comma separated; default: all that can be built")
    args = ap.parse_args()
    wanted = args.langs.split(",") if args.langs else None
    for lang, tools in OTHERS.items():
        if (wanted is None or lang in wanted) and all(shutil.which(t) for t in tools):
            LANGS.append(lang)
        elif wanted is None or lang in wanted:
            print("not measuring %s: %s not found" % (NAME[lang], " or ".join(tools)))
    if wanted:
        LANGS[:] = [l for l in LANGS if l in wanted or l == "c"]
    global SERVER_CPUS, OTHER_CPUS
    if not sys.platform.startswith("linux"):
        sys.exit("Linux only (see run-docker.sh)")
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        core = open("/sys/devices/system/cpu/cpu%d/topology/core_id" % cpu).read()
        cores.setdefault(int(core), []).append(cpu)
    if len(cores) < 2:
        sys.exit("needs two physical cores")
    first, second = [cores[k] for k in sorted(cores)][:2]
    SERVER_CPUS, OTHER_CPUS, one_cpu = set(first), set(second), {first[0]}
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, hard if hard > 0 else 8192), hard))

    repeats = 1 if args.quick else 5
    calls = 20000 if args.quick else 300000
    rate, rate_calls = 2000, 4000 if args.quick else 20000
    many, pending = 1000, 64
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)

    bin, gen, target = build(work)
    check_minimal(bin)
    check_stress(bin)
    if args.check:
        return

    hand, generated = sources(work, gen, target)
    lines = [[NAME[l], str(code_lines(hand[l][0])), str(code_lines(hand[l][1])),
              "{:,}".format(code_lines(generated[l]))] for l in LANGS]
    disk, text = [], []
    for l in LANGS:
        for role in ("server", "client"):
            label = "%s %s" % (NAME[l], role)
            if l in OTHERS:
                own, libs = DEPLOY[l, role]
                a, b = total_size(own), total_size(libs)
                disk.append([label, kb(a), kb(b), kb(RUNTIME[l]), kb(a + b + RUNTIME[l])])
                continue
            s = binary_sizes(os.path.join(bin, "min-%s-%s" % (l, role)), work)
            disk.append([label, kb(s["exe"]), kb(s["libs"]), "–", kb(s["exe"] + s["libs"])])
            text.append([label, kb(s["exe_text"]), kb(s["lib_text"]), kb(s["exe_text"] + s["lib_text"])])

    variants = []      # (label, program, CPUs)
    for l in LANGS:
        variants.append((NAME[l], l, SERVER_CPUS))
        if l == "c":
            variants.append(("C, poll", "cpoll", SERVER_CPUS))
            variants.append(("C, io_uring", "curing", SERVER_CPUS))
        else:
            variants.append((NAME[l] + ", 1 CPU", l, one_cpu))
    scenarios = {"one": (1, pending, calls, 0), "many": (many, 1, calls, 0),
                 "rate": (1, pending, rate_calls, rate), "manyrate": (many, 1, rate_calls, rate)}
    server = {}
    for label, lang, cpus in variants:
        for key, sc in scenarios.items():
            print("server %s: %s" % (label, key), flush=True)
            conns, per_conn, n, r = sc
            if not r:
                n //= SCALE.get(lang, 1)
            server[label, key] = repeat(repeats, lambda: server_run(
                bin, lang, cpus, conns, per_conn, n, r))
    client = {}
    for l in LANGS:
        print("client %s" % NAME[l], flush=True)
        client[l] = repeat(repeats, lambda: client_run(bin, l, calls // SCALE.get(l, 1), pending))

    s = server
    memory = [[label, mb(s[label, "one"]["idle_fp"]), mb(s[label, "one"]["conn_fp"]),
               mb(s[label, "one"]["load_fp"]), mb(s[label, "many"]["conn_fp"]),
               mb(s[label, "many"]["load_fp"]),
               "%.1f" % ((s[label, "many"]["conn_fp"][0] - s[label, "many"]["idle_fp"][0]) * 1024 / many),
               "%.0f" % s[label, "many"]["threads"][0]] for label, _, _ in variants]
    rss = [[label, mb(s[label, "one"]["idle_rss"]), mb(s[label, "one"]["conn_rss"]),
            mb(s[label, "one"]["load_rss"]), mb(s[label, "many"]["conn_rss"]),
            mb(s[label, "many"]["load_rss"])] for label, _, _ in variants]
    cpu = [[label] + [spread(s[label, k]["cpu_us"]) for k in ("one", "many", "rate", "manyrate")]
           for label, _, _ in variants]
    speed = [[label, "{:,.0f}".format(s[label, "one"]["rate"][0]),
              "{:,.0f}".format(s[label, "many"]["rate"][0]),
              "{:,.0f}".format(s[label, "rate"]["rate"][0]),
              "{:,.0f}".format(s[label, "manyrate"]["rate"][0])] for label, _, _ in variants]
    cmem = [[NAME[l], mb(client[l]["conn_fp"]), mb(client[l]["load_fp"]),
             mb(client[l]["conn_rss"]), mb(client[l]["load_rss"])] for l in LANGS]
    ccpu = [[NAME[l], spread(client[l]["cpu_us"])] for l in LANGS]

    def version(*argv):
        return run(*argv).splitlines()[0].strip()
    cpu_name = re.search(r"model name\s*: (.*)", open("/proc/cpuinfo").read()).group(1)
    gb = int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) / 2**20
    try:
        governor = open("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").read().strip()
    except OSError:
        governor = "unknown"
    container = " in a Docker container (%s)" % platform.freedesktop_os_release()["PRETTY_NAME"] \
        if os.path.exists("/.dockerenv") else ""
    machine = "%s, %d physical cores, %.0f GB, Linux %s%s, CPU governor `%s`" % (
        cpu_name, len(cores), gb, platform.release(), container, governor)
    lock = open(os.path.join(STRESS, "rust/Cargo.lock")).read()
    tonic = re.search(r'name = "tonic"\nversion = "([^"]+)"', lock).group(1)
    grpcgo = re.search(r"google.golang.org/grpc v([\d.]+)", open(os.path.join(STRESS, "go/go.mod")).read()).group(1)
    grpcpp = run("pkg-config", "--modversion", "grpc++",
                 env={"PKG_CONFIG_PATH": os.path.join(os.environ["GRPCPP_PREFIX"], "lib/pkgconfig")}).strip()
    versions = "gRPC C++ %s; tonic %s (%s); grpc-go %s (%s)" % (
        grpcpp, tonic, version("rustc", "--version").rsplit(" (", 1)[0],
        grpcgo, " ".join(version("go", "version").split()[2:3]))
    if "java" in LANGS:
        pom = open(os.path.join(STRESS, "java/pom.xml")).read()
        v = subprocess.run([os.path.join(os.environ.get("JAVA_RUNTIME", "/usr"), "bin/java"),
                            "-version"], capture_output=True, text=True).stderr.split('"')
        versions += "; grpc-java %s (Java %s)" % (re.search(r"<grpc.version>([^<]+)", pom).group(1),
                                                  v[1] if len(v) > 1 else "?")
    if "python" in LANGS:
        req = open(os.path.join(STRESS, "python/requirements.txt")).read()
        versions += "; grpcio %s (Python %s)" % (
            re.search(r"grpcio==(\S+)", req).group(1), platform.python_version())
    if "node" in LANGS:
        pkgs = open(os.path.join(STRESS, "node/package.json")).read()
        versions += "; grpc-js %s (Node %s)" % (
            re.search(r'grpc-js": "([^"]+)', pkgs).group(1), version("node", "--version")[1:])
    if "dotnet" in LANGS:
        proj = open(os.path.join(STRESS, "dotnet/Stress/Stress.csproj")).read()
        versions += "; Grpc.AspNetCore %s (.NET %s)" % (
            re.search(r'Grpc.AspNetCore" Version="([^"]+)', proj).group(1),
            version("dotnet", "--version"))

    report = """# Comparisons

protobuf-c-grpc beside other gRPC implementations: code size, size on disk,
memory and CPU time, for the address book lookup of the stress test (a
server streaming call that returns 2.27 records on average). Throughput and
latency are in [BENCHMARKS.md](BENCHMARKS.md).

This file is generated by `stress/compare/compare.py`; how to run it is in
[stress/compare/README.md](../stress/compare/README.md).
%s
Measured %s on: %s.
%s.

## Source code

Lines, without blank lines and comments, of a minimal server and a minimal
client that do the lookup and nothing else. Generated code is what the code
generators make of `stress.proto` (all of its five methods).

%s
## Size on disk

The minimal programs, release builds, in KB. For the compiled languages,
executables and libraries are stripped; "Libraries" are the shared libraries
loaded that are not part of the base system (glibc and the GCC runtime),
each counted whole, and Rust and Go
are statically linked apart from those. For the others, "Program" is its own
files (with generated code), "Libraries" the packages it uses, and "Runtime"
the installed interpreter or virtual machine.

%s
### Compiled code

The `.text` sections only (machine instructions), in KB.

%s
## Server memory

Private dirty memory (heap, stacks and written data that no other process
shares), in MB. "Connected" is with the connections made and idle; "busy" is the most seen
while they make calls as fast as they are answered. "Per connection" is the
such memory with %d idle connections less that of the idle server, divided by %d,
in KB. Threads are counted after the busy run with %d connections.

%s
Resident set size (MB), which also counts the code and shared pages that are
mapped in:

%s
## Server CPU time per call

Microseconds of user and system time per call, all threads together, from the
connections being up to the last answer: median (lowest–highest) of %d runs.
Full speed is with %d calls in flight on 1 connection, or 1 on each of %d.
The fixed rate is %s calls per second.

%s
Calls per second that these runs reached (at full speed the load generator,
a single thread, may be the limit):

%s
## Client memory and CPU time

The stress test's client of each implementation, one connection with %d calls
in flight, against the C server. Memory is in MB. The clients keep the latency
of every reply (4 bytes each), which is in the busy figures.

%s
CPU time per call, microseconds, median (lowest–highest) of %d runs:

%s
## How to read this

* Java and .NET compile as they run: the measurements start with their servers
  and clients freshly started, so their CPU time includes warming up. Their
  memory is with default heap and collector settings. Python and Node are one
  process each. Python makes a tenth as many calls as the others.
* The memory and CPU figures are of the stress test's implementations
  (`stress/`), which are straightforward uses of each library with no tuning.
  Code and disk sizes are of the minimal programs in `stress/compare/` and
  beside the Rust and Go implementations.
* Each server has one physical core (two hardware threads, CPUs %s), and
  the clients and load generator the other (CPUs %s). "1 CPU" servers have
  one hardware thread. The C programs are single threads, on the epoll adapter
  unless the row says poll or io_uring.
* The client, server and load generator share the machine and talk over the
  loopback interface, without TLS.
* CPU per call depends on how much each side batches, and so on the load:
  compare within a column.
* The load generator and the C server are this library; a server may behave
  differently with other clients.
""" % ("\n**A --quick run: one short repetition, not for conclusions.**\n" if args.quick else "",
       datetime.date.today().isoformat(), machine, versions,
       table(["", "Server", "Client", "Generated"], lines),
       table(["Program", "Program", "Libraries", "Runtime", "Total"], disk),
       table(["Program", "Executable", "Libraries", "Total"], text),
       many, many, many,
       table(["Server", "Idle", "1 conn., connected", "1 conn., busy",
              "%d conn., connected" % many, "%d conn., busy" % many, "Per connection (KB)", "Threads"], memory),
       table(["Server", "Idle", "1 conn., connected", "1 conn., busy",
              "%d conn., connected" % many, "%d conn., busy" % many], rss),
       repeats, pending, many, "{:,}".format(rate),
       table(["Server", "1 conn., full speed", "%d conn., full speed" % many,
              "1 conn., fixed rate", "%d conn., fixed rate" % many], cpu),
       table(["Server", "1 conn., full speed", "%d conn., full speed" % many,
              "1 conn., fixed rate", "%d conn., fixed rate" % many], speed),
       pending,
       table(["Client", "Private dirty, connected", "Private dirty, busy", "RSS, connected", "RSS, busy"], cmem),
       repeats, table(["Client", "CPU µs per call"], ccpu),
       ",".join(map(str, sorted(SERVER_CPUS))), ",".join(map(str, sorted(OTHER_CPUS))))
    open(args.out, "w").write(report)
    print("wrote", args.out)

if __name__ == "__main__":
    main()
