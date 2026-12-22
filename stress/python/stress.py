#!/usr/bin/env python3
"""The stress test's Python implementation: a server or a client of the service
in ../stress.proto, with grpcio's asyncio API.  It speaks the driver's line
protocol (../common.h).  The generated modules (stress_pb2*) must be on
PYTHONPATH.

    stress.py server --port P [--book FILE]
    stress.py client --port P --method M --pending N --requests N
                     --duration-ms D --echo-count C [--book FILE]
"""
import argparse, array, asyncio, math, os, sys, time

import grpc
import stress_pb2 as pb
import stress_pb2_grpc

book = []

def load_book(path):
    with open(path) as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line and not line.startswith("#"):
                book.append(tuple(line.split("\t")))

def row_matches(r, first, last):
    return (not first or first.lower() == r[0].lower()) and \
        (not last or last.lower() == r[1].lower())

def query_for(i):
    r = book[i % len(book)]
    if i % 7 == 0:
        return "Zzyzx", "Nobody"
    if i % 3 == 0:
        return "", r[1]
    return r[0], r[1]

def record(a):
    return (a.first_name, a.last_name, a.street, a.city, a.state, a.zip, a.phone)

class Service(stress_pb2_grpc.StressServicer):
    async def Noop(self, r, context):
        return pb.Rsp(id=r.id, sent_ns=r.sent_ns)

    async def Spin(self, r, context):
        end = time.monotonic() + r.duration_ms / 1000
        while time.monotonic() < end:
            pass
        return pb.Rsp(id=r.id, sent_ns=r.sent_ns)

    async def Delay(self, r, context):
        await asyncio.sleep(r.duration_ms / 1000)
        return pb.Rsp(id=r.id, sent_ns=r.sent_ns)

    async def Echo(self, requests, context):
        async for r in requests:
            yield pb.Rsp(id=r.id, sent_ns=r.sent_ns)

    async def Collect(self, requests, context):
        # one answer: the first message's call, and how many came
        rsp = pb.Rsp()
        async for r in requests:
            if rsp.count == 0:
                rsp.id, rsp.sent_ns = r.id, r.sent_ns
            rsp.count += 1
        return rsp

    async def Lookup(self, q, context):
        for r in book:
            if row_matches(r, q.first_name, q.last_name):
                yield pb.Address(id=q.id, sent_ns=q.sent_ns, first_name=r[0],
                                 last_name=r[1], street=r[2], city=r[3],
                                 state=r[4], zip=r[5], phone=r[6])

async def run_server(o):
    server = grpc.aio.server()
    stress_pb2_grpc.add_StressServicer_to_server(Service(), server)
    server.add_insecure_port("127.0.0.1:%d" % o.port)
    await server.start()
    print("ready", flush=True)
    await server.wait_for_termination()

class Totals:
    def __init__(self):
        self.errors = self.wrong = self.expected = 0
        self.latencies = array.array("I")

    def reply(self, ok, sent_ns):
        if not ok:
            self.wrong += 1
        self.latencies.append(max(time.monotonic_ns() - sent_ns, 0) // 1000)

async def one_call(stub, t, o, i):
    method = o.method
    if method == "mixed":
        method = ("noop", "spin", "delay", "echo", "lookup", "collect")[i % 6]
    if method in ("noop", "spin", "delay"):
        t.expected += 1
        call = {"noop": stub.Noop, "spin": stub.Spin, "delay": stub.Delay}[method]
        r = await call(pb.Req(id=i, sent_ns=time.monotonic_ns(), duration_ms=o.duration_ms))
        t.reply(r.id == i, r.sent_ns)
    elif method == "echo":
        t.expected += o.echo_count
        call = stub.Echo()

        async def read():
            async for r in call:
                t.reply(r.id == i, r.sent_ns)

        reader = asyncio.ensure_future(read())
        for _ in range(o.echo_count):
            await call.write(pb.Req(id=i, sent_ns=time.monotonic_ns()))
        await call.done_writing()
        await reader
    elif method == "collect":
        n = max(o.echo_count, 1)
        t.expected += 1

        async def requests():
            for _ in range(n):
                yield pb.Req(id=i, sent_ns=time.monotonic_ns())

        r = await stub.Collect(requests())
        t.reply(r.id == i and r.count == n, r.sent_ns)
    else:
        first, last = query_for(i)
        matches = {r for r in book if row_matches(r, first, last)}
        t.expected += sum(row_matches(r, first, last) for r in book)
        query = pb.Query(id=i, sent_ns=time.monotonic_ns(), first_name=first, last_name=last)
        async for a in stub.Lookup(query):
            t.reply(a.id == i and record(a) in matches, a.sent_ns)

async def run_client(o):
    async with grpc.aio.insecure_channel("127.0.0.1:%d" % o.port) as channel:
        stub = stress_pb2_grpc.StressStub(channel)
        await stub.Noop(pb.Req(), wait_for_ready=True, timeout=30)
        print("ready", flush=True)
        if sys.stdin.readline().strip() != "go":
            return 1
        t = Totals()
        ids = iter(range(1, o.requests + 1))

        async def worker():
            for i in ids:
                try:
                    await one_call(stub, t, o, i)
                except grpc.RpcError as e:
                    if t.errors == 0:
                        print("client %d: failed: %s" % (os.getpid(), e), file=sys.stderr)
                    t.errors += 1

        start = time.monotonic()
        await asyncio.gather(*(worker() for _ in range(o.pending)))
        elapsed = time.monotonic() - start

    lat = sorted(t.latencies)
    n = len(lat)
    mean = sum(lat) / n if n else 0.0
    stddev = math.sqrt(sum((x - mean) ** 2 for x in lat) / n) if n else 0.0
    pick = lambda i: lat[min(i, n - 1)] if n else 0
    print("result completed=%d errors=%d replies=%d elapsed_s=%.6f mean_us=%.1f "
          "stddev_us=%.1f min_us=%d p50_us=%d p99_us=%d max_us=%d"
          % (o.requests, t.errors, n, elapsed, mean, stddev, pick(0), pick(n // 2),
             pick(n * 99 // 100), pick(n - 1)), flush=True)
    return 1 if t.errors or t.wrong or n != t.expected else 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=("server", "client"))
    ap.add_argument("--port", type=int, default=50099)
    ap.add_argument("--method", default="noop")
    ap.add_argument("--pending", type=int, default=10)
    ap.add_argument("--requests", type=int, default=1000)
    ap.add_argument("--duration-ms", type=int, default=1)
    ap.add_argument("--echo-count", type=int, default=4)
    ap.add_argument("--book")
    o = ap.parse_args()
    if o.book:
        load_book(o.book)
    sys.exit(asyncio.run(run_server(o) if o.role == "server" else run_client(o)))

if __name__ == "__main__":
    main()
