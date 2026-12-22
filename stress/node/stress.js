// The stress test's Node.js implementation: a server or a client of the
// service in ../stress.proto, with @grpc/grpc-js. It speaks the driver's line
// protocol (../common.h). STRESS_PROTO names stress.proto.
//
//   node stress.js server --port P [--book FILE]
//   node stress.js client --port P --method M --pending N --requests N
//                         --duration-ms D --echo-count C [--book FILE]
'use strict';
const fs = require('fs');
const path = require('path');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');

const protoFile = process.env.STRESS_PROTO || path.join(__dirname, '..', 'stress.proto');
const { stress } = grpc.loadPackageDefinition(protoLoader.loadSync(protoFile,
  { keepCase: true, longs: Number, defaults: true }));

const book = [];
function loadBook(file) {
  for (const line of fs.readFileSync(file, 'utf8').split('\n'))
    if (line && line[0] !== '#') book.push(line.replace(/\r$/, '').split('\t'));
}
const rowMatches = (r, first, last) =>
  (!first || first.toLowerCase() === r[0].toLowerCase()) &&
  (!last || last.toLowerCase() === r[1].toLowerCase());
function queryFor(id) {
  const r = book[id % book.length];
  if (id % 7 === 0) return ['Zzyzx', 'Nobody'];
  if (id % 3 === 0) return ['', r[1]];
  return [r[0], r[1]];
}
const fields = ['first_name', 'last_name', 'street', 'city', 'state', 'zip', 'phone'];

const base = process.hrtime.bigint();
const nowNs = () => Number(process.hrtime.bigint() - base);

const reply = (r) => ({ id: r.id, sent_ns: r.sent_ns });
const service = {
  Noop: (call, done) => done(null, reply(call.request)),
  Spin: (call, done) => {
    const end = nowNs() + call.request.duration_ms * 1e6;
    while (nowNs() < end);
    done(null, reply(call.request));
  },
  Delay: (call, done) => setTimeout(() => done(null, reply(call.request)), call.request.duration_ms),
  Echo: (call) => {
    call.on('data', (r) => call.write(reply(r)));
    call.on('end', () => call.end());
  },
  Collect: (call, done) => {
    // one answer: the first message's call, and how many came
    const rsp = { id: 0, sent_ns: 0, count: 0 };
    call.on('data', (r) => {
      if (rsp.count++ === 0) { rsp.id = r.id; rsp.sent_ns = r.sent_ns; }
    });
    call.on('end', () => done(null, rsp));
  },
  Lookup: (call) => {
    const q = call.request;
    for (const r of book) {
      if (!rowMatches(r, q.first_name, q.last_name)) continue;
      const a = reply(q);
      fields.forEach((f, i) => { a[f] = r[i]; });
      call.write(a);
    }
    call.end();
  },
};

function runServer(o) {
  const server = new grpc.Server();
  server.addService(stress.Stress.service, service);
  server.bindAsync(`127.0.0.1:${o.port}`, grpc.ServerCredentials.createInsecure(), (err) => {
    if (err) {
      console.error(err.message);
      process.exit(1);
    }
    console.log('ready');
  });
}

function runClient(o) {
  const client = new stress.Stress(`127.0.0.1:${o.port}`, grpc.credentials.createInsecure());
  let issued = 0, completed = 0, errors = 0, wrong = 0, expected = 0, start = 0;
  const latencies = [];
  const got = (ok, sentNs) => {
    if (!ok) wrong++;
    latencies.push(Math.max(Math.floor((nowNs() - sentNs) / 1000), 0));
  };

  function oneCall(id, finished) {
    let method = o.method;
    if (method === 'mixed') method = ['noop', 'spin', 'delay', 'echo', 'lookup', 'collect'][id % 6];
    const failed = (err) => {
      if (errors++ === 0) console.error(`client ${process.pid}: ${method} failed: ${err.message}`);
    };
    if (method === 'noop' || method === 'spin' || method === 'delay') {
      expected++;
      const name = method[0].toUpperCase() + method.slice(1);
      client[name]({ id, sent_ns: nowNs(), duration_ms: o['duration-ms'] }, (err, r) => {
        if (err) failed(err); else got(r.id === id, r.sent_ns);
        finished();
      });
      return;
    }
    if (method === 'collect') {
      const n = Math.max(o['echo-count'], 1);
      expected++;
      const stream = client.Collect((err, r) => {
        if (err) failed(err); else got(r.id === id && r.count === n, r.sent_ns);
        finished();
      });
      for (let i = 0; i < n; i++) stream.write({ id, sent_ns: nowNs() });
      stream.end();
      return;
    }
    let stream, first, last, matches;
    if (method === 'echo') {
      expected += o['echo-count'];
      stream = client.Echo();
    } else {
      [first, last] = queryFor(id);
      matches = book.filter((r) => rowMatches(r, first, last));
      expected += matches.length;
      stream = client.Lookup({ id, sent_ns: nowNs(), first_name: first, last_name: last });
    }
    stream.on('data', (a) => got(a.id === id &&
      (!matches || matches.some((r) => fields.every((f, i) => a[f] === r[i]))), a.sent_ns));
    stream.on('error', failed);
    stream.on('status', finished);
    if (method === 'echo') {
      for (let i = 0; i < o['echo-count']; i++) stream.write({ id, sent_ns: nowNs() });
      stream.end();
    }
  }

  function report() {
    const elapsed = (nowNs() - start) / 1e9;
    latencies.sort((a, b) => a - b);
    const n = latencies.length;
    const mean = n ? latencies.reduce((s, x) => s + x, 0) / n : 0;
    const stddev = n ? Math.sqrt(latencies.reduce((s, x) => s + (x - mean) ** 2, 0) / n) : 0;
    const pick = (i) => (n ? latencies[Math.min(i, n - 1)] : 0);
    process.stdout.write(`result completed=${completed} errors=${errors} replies=${n} ` +
      `elapsed_s=${elapsed.toFixed(6)} mean_us=${mean.toFixed(1)} stddev_us=${stddev.toFixed(1)} ` +
      `min_us=${pick(0)} p50_us=${pick(n >> 1)} p99_us=${pick(Math.floor(n * 99 / 100))} ` +
      `max_us=${pick(n - 1)}\n`, () => process.exit(errors || wrong || n !== expected ? 1 : 0));
  }

  function next() {
    if (issued >= o.requests) return;
    oneCall(++issued, () => {
      if (++completed === o.requests) report(); else next();
    });
  }

  client.Noop({}, new grpc.Metadata({ waitForReady: true }), (err) => {
    if (err) {
      console.error(`cannot connect: ${err.message}`);
      process.exit(1);
    }
    console.log('ready');
    process.stdin.once('data', (d) => {
      if (d.toString().trim() !== 'go') process.exit(1);
      start = nowNs();
      for (let i = 0; i < o.pending; i++) next();
    });
  });
}

const role = process.argv[2];
const o = { port: 50099, method: 'noop', pending: 10, requests: 1000, 'duration-ms': 1, 'echo-count': 4 };
for (let i = 3; i + 1 < process.argv.length; i += 2) {
  const key = process.argv[i].slice(2), value = process.argv[i + 1];
  o[key] = key === 'method' || key === 'book' ? value : Number(value);
}
if (o.book) loadBook(o.book);
if (role === 'server') runServer(o);
else if (role === 'client') runClient(o);
else process.exit(2);
