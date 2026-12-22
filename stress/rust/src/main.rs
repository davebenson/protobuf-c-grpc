//! The stress test's Rust implementation: a server or a client of the service
//! in ../stress.proto, written with tonic. It is started by the driver
//! (../driver.cc) and speaks its line protocol (../common.h): it prints
//! "ready" when it can (a server: listening; a client: connected), a client
//! then waits for a line "go" on its standard input, and prints one line of
//! results at the end.
//!
//!   stress-rust server --port P [--book FILE]
//!   stress-rust client --port P --method M --pending N --requests N
//!                      --duration-ms D --echo-count C [--book FILE]

use std::io::{BufRead, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

pub mod stress {
    tonic::include_proto!("stress");
}
use stress::stress_client::StressClient;
use stress::stress_server::{Stress, StressServer};
use stress::{Address, Query, Req, Rsp};

// ---------------------------------------------------------------------------
// the address book, and the checks on it (the same as common.c)

#[derive(Clone)]
struct Row {
    first: String,
    last: String,
    street: String,
    city: String,
    state: String,
    zip: String,
    phone: String,
}

static BOOK: OnceLock<Vec<Row>> = OnceLock::new();

fn book() -> &'static [Row] {
    BOOK.get().map(|v| v.as_slice()).unwrap_or(&[])
}

fn load_book(path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 7 {
            return Err(format!("{path}: bad line: {line}"));
        }
        rows.push(Row {
            first: f[0].into(),
            last: f[1].into(),
            street: f[2].into(),
            city: f[3].into(),
            state: f[4].into(),
            zip: f[5].into(),
            phone: f[6].into(),
        });
    }
    if rows.is_empty() {
        return Err(format!("{path}: no records"));
    }
    BOOK.set(rows).map_err(|_| "book loaded twice".to_string())
}

/// An empty query field matches anything; names are compared ignoring case.
fn row_matches(r: &Row, first: &str, last: &str) -> bool {
    (first.is_empty() || first.eq_ignore_ascii_case(&r.first))
        && (last.is_empty() || last.eq_ignore_ascii_case(&r.last))
}

fn count_matches(first: &str, last: &str) -> u64 {
    book().iter().filter(|r| row_matches(r, first, last)).count() as u64
}

/// The query of call `id`: a person, or only a last name, or (every 7th)
/// somebody who is not there.
fn query_for(id: i64) -> (String, String) {
    let r = &book()[(id as usize) % book().len()];
    if id % 7 == 0 {
        ("Zzyzx".into(), "Nobody".into())
    } else if id % 3 == 0 {
        (String::new(), r.last.clone())
    } else {
        (r.first.clone(), r.last.clone())
    }
}

fn address_valid(id: i64, a: &Address) -> bool {
    let (first, last) = query_for(id);
    book().iter().any(|r| {
        row_matches(r, &first, &last)
            && a.first_name == r.first
            && a.last_name == r.last
            && a.street == r.street
            && a.city == r.city
            && a.state == r.state
            && a.zip == r.zip
            && a.phone == r.phone
    })
}

fn now_ns() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Noop,
    Spin,
    Delay,
    Echo,
    Lookup,
    Collect,
}

fn method_for(name: &str, id: i64) -> Method {
    match name {
        "noop" => Method::Noop,
        "spin" => Method::Spin,
        "delay" => Method::Delay,
        "echo" => Method::Echo,
        "lookup" => Method::Lookup,
        "collect" => Method::Collect,
        _ => [Method::Noop, Method::Spin, Method::Delay, Method::Echo, Method::Lookup, Method::Collect]
            [(id % 6) as usize], // mixed
    }
}

// ---------------------------------------------------------------------------
// the server

type RspStream = Pin<Box<dyn Stream<Item = Result<Rsp, Status>> + Send>>;
type AddressStream = Pin<Box<dyn Stream<Item = Result<Address, Status>> + Send>>;

#[derive(Default)]
struct Service;

#[tonic::async_trait]
impl Stress for Service {
    async fn noop(&self, req: Request<Req>) -> Result<Response<Rsp>, Status> {
        let r = req.into_inner();
        Ok(Response::new(Rsp { id: r.id, sent_ns: r.sent_ns, count: 0 }))
    }

    async fn spin(&self, req: Request<Req>) -> Result<Response<Rsp>, Status> {
        let r = req.into_inner();
        let end = Instant::now() + Duration::from_millis(r.duration_ms.max(0) as u64);
        tokio::task::block_in_place(|| while Instant::now() < end {});
        Ok(Response::new(Rsp { id: r.id, sent_ns: r.sent_ns, count: 0 }))
    }

    async fn delay(&self, req: Request<Req>) -> Result<Response<Rsp>, Status> {
        let r = req.into_inner();
        tokio::time::sleep(Duration::from_millis(r.duration_ms.max(0) as u64)).await;
        Ok(Response::new(Rsp { id: r.id, sent_ns: r.sent_ns, count: 0 }))
    }

    type EchoStream = RspStream;

    async fn echo(&self, req: Request<Streaming<Req>>) -> Result<Response<RspStream>, Status> {
        let out = req
            .into_inner()
            .map(|r| r.map(|r| Rsp { id: r.id, sent_ns: r.sent_ns, count: 0 }));
        Ok(Response::new(Box::pin(out)))
    }

    // One answer for the stream: the first message's call, and how many came.
    async fn collect(&self, req: Request<Streaming<Req>>) -> Result<Response<Rsp>, Status> {
        let mut s = req.into_inner();
        let mut rsp = Rsp { id: 0, sent_ns: 0, count: 0 };
        while let Some(r) = s.message().await? {
            if rsp.count == 0 {
                rsp.id = r.id;
                rsp.sent_ns = r.sent_ns;
            }
            rsp.count += 1;
        }
        Ok(Response::new(rsp))
    }

    type LookupStream = AddressStream;

    async fn lookup(&self, req: Request<Query>) -> Result<Response<AddressStream>, Status> {
        let q = req.into_inner();
        let found: Vec<Result<Address, Status>> = book()
            .iter()
            .filter(|r| row_matches(r, &q.first_name, &q.last_name))
            .map(|r| {
                Ok(Address {
                    id: q.id,
                    sent_ns: q.sent_ns,
                    first_name: r.first.clone(),
                    last_name: r.last.clone(),
                    street: r.street.clone(),
                    city: r.city.clone(),
                    state: r.state.clone(),
                    zip: r.zip.clone(),
                    phone: r.phone.clone(),
                })
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(found))))
    }
}

async fn run_server(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("ready");
    std::io::stdout().flush()?;
    tonic::transport::Server::builder()
        .add_service(StressServer::new(Service))
        .serve_with_incoming(TcpListenerStream::new(listener).map(|c| {
            // as tonic's serve() would: without it Nagle's algorithm and the
            // delayed ACK stall the replies
            c.and_then(|s| s.set_nodelay(true).map(|_| s))
        }))
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// a client

struct Options {
    port: u16,
    method: String,
    pending: usize,
    requests: i64,
    duration_ms: i32,
    echo_count: usize,
}

#[derive(Default)]
struct Totals {
    errors: u64,
    replies: u64,
    wrong: u64,
    latencies: Vec<u32>,
}

struct Shared {
    totals: Mutex<Totals>,
    expected: AtomicU64,
}

impl Shared {
    fn reply(&self, ok: bool, sent_ns: i64) {
        let mut t = self.totals.lock().unwrap();
        t.replies += 1;
        if !ok {
            t.wrong += 1;
        }
        t.latencies.push(((now_ns() - sent_ns) / 1000).clamp(0, u32::MAX as i64) as u32);
    }

    fn failed(&self, what: &str, status: &Status) {
        let mut t = self.totals.lock().unwrap();
        if t.errors == 0 {
            eprintln!("client {}: {} failed: {}", std::process::id(), what, status);
        }
        t.errors += 1;
    }
}

async fn one_call(
    mut client: StressClient<tonic::transport::Channel>,
    shared: Arc<Shared>,
    o: Arc<Options>,
    id: i64,
) {
    match method_for(&o.method, id) {
        m @ (Method::Noop | Method::Spin | Method::Delay) => {
            let req = Req { id, sent_ns: now_ns(), duration_ms: o.duration_ms };
            shared.expected.fetch_add(1, Ordering::Relaxed);
            let res = match m {
                Method::Noop => client.noop(req).await,
                Method::Spin => client.spin(req).await,
                _ => client.delay(req).await,
            };
            match res {
                Ok(r) => {
                    let r = r.into_inner();
                    shared.reply(r.id == id, r.sent_ns);
                }
                Err(s) => shared.failed("unary call", &s),
            }
        }
        Method::Echo => {
            let (tx, rx) = tokio::sync::mpsc::channel::<Req>(o.echo_count.max(1));
            for _ in 0..o.echo_count {
                let _ = tx.send(Req { id, sent_ns: now_ns(), duration_ms: 0 }).await;
            }
            drop(tx); // the end of the request stream
            shared.expected.fetch_add(o.echo_count as u64, Ordering::Relaxed);
            match client.echo(ReceiverStream::new(rx)).await {
                Ok(r) => {
                    let mut s = r.into_inner();
                    loop {
                        match s.message().await {
                            Ok(Some(r)) => shared.reply(r.id == id, r.sent_ns),
                            Ok(None) => break,
                            Err(e) => {
                                shared.failed("Echo", &e);
                                break;
                            }
                        }
                    }
                }
                Err(s) => shared.failed("Echo", &s),
            }
        }
        Method::Collect => {
            let n = o.echo_count.max(1);
            let (tx, rx) = tokio::sync::mpsc::channel::<Req>(n);
            for _ in 0..n {
                let _ = tx.send(Req { id, sent_ns: now_ns(), duration_ms: 0 }).await;
            }
            drop(tx); // the end of the request stream
            shared.expected.fetch_add(1, Ordering::Relaxed);
            match client.collect(ReceiverStream::new(rx)).await {
                Ok(r) => {
                    let r = r.into_inner();
                    shared.reply(r.id == id && r.count == n as i64, r.sent_ns);
                }
                Err(s) => shared.failed("Collect", &s),
            }
        }
        Method::Lookup => {
            let (first, last) = query_for(id);
            shared.expected.fetch_add(count_matches(&first, &last), Ordering::Relaxed);
            let q = Query { id, sent_ns: now_ns(), first_name: first, last_name: last };
            match client.lookup(q).await {
                Ok(r) => {
                    let mut s = r.into_inner();
                    loop {
                        match s.message().await {
                            Ok(Some(a)) => shared.reply(a.id == id && address_valid(id, &a), a.sent_ns),
                            Ok(None) => break,
                            Err(e) => {
                                shared.failed("Lookup", &e);
                                break;
                            }
                        }
                    }
                }
                Err(s) => shared.failed("Lookup", &s),
            }
        }
    }
}

async fn run_client(o: Options) -> Result<i32, Box<dyn std::error::Error>> {
    let o = Arc::new(o);
    let channel = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", o.port))?
        .connect()
        .await?;
    let client = StressClient::new(channel);

    // one call that is not counted, so that the connection is up
    client.clone().noop(Req::default()).await?;
    println!("ready");
    std::io::stdout().flush()?;
    let go = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map(|_| line)
    })
    .await??;
    if go.trim() != "go" {
        return Ok(1);
    }

    let shared = Arc::new(Shared { totals: Mutex::new(Totals::default()), expected: AtomicU64::new(0) });
    let permits = Arc::new(Semaphore::new(o.pending));
    let t_start = now_ns();
    let mut tasks = Vec::new();
    for id in 1..=o.requests {
        let permit = permits.clone().acquire_owned().await?;
        let (c, s, o2) = (client.clone(), shared.clone(), o.clone());
        tasks.push(tokio::spawn(async move {
            one_call(c, s, o2, id).await;
            drop(permit);
        }));
        // do not let the finished tasks pile up
        if tasks.len() >= 4096 {
            tasks.retain(|t| !t.is_finished());
        }
    }
    for t in tasks {
        let _ = t.await;
    }
    let t_end = now_ns();

    let mut t = shared.totals.lock().unwrap();
    let expected = shared.expected.load(Ordering::Relaxed);
    let mut bad = t.errors != 0 || t.wrong != 0 || t.replies != expected;
    if t.wrong != 0 {
        eprintln!("client {}: {} replies for the wrong call", std::process::id(), t.wrong);
    }
    if t.replies != expected {
        eprintln!("client {}: {} replies, expected {}", std::process::id(), t.replies, expected);
        bad = true;
    }
    t.latencies.sort_unstable();
    let n = t.latencies.len();
    let (mean, stddev, min, p50, p99, max) = if n == 0 {
        (0.0, 0.0, 0, 0, 0, 0)
    } else {
        let mean = t.latencies.iter().map(|&x| x as f64).sum::<f64>() / n as f64;
        // the deviations from the mean, not sum(x^2) - mean^2: that loses digits
        let var = t.latencies.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / n as f64;
        (
            mean,
            var.sqrt(),
            t.latencies[0],
            t.latencies[n / 2],
            t.latencies[((n * 99) / 100).min(n - 1)],
            t.latencies[n - 1],
        )
    };
    println!(
        "result completed={} errors={} replies={} elapsed_s={:.6} mean_us={:.1} stddev_us={:.1} min_us={} p50_us={} p99_us={} max_us={}",
        o.requests, t.errors, t.replies, (t_end - t_start) as f64 / 1e9, mean, stddev, min, p50, p99, max
    );
    std::io::stdout().flush()?;
    Ok(if bad { 1 } else { 0 })
}

// ---------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = || -> ! {
        eprintln!("usage: {} server|client --port P [--method M --pending N --requests N --duration-ms D --echo-count C] [--book FILE]", args[0]);
        std::process::exit(2)
    };
    if args.len() < 2 {
        usage();
    }
    let role = args[1].as_str();
    let mut o = Options {
        port: 50099,
        method: "noop".into(),
        pending: 10,
        requests: 1000,
        duration_ms: 1,
        echo_count: 4,
    };
    let mut book_path: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_else(|| usage());
        match args[i].as_str() {
            "--port" => o.port = v.parse().unwrap_or_else(|_| usage()),
            "--method" => o.method = v,
            "--pending" => o.pending = v.parse().unwrap_or_else(|_| usage()),
            "--requests" => o.requests = v.parse().unwrap_or_else(|_| usage()),
            "--duration-ms" => o.duration_ms = v.parse().unwrap_or_else(|_| usage()),
            "--echo-count" => o.echo_count = v.parse().unwrap_or_else(|_| usage()),
            "--book" => book_path = Some(v),
            _ => usage(),
        }
        i += 2;
    }
    if let Some(p) = book_path {
        if let Err(e) = load_book(&p) {
            eprintln!("stress-rust: {e}");
            std::process::exit(2);
        }
    }
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let status = match role {
        "server" => rt.block_on(run_server(o.port)).map(|_| 0),
        "client" => rt.block_on(run_client(o)),
        _ => usage(),
    };
    match status {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("stress-rust: {e}");
            std::process::exit(1);
        }
    }
}
