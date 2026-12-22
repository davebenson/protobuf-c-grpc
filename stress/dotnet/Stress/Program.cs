// The stress test's C# implementation: a server (ASP.NET Core) or a client
// (Grpc.Net.Client) of the service in ../../stress.proto. It speaks the
// driver's line protocol (../../common.h).
//
//   Stress server --port P [--book FILE]
//   Stress client --port P --method M --pending N --requests N
//                 --duration-ms D --echo-count C [--book FILE]
using System.Diagnostics;
using System.Globalization;
using System.Net;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Stress;

var o = new Dictionary<string, string>
{
    ["port"] = "50099", ["method"] = "noop", ["pending"] = "10", ["requests"] = "1000",
    ["duration-ms"] = "1", ["echo-count"] = "4",
};
for (var i = 1; i + 1 < args.Length; i += 2)
    o[args[i][2..]] = args[i + 1];
if (o.TryGetValue("book", out var path))
    Book.Load(path);

if (args.Length > 0 && args[0] == "server")
{
    var builder = WebApplication.CreateBuilder();
    builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, int.Parse(o["port"]),
        l => l.Protocols = HttpProtocols.Http2));
    builder.Services.AddGrpc();
    var app = builder.Build();
    app.MapGrpcService<Service>();
    await app.StartAsync();
    Console.WriteLine("ready");
    await app.WaitForShutdownAsync();
    return 0;
}
return await Client.Run(o);

static class Book
{
    public static readonly List<string[]> Rows = new();

    public static void Load(string path)
    {
        foreach (var line in File.ReadLines(path))
            if (line.Length > 0 && line[0] != '#')
                Rows.Add(line.Split('\t'));
    }

    public static bool Matches(string[] r, string first, string last) =>
        (first.Length == 0 || first.Equals(r[0], StringComparison.OrdinalIgnoreCase)) &&
        (last.Length == 0 || last.Equals(r[1], StringComparison.OrdinalIgnoreCase));

    public static (string, string) QueryFor(long id)
    {
        var r = Rows[(int)(id % Rows.Count)];
        if (id % 7 == 0) return ("Zzyzx", "Nobody");
        if (id % 3 == 0) return ("", r[1]);
        return (r[0], r[1]);
    }
}

sealed class Service : global::Stress.Stress.StressBase
{
    static Rsp Reply(Req r) => new() { Id = r.Id, SentNs = r.SentNs };

    public override Task<Rsp> Noop(Req r, ServerCallContext context) => Task.FromResult(Reply(r));

    public override Task<Rsp> Spin(Req r, ServerCallContext context)
    {
        var watch = Stopwatch.StartNew();
        while (watch.ElapsedMilliseconds < r.DurationMs) { }
        return Task.FromResult(Reply(r));
    }

    public override async Task<Rsp> Delay(Req r, ServerCallContext context)
    {
        await Task.Delay(r.DurationMs);
        return Reply(r);
    }

    public override async Task Echo(IAsyncStreamReader<Req> requests, IServerStreamWriter<Rsp> replies,
        ServerCallContext context)
    {
        await foreach (var r in requests.ReadAllAsync())
            await replies.WriteAsync(Reply(r));
    }

    // One answer: the first message's call, and how many came.
    public override async Task<Rsp> Collect(IAsyncStreamReader<Req> requests, ServerCallContext context)
    {
        var rsp = new Rsp();
        await foreach (var r in requests.ReadAllAsync())
        {
            if (rsp.Count++ == 0)
            {
                rsp.Id = r.Id;
                rsp.SentNs = r.SentNs;
            }
        }
        return rsp;
    }

    public override async Task Lookup(Query q, IServerStreamWriter<Address> replies,
        ServerCallContext context)
    {
        foreach (var r in Book.Rows)
            if (Book.Matches(r, q.FirstName, q.LastName))
                await replies.WriteAsync(new Address
                {
                    Id = q.Id, SentNs = q.SentNs, FirstName = r[0], LastName = r[1], Street = r[2],
                    City = r[3], State = r[4], Zip = r[5], Phone = r[6],
                });
    }
}

static class Client
{
    static long errors, wrong, expected;
    static readonly List<uint> latencies = new();

    static long NowNs() => (long)(Stopwatch.GetTimestamp() * (1e9 / Stopwatch.Frequency));

    static void Got(bool ok, long sentNs)
    {
        lock (latencies)
        {
            if (!ok) wrong++;
            latencies.Add((uint)Math.Max((NowNs() - sentNs) / 1000, 0));
        }
    }

    static async Task OneCall(global::Stress.Stress.StressClient c, string method, long id,
        int durationMs, int echoCount)
    {
        if (method == "mixed")
            method = new[] { "noop", "spin", "delay", "echo", "lookup", "collect" }[id % 6];
        if (method is "noop" or "spin" or "delay")
        {
            Interlocked.Increment(ref expected);
            var req = new Req { Id = id, SentNs = NowNs(), DurationMs = durationMs };
            var r = method == "noop" ? await c.NoopAsync(req)
                : method == "spin" ? await c.SpinAsync(req) : await c.DelayAsync(req);
            Got(r.Id == id, r.SentNs);
        }
        else if (method == "echo")
        {
            Interlocked.Add(ref expected, echoCount);
            using var call = c.Echo();
            var reader = Task.Run(async () =>
            {
                await foreach (var r in call.ResponseStream.ReadAllAsync())
                    Got(r.Id == id, r.SentNs);
            });
            for (var i = 0; i < echoCount; i++)
                await call.RequestStream.WriteAsync(new Req { Id = id, SentNs = NowNs() });
            await call.RequestStream.CompleteAsync();
            await reader;
        }
        else if (method == "collect")
        {
            var n = Math.Max(echoCount, 1);
            Interlocked.Increment(ref expected);
            using var call = c.Collect();
            for (var i = 0; i < n; i++)
                await call.RequestStream.WriteAsync(new Req { Id = id, SentNs = NowNs() });
            await call.RequestStream.CompleteAsync();
            var r = await call.ResponseAsync;
            Got(r.Id == id && r.Count == n, r.SentNs);
        }
        else
        {
            var (first, last) = Book.QueryFor(id);
            var matches = Book.Rows.Where(r => Book.Matches(r, first, last)).ToList();
            Interlocked.Add(ref expected, matches.Count);
            using var call = c.Lookup(new Query { Id = id, SentNs = NowNs(), FirstName = first, LastName = last });
            await foreach (var a in call.ResponseStream.ReadAllAsync())
            {
                string[] got = { a.FirstName, a.LastName, a.Street, a.City, a.State, a.Zip, a.Phone };
                Got(a.Id == id && matches.Any(r => r.SequenceEqual(got)), a.SentNs);
            }
        }
    }

    public static async Task<int> Run(Dictionary<string, string> o)
    {
        using var channel = GrpcChannel.ForAddress($"http://127.0.0.1:{o["port"]}");
        var c = new global::Stress.Stress.StressClient(channel);
        await c.NoopAsync(new Req(), new CallOptions(deadline: DateTime.UtcNow.AddSeconds(30))
            .WithWaitForReady());
        Console.WriteLine("ready");
        if (Console.ReadLine()?.Trim() != "go")
            return 1;

        long requests = long.Parse(o["requests"]), next = 0;
        var method = o["method"];
        int durationMs = int.Parse(o["duration-ms"]), echoCount = int.Parse(o["echo-count"]);
        var watch = Stopwatch.StartNew();
        await Task.WhenAll(Enumerable.Range(0, int.Parse(o["pending"])).Select(_ => Task.Run(async () =>
        {
            for (long id; (id = Interlocked.Increment(ref next)) <= requests;)
            {
                try
                {
                    await OneCall(c, method, id, durationMs, echoCount);
                }
                catch (RpcException e)
                {
                    if (Interlocked.Increment(ref errors) == 1)
                        Console.Error.WriteLine($"client: {method} failed: {e.Status}");
                }
            }
        })));
        var elapsed = watch.Elapsed.TotalSeconds;

        latencies.Sort();
        var n = latencies.Count;
        var mean = n > 0 ? latencies.Average(x => (double)x) : 0;
        var stddev = n > 0 ? Math.Sqrt(latencies.Average(x => (x - mean) * (x - mean))) : 0;
        uint Pick(long i) => n > 0 ? latencies[(int)Math.Min(i, n - 1)] : 0;
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"result completed={requests} errors={errors} replies={n} elapsed_s={elapsed:F6} mean_us={mean:F1} stddev_us={stddev:F1} min_us={Pick(0)} p50_us={Pick(n / 2)} p99_us={Pick(n * 99L / 100)} max_us={Pick(n - 1)}"));
        return errors != 0 || wrong != 0 || n != expected ? 1 : 0;
    }
}
