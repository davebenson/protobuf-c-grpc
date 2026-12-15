// A minimal server of Stress.Lookup: ASP.NET Core gRPC.
using System.Net;
using Grpc.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Stress;

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, int.Parse(args[0]),
    l => l.Protocols = HttpProtocols.Http2));
builder.Services.AddGrpc();
builder.Services.AddSingleton(new Book(File.ReadLines(args[1])
    .Where(line => line.Length > 0 && line[0] != '#')
    .Select(line => line.Split('\t'))
    .ToList()));
var app = builder.Build();
app.MapGrpcService<Service>();
app.Run();

record Book(List<string[]> Rows);

sealed class Service(Book book) : global::Stress.Stress.StressBase
{
    public override async Task Lookup(Query q, IServerStreamWriter<Address> replies,
        ServerCallContext context)
    {
        foreach (var r in book.Rows)
        {
            if ((q.FirstName.Length > 0 && !q.FirstName.Equals(r[0], StringComparison.OrdinalIgnoreCase)) ||
                (q.LastName.Length > 0 && !q.LastName.Equals(r[1], StringComparison.OrdinalIgnoreCase)))
                continue;
            await replies.WriteAsync(new Address
            {
                FirstName = r[0], LastName = r[1], Street = r[2], City = r[3],
                State = r[4], Zip = r[5], Phone = r[6],
            });
        }
    }
}
