// A minimal client of Stress.Lookup: one lookup, its records printed.
using Grpc.Core;
using Grpc.Net.Client;
using Stress;

using var channel = GrpcChannel.ForAddress($"http://127.0.0.1:{args[0]}");
var client = new global::Stress.Stress.StressClient(channel);
using var call = client.Lookup(new Query { FirstName = args[1], LastName = args[2] });
await foreach (var a in call.ResponseStream.ReadAllAsync())
    Console.WriteLine($"{a.FirstName} {a.LastName}, {a.Street}, {a.City} {a.State} {a.Zip}, {a.Phone}");
