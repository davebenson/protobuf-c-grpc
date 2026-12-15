"""A minimal client of Stress.Lookup: one lookup, its records printed."""
import sys

import grpc
import stress_pb2 as pb
import stress_pb2_grpc

port, first, last = sys.argv[1:4]
with grpc.insecure_channel("127.0.0.1:" + port) as channel:
    stub = stress_pb2_grpc.StressStub(channel)
    for a in stub.Lookup(pb.Query(first_name=first, last_name=last)):
        print(f"{a.first_name} {a.last_name}, {a.street}, {a.city} {a.state} {a.zip}, {a.phone}")
