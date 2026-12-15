"""A minimal server of Stress.Lookup: grpcio, asyncio."""
import asyncio
import sys

import grpc
import stress_pb2 as pb
import stress_pb2_grpc


class Service(stress_pb2_grpc.StressServicer):
    def __init__(self, rows):
        self.rows = rows

    async def Lookup(self, q, context):
        for r in self.rows:
            if ((q.first_name and q.first_name.lower() != r[0].lower()) or
                    (q.last_name and q.last_name.lower() != r[1].lower())):
                continue
            yield pb.Address(first_name=r[0], last_name=r[1], street=r[2],
                             city=r[3], state=r[4], zip=r[5], phone=r[6])


async def main(port, book):
    with open(book) as f:
        rows = [line.rstrip("\n").split("\t") for line in f if line.strip() and line[0] != "#"]
    server = grpc.aio.server()
    stress_pb2_grpc.add_StressServicer_to_server(Service(rows), server)
    server.add_insecure_port("127.0.0.1:" + port)
    await server.start()
    await server.wait_for_termination()


asyncio.run(main(sys.argv[1], sys.argv[2]))
