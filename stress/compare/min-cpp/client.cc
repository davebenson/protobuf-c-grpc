// A minimal client of Stress.Lookup: one lookup, its records printed.
#include <iostream>
#include <string>

#include <grpcpp/grpcpp.h>

#include "stress.grpc.pb.h"

int main(int argc, char **argv)
{
	if (argc != 4) {
		std::cerr << "usage: " << argv[0] << " PORT FIRST LAST\n";
		return 2;
	}
	auto channel = grpc::CreateChannel(std::string("127.0.0.1:") + argv[1],
					   grpc::InsecureChannelCredentials());
	auto stub = stress::Stress::NewStub(channel);
	grpc::ClientContext context;
	stress::Query q;
	stress::Address a;

	q.set_first_name(argv[2]);
	q.set_last_name(argv[3]);
	auto reader = stub->Lookup(&context, q);
	while (reader->Read(&a))
		std::cout << a.first_name() << " " << a.last_name() << ", "
			  << a.street() << ", " << a.city() << " " << a.state()
			  << " " << a.zip() << ", " << a.phone() << "\n";
	grpc::Status status = reader->Finish();
	if (!status.ok())
		std::cerr << "lookup failed: " << status.error_message() << "\n";
	return status.ok() ? 0 : 1;
}
