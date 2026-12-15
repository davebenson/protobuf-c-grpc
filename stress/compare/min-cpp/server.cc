// A minimal server of Stress.Lookup: gRPC C++, callback API.
#include <strings.h>

#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <grpcpp/grpcpp.h>

#include "stress.grpc.pb.h"

static std::vector<std::vector<std::string>> rows;

static void load_book(const char *path)
{
	std::ifstream f(path);
	std::string line;

	while (std::getline(f, line)) {
		if (line.empty() || line[0] == '#')
			continue;
		std::vector<std::string> fields;
		std::istringstream in(line);
		std::string field;
		while (std::getline(in, field, '\t'))
			fields.push_back(field);
		fields.resize(7);
		rows.push_back(fields);
	}
}

class Writer : public grpc::ServerWriteReactor<stress::Address> {
public:
	explicit Writer(const stress::Query *q) : q_(q) { next(); }
	void OnWriteDone(bool ok) override
	{
		if (ok)
			next();
		else
			Finish(grpc::Status::CANCELLED);
	}
	void OnDone() override { delete this; }
private:
	void next()
	{
		while (i_ < rows.size()) {
			const auto &r = rows[i_++];
			if ((!q_->first_name().empty() &&
			     strcasecmp(q_->first_name().c_str(), r[0].c_str())) ||
			    (!q_->last_name().empty() &&
			     strcasecmp(q_->last_name().c_str(), r[1].c_str())))
				continue;
			a_.set_first_name(r[0]);
			a_.set_last_name(r[1]);
			a_.set_street(r[2]);
			a_.set_city(r[3]);
			a_.set_state(r[4]);
			a_.set_zip(r[5]);
			a_.set_phone(r[6]);
			StartWrite(&a_);
			return;
		}
		Finish(grpc::Status::OK);
	}
	const stress::Query *q_;
	stress::Address a_;
	size_t i_ = 0;
};

class Service : public stress::Stress::CallbackService {
	grpc::ServerWriteReactor<stress::Address> *
	Lookup(grpc::CallbackServerContext *, const stress::Query *q) override
	{
		return new Writer(q);
	}
};

int main(int argc, char **argv)
{
	if (argc != 3) {
		std::cerr << "usage: " << argv[0] << " PORT BOOK\n";
		return 2;
	}
	load_book(argv[2]);
	Service service;
	grpc::ServerBuilder builder;
	builder.AddListeningPort(std::string("127.0.0.1:") + argv[1],
				 grpc::InsecureServerCredentials());
	builder.RegisterService(&service);
	std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
	if (!server) {
		std::cerr << "cannot listen\n";
		return 1;
	}
	server->Wait();
	return 0;
}
