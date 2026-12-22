/*
 * The stress test's gRPC C++ implementation: the same service as impl-c.c,
 * written with the callback API of gRPC C++ (which runs the handlers on gRPC's
 * own threads, so the client state below is guarded by a mutex).
 */
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <grpcpp/grpcpp.h>

#include "common.h"
#include "stress.grpc.pb.h"

using grpc::Status;

/* ------------------------------------------------------------------ */
/* the server */

namespace {

class DelayReactor : public grpc::ServerUnaryReactor {
public:
	DelayReactor(const stress::Req *req, stress::Rsp *rsp)
	{
		int64_t id = req->id(), sent_ns = req->sent_ns();
		int ms = req->duration_ms();

		/* the server stays free meanwhile: the wait is on a thread of
		 * its own, like the C server's timer */
		std::thread([this, rsp, id, sent_ns, ms]() {
			std::this_thread::sleep_for(std::chrono::milliseconds(ms));
			rsp->set_id(id);
			rsp->set_sent_ns(sent_ns);
			Finish(Status::OK);
		}).detach();
	}
	void OnDone() override { delete this; }
};

class EchoReactor : public grpc::ServerBidiReactor<stress::Req, stress::Rsp> {
public:
	EchoReactor() { StartRead(&req_); }
	void OnReadDone(bool ok) override
	{
		if (!ok) {
			Finish(Status::OK);	/* the client is done writing */
			return;
		}
		rsp_.set_id(req_.id());
		rsp_.set_sent_ns(req_.sent_ns());
		StartWrite(&rsp_);
	}
	void OnWriteDone(bool ok) override
	{
		if (!ok)
			Finish(Status(grpc::StatusCode::UNKNOWN, "write failed"));
		else
			StartRead(&req_);
	}
	void OnDone() override { delete this; }
private:
	stress::Req req_;
	stress::Rsp rsp_;
};

/* Collect: one answer, for the first message's call, that counts them. */
class CollectReactor : public grpc::ServerReadReactor<stress::Req> {
public:
	explicit CollectReactor(stress::Rsp *rsp) : rsp_(rsp) { StartRead(&req_); }
	void OnReadDone(bool ok) override
	{
		if (!ok) {		/* the client is done writing */
			rsp_->set_count(count_);
			Finish(Status::OK);
			return;
		}
		if (count_++ == 0) {
			rsp_->set_id(req_.id());
			rsp_->set_sent_ns(req_.sent_ns());
		}
		StartRead(&req_);
	}
	void OnDone() override { delete this; }
private:
	stress::Rsp *rsp_;
	stress::Req req_;
	int64_t count_ = 0;
};

/* One Address per matching record. */
class LookupReactor : public grpc::ServerWriteReactor<stress::Address> {
public:
	explicit LookupReactor(const stress::Query *q)
		: first_(q->first_name()), last_(q->last_name()),
		  id_(q->id()), sent_ns_(q->sent_ns())
	{
		Next();
	}
	void OnWriteDone(bool ok) override
	{
		if (!ok)
			Finish(Status(grpc::StatusCode::UNKNOWN, "write failed"));
		else
			Next();
	}
	void OnDone() override { delete this; }
private:
	void Next()
	{
		while (next_ < n_book) {
			const Row *r = &book[next_++];

			if (!row_matches(r, first_.c_str(), last_.c_str()))
				continue;
			a_.set_id(id_);
			a_.set_sent_ns(sent_ns_);
			a_.set_first_name(r->first);
			a_.set_last_name(r->last);
			a_.set_street(r->street);
			a_.set_city(r->city);
			a_.set_state(r->state);
			a_.set_zip(r->zip);
			a_.set_phone(r->phone);
			StartWrite(&a_);
			return;
		}
		Finish(Status::OK);
	}
	std::string first_, last_;
	int64_t id_, sent_ns_;
	size_t next_ = 0;
	stress::Address a_;
};

class StressService final : public stress::Stress::CallbackService {
	grpc::ServerUnaryReactor *
	Noop(grpc::CallbackServerContext *ctx, const stress::Req *req,
	     stress::Rsp *rsp) override
	{
		auto *reactor = ctx->DefaultReactor();

		rsp->set_id(req->id());
		rsp->set_sent_ns(req->sent_ns());
		reactor->Finish(Status::OK);
		return reactor;
	}
	grpc::ServerUnaryReactor *
	Spin(grpc::CallbackServerContext *ctx, const stress::Req *req,
	     stress::Rsp *rsp) override
	{
		int64_t end = now_us_gtod() + (int64_t) req->duration_ms() * 1000;

		while (now_us_gtod() < end)
			;
		return Noop(ctx, req, rsp);
	}
	grpc::ServerUnaryReactor *
	Delay(grpc::CallbackServerContext *, const stress::Req *req,
	      stress::Rsp *rsp) override
	{
		return new DelayReactor(req, rsp);
	}
	grpc::ServerBidiReactor<stress::Req, stress::Rsp> *
	Echo(grpc::CallbackServerContext *) override
	{
		return new EchoReactor();
	}
	grpc::ServerReadReactor<stress::Req> *
	Collect(grpc::CallbackServerContext *, stress::Rsp *rsp) override
	{
		return new CollectReactor(rsp);
	}
	grpc::ServerWriteReactor<stress::Address> *
	Lookup(grpc::CallbackServerContext *, const stress::Query *q) override
	{
		return new LookupReactor(q);
	}
};

}  // namespace

extern "C" void
run_server_cpp(int out_fd)
{
	StressService service;
	grpc::ServerBuilder builder;
	int port = 0;
	std::string addr = "127.0.0.1:" + std::to_string(cfg.port);

	builder.AddListeningPort(addr, grpc::InsecureServerCredentials(), &port);
	builder.RegisterService(&service);
	std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
	if (!server || port == 0) {
		fprintf(stderr, "stress: cannot listen on port %u\n", cfg.port);
		_exit(1);
	}
	proto_ready(out_fd);
	server->Wait();		/* until killed */
	_exit(0);
}

/* ------------------------------------------------------------------ */
/* a client */

namespace {

std::mutex mu;
std::condition_variable cv;
std::unique_ptr<stress::Stress::Stub> stub;
long issued, completed, pending, errors;
uint64_t replies_expected, replies_got, wrong_replies;
int64_t t_start, t_end;

void fill();

/* One reply: `wrong` if it is not the one it should be. */
void
reply(bool wrong, int64_t sent_ns)
{
	std::lock_guard<std::mutex> lock(mu);

	replies_got++;
	if (wrong)
		wrong_replies++;
	latency_record(sent_ns);
}

void
expect(uint64_t n)
{
	std::lock_guard<std::mutex> lock(mu);
	replies_expected += n;
}

/* Called once for every finished call, whatever its type. */
void
call_done(const char *method, const Status &st)
{
	{
		std::lock_guard<std::mutex> lock(mu);

		pending--;
		completed++;
		if (!st.ok() && errors++ == 0)
			fprintf(stderr, "client %d: %s failed: %d - %s\n",
				(int) getpid(), method, (int) st.error_code(),
				st.error_message().c_str());
		if (completed == cfg.requests) {
			t_end = now_ns();
			cv.notify_all();
		}
	}
	fill();
}

struct UnaryCall {
	grpc::ClientContext ctx;
	stress::Req req;
	stress::Rsp rsp;
	const char *name;
};

void
start_unary(int64_t id, Method m)
{
	auto *c = new UnaryCall;
	auto done = [c, id](Status st) {
		if (st.ok())
			reply(c->rsp.id() != id, c->rsp.sent_ns());
		call_done(c->name, st);
		delete c;
	};

	c->name = method_names[m];
	c->req.set_id(id);
	c->req.set_duration_ms(cfg.duration_ms);
	c->req.set_sent_ns(now_ns());
	expect(1);
	if (m == M_NOOP)
		stub->async()->Noop(&c->ctx, &c->req, &c->rsp, done);
	else if (m == M_SPIN)
		stub->async()->Spin(&c->ctx, &c->req, &c->rsp, done);
	else
		stub->async()->Delay(&c->ctx, &c->req, &c->rsp, done);
}

class EchoCall : public grpc::ClientBidiReactor<stress::Req, stress::Rsp> {
public:
	explicit EchoCall(int64_t id) : id_(id)
	{
		expect((uint64_t) cfg.echo_count);
		stub->async()->Echo(&ctx_, this);
		StartRead(&rsp_);
		WriteNext();
		StartCall();
	}
	void OnWriteDone(bool ok) override
	{
		if (ok)
			WriteNext();
	}
	void OnReadDone(bool ok) override
	{
		if (!ok)
			return;
		reply(rsp_.id() != id_, rsp_.sent_ns());
		StartRead(&rsp_);
	}
	void OnDone(const Status &st) override
	{
		call_done("Echo", st);
		delete this;
	}
private:
	void WriteNext()
	{
		if (sent_ == cfg.echo_count) {
			StartWritesDone();
			return;
		}
		sent_++;
		req_.set_id(id_);
		req_.set_sent_ns(now_ns());
		StartWrite(&req_);
	}
	grpc::ClientContext ctx_;
	int64_t id_;
	int sent_ = 0;
	stress::Req req_;
	stress::Rsp rsp_;
};

class CollectCall : public grpc::ClientWriteReactor<stress::Req> {
public:
	explicit CollectCall(int64_t id) : id_(id), n_(cfg.echo_count > 0 ? cfg.echo_count : 1)
	{
		expect(1);
		stub->async()->Collect(&ctx_, &rsp_, this);
		WriteNext();
		StartCall();
	}
	void OnWriteDone(bool ok) override
	{
		if (ok)
			WriteNext();
	}
	void OnDone(const Status &st) override
	{
		if (st.ok())
			reply(rsp_.id() != id_ || rsp_.count() != n_, rsp_.sent_ns());
		call_done("Collect", st);
		delete this;
	}
private:
	void WriteNext()
	{
		if (sent_ == n_) {
			StartWritesDone();
			return;
		}
		sent_++;
		req_.set_id(id_);
		req_.set_sent_ns(now_ns());
		StartWrite(&req_);
	}
	grpc::ClientContext ctx_;
	int64_t id_;
	int n_, sent_ = 0;
	stress::Req req_;
	stress::Rsp rsp_;
};

class LookupCall : public grpc::ClientReadReactor<stress::Address> {
public:
	explicit LookupCall(int64_t id) : id_(id)
	{
		const char *first, *last;

		query_for(id, &first, &last);
		q_.set_id(id);
		q_.set_sent_ns(now_ns());
		q_.set_first_name(first);
		q_.set_last_name(last);
		expect(count_matches(first, last));
		stub->async()->Lookup(&ctx_, &q_, this);
		StartRead(&a_);
		StartCall();
	}
	void OnReadDone(bool ok) override
	{
		Row got;

		if (!ok)
			return;
		got.first = const_cast<char *>(a_.first_name().c_str());
		got.last = const_cast<char *>(a_.last_name().c_str());
		got.street = const_cast<char *>(a_.street().c_str());
		got.city = const_cast<char *>(a_.city().c_str());
		got.state = const_cast<char *>(a_.state().c_str());
		got.zip = const_cast<char *>(a_.zip().c_str());
		got.phone = const_cast<char *>(a_.phone().c_str());
		reply(a_.id() != id_ || !address_valid(id_, &got), a_.sent_ns());
		StartRead(&a_);
	}
	void OnDone(const Status &st) override
	{
		call_done("Lookup", st);
		delete this;
	}
private:
	grpc::ClientContext ctx_;
	int64_t id_;
	stress::Query q_;
	stress::Address a_;
};

void
start_one(int64_t id)
{
	Method m = method_for(id);

	switch (m) {
	case M_NOOP:
	case M_SPIN:
	case M_DELAY:
		start_unary(id, m);
		break;
	case M_LOOKUP:
		new LookupCall(id);	/* deletes itself when done */
		break;
	case M_COLLECT:
		new CollectCall(id);
		break;
	default:
		new EchoCall(id);
		break;
	}
}

/* Start calls until `cfg.pending` are in flight or all are issued. The
 * calls are started outside the lock: they may complete at once, on another
 * thread. */
void
fill()
{
	std::vector<int64_t> ids;

	{
		std::lock_guard<std::mutex> lock(mu);

		while (pending < cfg.pending && issued < cfg.requests) {
			ids.push_back(++issued);
			pending++;
		}
	}
	for (int64_t id : ids)
		start_one(id);
}

}  // namespace

extern "C" int
run_client_cpp(int fd)
{
	Result r;
	int bad;

	stub = stress::Stress::NewStub(grpc::CreateChannel(
		"127.0.0.1:" + std::to_string(cfg.port),
		grpc::InsecureChannelCredentials()));
	{
		/* one call that is not counted, to connect */
		grpc::ClientContext ctx;
		stress::Req req;
		stress::Rsp rsp;

		ctx.set_wait_for_ready(true);
		Status st = stub->Noop(&ctx, req, &rsp);
		if (!st.ok()) {
			fprintf(stderr, "client %d: cannot connect: %s\n",
				(int) getpid(), st.error_message().c_str());
			return 1;
		}
	}
	proto_ready(fd);
	if (proto_wait_go(fd) != 0)
		return 1;
	t_start = now_ns();
	fill();
	{
		std::unique_lock<std::mutex> lock(mu);
		cv.wait(lock, [] { return completed == cfg.requests; });
		bad = errors != 0 || wrong_replies != 0 ||
		      replies_got != replies_expected;
		if (wrong_replies != 0)
			fprintf(stderr, "client %d: %" PRIu64 " replies for the wrong call\n",
				(int) getpid(), wrong_replies);
		if (replies_got != replies_expected)
			fprintf(stderr, "client %d: %" PRIu64 " replies, expected %" PRIu64 "\n",
				(int) getpid(), replies_got, replies_expected);
		result_summarize(&r, (uint64_t) completed, (uint64_t) errors,
				 replies_got, t_start, t_end);
	}
	proto_result(fd, &r);
	return bad;
}
