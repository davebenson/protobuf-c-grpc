/*
 * The threaded password checkers (crypt and sodium): right and wrong
 * passwords, hashes they do not know, many checks at once on few threads, and
 * that every answer arrives on the loop's thread.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-password.h"
#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"

#ifdef HAVE_CRYPT
#include <crypt.h>
#endif
#ifdef HAVE_SODIUM
#include <sodium.h>
#endif

typedef struct {
	bool want;
	int answered;
	bool right_thread;
} Expect;

static pthread_t loop_thread;
static int outstanding;

static void
on_done(void *data, bool matches)
{
	Expect *e = data;

	test_assert(e->answered == 0);
	e->answered = 1;
	e->right_thread = pthread_equal(pthread_self(), loop_thread) != 0;
	test_assert(matches == e->want);
	outstanding--;
}

static ProtobufCGrpcPollLoop *loop;
static ProtobufCGrpcIoSystem *io;
static ProtobufCGrpcIoSystem *timer_io;
static void *poll_timer;

/* posted functions do not keep the loop alive: a timer does */
static void
tick(void *arg)
{
	(void) arg;
	if (outstanding > 0)
		timer_io->timer_start(timer_io, poll_timer, 5);
}

static void
run_checks(ProtobufCGrpcPasswordChecker *c, const char *hash,
	   const char *good, const char *bad, int n)
{
	Expect *ex = calloc((size_t) n, sizeof(*ex));
	int i;

	outstanding = n;
	for (i = 0; i < n; i++) {
		ex[i].want = i % 2 == 0;
		c->check(c, ex[i].want ? good : bad, hash, on_done, &ex[i]);
	}
	timer_io->timer_start(timer_io, poll_timer, 5);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(outstanding == 0);
	for (i = 0; i < n; i++)
		test_assert(ex[i].answered == 1 && ex[i].right_thread);
	free(ex);
}

static ProtobufCGrpcThreadedCheckerOptions
opts(void)
{
	ProtobufCGrpcThreadedCheckerOptions o =
		PROTOBUF_C_GRPC_THREADED_CHECKER_OPTIONS_INIT;

	o.io = io;
	return o;
}

static void
test_errors(void)
{
	ProtobufCGrpcThreadedCheckerOptions o = opts();

	o.io = NULL;
	test_assert(protobuf_c_grpc_password_checker_try_new_crypt(&o, NULL) == NULL);
	test_assert(protobuf_c_grpc_password_checker_try_new_sodium(&o, NULL) == NULL);
}

#ifdef HAVE_CRYPT
static void
test_crypt(void)
{
	ProtobufCGrpcThreadedCheckerOptions o = opts();
	ProtobufCGrpcPasswordChecker *c =
		protobuf_c_grpc_password_checker_new_crypt(&o);
	struct crypt_data data;
	char sha[256];
	const char *r;

	test_assert(c != NULL && strcmp(c->name, "crypt") == 0);

	/* a bcrypt vector of crypt_blowfish */
	run_checks(c, "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
		   "U*U", "U*V", 20);

	memset(&data, 0, sizeof data);
	r = crypt_r("hunter2", "$6$saltsalt$", &data);
	test_assert(r != NULL && r[0] == '$');
	snprintf(sha, sizeof sha, "%s", r);
	run_checks(c, sha, "hunter2", "hunter3", 40);

	/* hashes it cannot read never match, whatever the password */
	{
		Expect e = { false, 0, false };

		outstanding = 3;
		c->check(c, "", "", on_done, &e);
		{
			Expect e2 = { false, 0, false }, e3 = { false, 0, false };

			c->check(c, "x", "*0", on_done, &e2);
			c->check(c, "x", "not a hash", on_done, &e3);
			timer_io->timer_start(timer_io, poll_timer, 5);
			protobuf_c_grpc_poll_loop_run(loop);
			test_assert(e.answered && e2.answered && e3.answered);
		}
	}
	c->destroy(c);
	puts("password: crypt ok");
}
#endif

#ifdef HAVE_SODIUM
static void
test_sodium(void)
{
	ProtobufCGrpcThreadedCheckerOptions o = opts();
	ProtobufCGrpcPasswordChecker *c =
		protobuf_c_grpc_password_checker_new_sodium(&o);
	char hash[crypto_pwhash_STRBYTES];
	char scrypt[crypto_pwhash_scryptsalsa208sha256_STRBYTES];

	test_assert(c != NULL && strcmp(c->name, "sodium") == 0);
	test_assert(crypto_pwhash_str(hash, "correct horse", 13,
				 crypto_pwhash_OPSLIMIT_MIN,
				 crypto_pwhash_MEMLIMIT_MIN) == 0);
	test_assert(strncmp(hash, "$argon2", 7) == 0);
	run_checks(c, hash, "correct horse", "correct hors", 20);

	test_assert(crypto_pwhash_scryptsalsa208sha256_str(
		scrypt, "battery staple", 14,
		crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE,
		crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE) == 0);
	run_checks(c, scrypt, "battery staple", "battery stapl", 6);

	{
		Expect e = { false, 0, false };

		outstanding = 1;
		c->check(c, "a", "$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
			 on_done, &e);
		timer_io->timer_start(timer_io, poll_timer, 5);
		protobuf_c_grpc_poll_loop_run(loop);
		test_assert(e.answered);
	}
	c->destroy(c);
	puts("password: sodium ok");
}
#endif

int
main(void)
{
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;

	po.thread_pool_size = 2;		/* many checks, few threads */

	loop_thread = pthread_self();
	loop = protobuf_c_grpc_poll_loop_new();
	test_assert(loop != NULL);
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	test_assert(io != NULL);
	io->ref(io);			/* ours: claims the creation reference */
	timer_io = io;
	poll_timer = io->timer_new(io, tick, NULL);

	test_errors();
#ifdef HAVE_CRYPT
	test_crypt();
#endif
#ifdef HAVE_SODIUM
	test_sodium();
#endif

	io->timer_free(io, poll_timer);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);
	puts("password: ok");
	return 0;
}
