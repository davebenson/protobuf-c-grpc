/*
 * Password checkers that verify in the background.
 *
 * check() copies the password and the hash into a job and hands it to the I/O
 * system's run_in_background(); a background thread verifies and wipes its
 * copy of the password, and `done` is called on the loop. The authenticator
 * destroys the checker only after every check has answered.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-password.h"

#ifdef HAVE_CRYPT
#include <crypt.h>
#endif
#ifdef HAVE_SODIUM
#include <sodium.h>
#endif

typedef struct Pool Pool;
typedef struct Job Job;

struct Job {
	Pool *pool;
	size_t password_len;
	char *password;
	char *hashed;
	ProtobufCGrpcCheckPasswordDone done;
	void *done_data;
	bool matches;
};

struct Pool {
	ProtobufCGrpcPasswordChecker base;	/* must be first */
	ProtobufCGrpcIoSystem *io;
	/* Verify in the background; `scratch` is memory of `scratch_size`
	 * bytes for the one job. */
	bool (*verify)(void *scratch, const char *password, const char *hashed);
	size_t scratch_size;
};

/* Not optimised away, unlike memset() before free(). */
static void
wipe(size_t n, void *p)
{
	volatile unsigned char *v = p;

	while (n-- > 0)
		*v++ = 0;
}

#ifdef HAVE_CRYPT
static bool
equal_const_time(const char *a, const char *b)
{
	size_t la = strlen(a), lb = strlen(b), i;
	unsigned char diff = la != lb;

	for (i = 0; i < la && i < lb; i++)
		diff |= (unsigned char) (a[i] ^ b[i]);
	return diff == 0;
}
#endif

/* ---- the answer, on the loop thread ---- */

static void
job_answer(void *output, void *arg)
{
	Job *job = arg;
	ProtobufCGrpcCheckPasswordDone done = job->done;
	void *done_data = job->done_data;
	bool matches = job->matches;

	(void) output;
	free(job->hashed);
	free(job);
	done(done_data, matches);
}

/* ---- the check, on a background thread ---- */

static void *
job_run(void *arg)
{
	Job *job = arg;
	Pool *p = job->pool;
	void *scratch = calloc(1, p->scratch_size ? p->scratch_size : 1);

	job->matches = scratch != NULL &&
		       p->verify(scratch, job->password, job->hashed);
	wipe(job->password_len, job->password);
	free(job->password);
	job->password = NULL;
	if (scratch != NULL) {
		if (p->scratch_size > 0)
			wipe(p->scratch_size, scratch);
		free(scratch);
	}
	return NULL;
}

static void
pool_check(ProtobufCGrpcPasswordChecker *self, const char *password,
	   const char *hashed, ProtobufCGrpcCheckPasswordDone done,
	   void *done_data)
{
	Pool *p = (Pool *) self;
	Job *job = calloc(1, sizeof(*job));

	if (job != NULL) {
		job->pool = p;
		job->password_len = strlen(password) + 1;
		job->password = malloc(job->password_len);
		job->hashed = strdup(hashed);
		if (job->password == NULL || job->hashed == NULL) {
			if (job->password != NULL) {
				wipe(job->password_len, job->password);
				free(job->password);
			}
			free(job->hashed);
			free(job);
			job = NULL;
		}
	}
	if (job == NULL) {		/* out of memory: nobody gets in */
		done(done_data, false);
		return;
	}
	memcpy(job->password, password, job->password_len);
	job->done = done;
	job->done_data = done_data;
	if (protobuf_c_grpc_io_run_in_background(p->io, job_run, job,
						  job_answer, job) != 0) {
		wipe(job->password_len, job->password);
		free(job->password);
		free(job->hashed);
		free(job);
		done(done_data, false);	/* could not run: nobody gets in */
	}
}

static void
pool_destroy(ProtobufCGrpcPasswordChecker *self)
{
	Pool *p = (Pool *) self;

	if (p->io->destroy != NULL)
		p->io->destroy(p->io);
	free(p);
}

static ProtobufCGrpcPasswordChecker *
pool_new(const ProtobufCGrpcThreadedCheckerOptions *options, const char *name,
	 bool (*verify)(void *, const char *, const char *), size_t scratch_size,
	 ProtobufCError *error)
{
	ProtobufCGrpcThreadedCheckerOptions o;
	Pool *p;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0 ||
	    o.io == NULL || (o.io->post == NULL && o.io->run_in_background == NULL)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need an io that has post() or run_in_background()");
		return NULL;
	}
	p = calloc(1, sizeof(*p));
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	p->base.name = name;
	p->base.check = pool_check;
	p->base.destroy = pool_destroy;
	p->io = o.io;
	p->verify = verify;
	p->scratch_size = scratch_size;
	if (p->io->ref != NULL)
		p->io->ref(p->io);
	return &p->base;
}

/* ---- crypt(3) ---- */

#ifdef HAVE_CRYPT
static bool
verify_crypt(void *scratch, const char *password, const char *hashed)
{
	struct crypt_data *data = scratch;
	const char *out;

	if (hashed[0] == '\0' || hashed[0] == '*')
		return false;
	data->initialized = 0;
	out = crypt_r(password, hashed, data);
	/* failures are NULL, or a string starting with '*' */
	if (out == NULL || out[0] == '*')
		return false;
	return equal_const_time(out, hashed);
}
#endif

ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_try_new_crypt(const ProtobufCGrpcThreadedCheckerOptions *options,
			ProtobufCError *error)
{
#ifdef HAVE_CRYPT
	return pool_new(options, "crypt", verify_crypt, sizeof(struct crypt_data), error);
#else
	(void) options;
	protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNIMPLEMENTED,
		"built without crypt()");
	return NULL;
#endif
}

ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_new_crypt(
	const ProtobufCGrpcThreadedCheckerOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcPasswordChecker *made =
		protobuf_c_grpc_password_checker_try_new_crypt(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("password_checker_new_crypt", &error);
	return made;
}

/* ---- libsodium ---- */

#ifdef HAVE_SODIUM
static pthread_once_t sodium_once = PTHREAD_ONCE_INIT;
static int sodium_ok;

static void
sodium_setup(void)
{
	sodium_ok = sodium_init() >= 0;
}

static bool
verify_sodium(void *scratch, const char *password, const char *hashed)
{
	(void) scratch;
	if (strncmp(hashed, "$argon2i", 8) == 0)	/* $argon2i$ and $argon2id$ */
		return crypto_pwhash_str_verify(hashed, password,
						strlen(password)) == 0;
	if (strncmp(hashed, "$7$", 3) == 0)
		return crypto_pwhash_scryptsalsa208sha256_str_verify(
			hashed, password, strlen(password)) == 0;
	return false;
}
#endif

ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_try_new_sodium(const ProtobufCGrpcThreadedCheckerOptions *options,
			ProtobufCError *error)
{
#ifdef HAVE_SODIUM
	pthread_once(&sodium_once, sodium_setup);
	if (!sodium_ok) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"libsodium did not start");
		return NULL;
	}
	return pool_new(options, "sodium", verify_sodium, 0, error);
#else
	(void) options;
	protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNIMPLEMENTED,
		"built without libsodium");
	return NULL;
#endif
}

ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_new_sodium(
	const ProtobufCGrpcThreadedCheckerOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcPasswordChecker *made =
		protobuf_c_grpc_password_checker_try_new_sodium(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("password_checker_new_sodium", &error);
	return made;
}
