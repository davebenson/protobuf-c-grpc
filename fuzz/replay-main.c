/*
 * Runs the fuzz harness on the files named on the command line, without
 * libFuzzer: for regression tests of a corpus, and for any compiler. With no
 * arguments, it runs the files of FUZZ_CORPUS_DIR (set when compiling).
 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int
run_file(const char *path)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	long n;

	if (f == NULL) {
		perror(path);
		return 1;
	}
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	buf = malloc(n > 0 ? (size_t) n : 1);
	if (buf == NULL || fread(buf, 1, (size_t) n, f) != (size_t) n) {
		fprintf(stderr, "%s: cannot read\n", path);
		return 1;
	}
	fclose(f);
	LLVMFuzzerTestOneInput(buf, (size_t) n);
	free(buf);
	return 0;
}

int
main(int argc, char **argv)
{
	int i, count = 0;

	for (i = 1; i < argc; i++, count++)
		if (run_file(argv[i]) != 0)
			return 1;
#ifdef FUZZ_CORPUS_DIR
	if (argc == 1) {
		DIR *d = opendir(FUZZ_CORPUS_DIR);
		struct dirent *e;

		if (d == NULL) {
			perror(FUZZ_CORPUS_DIR);
			return 1;
		}
		while ((e = readdir(d)) != NULL) {
			char path[1024];

			if (e->d_name[0] == '.')
				continue;
			snprintf(path, sizeof path, "%s/%s", FUZZ_CORPUS_DIR, e->d_name);
			if (run_file(path) != 0)
				return 1;
			count++;
		}
		closedir(d);
		if (count == 0) {
			fprintf(stderr, "no corpus in %s\n", FUZZ_CORPUS_DIR);
			return 1;
		}
	}
#endif
	printf("fuzz replay: %d inputs ok\n", count);
	return 0;
}
