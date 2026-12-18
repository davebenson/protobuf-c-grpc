# protobuf-c's tests of its generated code and unpacking, copied

These are files of [protobuf-c](https://github.com/protobuf-c/protobuf-c)'s own test suite, copied **unchanged**, in the
same places under `t/` that they have there (`UPSTREAM_COMMIT` is the commit that they were copied at; `LICENSE` is
protobuf-c's). They are built, here, so that **every unpacking they do goes through
`protobuf_c_message_unpack_with_options()` with no options**:

- the tests, and the code that protoc-gen-c makes of the `.proto` files for them (at build time, with the
  protoc-gen-c of the build: nothing generated is kept here), are compiled with
  `-Dprotobuf_c_message_unpack=pbc_unpack_shim` (and `-UNDEBUG`, as they test with `assert()`);
- `pbc_unpack_shim` (`t/unpack-shim.c`, ours) is protobuf_c_message_unpack() written as a call of
  `protobuf_c_message_unpack_with_options()` (the allocator is the only option it passes).

So what protobuf-c checks of unpacking is checked of this library's unpacking too: all the field types, as the C++
library packs them (`t/generated-code2/test-full-cxx-output.inc`), proto2 and proto3, and the bug reports that it
has a test for (`issue375`, `issue440`, `issue804`). The tests of what is *new* in `unpack_with_options` (the
depth limit, the policy for unknown fields, mismatched wire types, the reasons given, running out of memory, and
the malformed inputs of every wire type) are in `t/unpack.c`, which is ours.

| ctest / make check | what it is |
|---|---|
| `pbc-generated-code`, `pbc-generated-code-proto3` | `t/generated-code/test-generated-code.c`, for `t/test.proto` and (`-DPROTO3`) `t/test-proto3.proto` |
| `pbc-generated-code2` | `t/generated-code2/test-generated-code2.c`: every field type, packed with the C++ library |
| `pbc-issue375`, `pbc-issue440`, `pbc-issue804` | the test of each report |
| `unpack` | ours: the options of `unpack_with_options`, and malformed input (`t/unpack.c`, `t/unpack.proto`) |

## Updating the copies

With a checkout of protobuf-c, built (`./autogen.sh && ./configure && make`; the `.inc` needs the C++ protobuf library
too, as protobuf-c's `make check` does):

    third-party/protobuf-c/update.sh /path/to/protobuf-c

It copies the files listed in it, makes `t/generated-code2/test-full-cxx-output.inc` with protobuf-c's own rule if that
is out of date, and writes `UPSTREAM_COMMIT`. Then build and run the tests (`ctest -R pbc-`, or `make check`); a test
that fails after an update is either a bug of `unpack_with_options` or a new thing in protobuf-c's tests: look at
`git diff third-party/protobuf-c` first. To take one more test of protobuf-c's: add its files (and the `.proto` files it
needs) to `update.sh`, and one line to `CMakeLists.txt` (`upstream_test(...)`) and the rule of it to `Makefile.am`
(the generated lines at "protobuf-c's own tests of its generated code"). A test that does not unpack gains nothing here.

## If unpack_with_options moves into protobuf-c

If protobuf-c gets `protobuf_c_message_unpack_with_options()` (and `protobuf_c_message_unpack()` becomes a call of
it), the tests need no change to follow it:

- `t/generated-code*/` and the issue tests are protobuf-c's own files, so there is nothing to merge: they already run
  there, against `protobuf_c_message_unpack()`.
- `t/unpack.c` and `t/unpack.proto` are the tests of the options and of malformed input; they would go beside
  those, as `t/unpack/` (they use `t/test-assert.h`, ours, in place of `assert()`: protobuf-c's tests use `assert()`,
  which `-UNDEBUG` keeps alive).
- `t/unpack-shim.c` and the `-D` are only for this repository. They are still a cheap way to run all of protobuf-c's
  tests a second time through the explicit-options entry point, if that is wanted there.
