# The smallest programs

`echo.proto` is a service with one method.

* [server.c](server.c) serves it.
* [client-sync.c](client-sync.c) makes one call and waits for the answer.
* [client-async.c](client-async.c) makes a call every second, answered in a callback.

    ./minimal-server &
    ./minimal-client-sync     # prints "hello"
    ./minimal-client-async    # prints "hello" every second; stop with Ctrl-C
