> Historical original-project documentation. Some test counts and startup/control details describe the supplied upstream modules, not this repaired integrated build. See root README and docs/REPAIR_NOTES.md for current instructions and verification.

# udp_wrapper: portable, thread-safe UDP socket layer (C99)

A small layer between your reliability protocol and the operating system's UDP sockets. It works the same on
Linux, macOS and Windows (Winsock2). It moves byte buffers and knows nothing about your packet header.

| File | Purpose |
|---|---|
| `include/udp_wrapper.h` | the public API (no `SOCKET`, `sockaddr`, `errno` or `WSAGetLastError` appears here) |
| `src/udp_wrapper.c` | the implementation (POSIX sockets and Winsock2 selected by `#ifdef _WIN32`) |
| `tests/test_udp_wrapper.c` | 17 tests with real loopback sockets, threads and the simulation hooks |
| `examples/integration_example.c` | packs a custom 16-byte header and runs it single-threaded and with sender/receiver threads |
| `Makefile`, `CMakeLists.txt` | build files (see below) |

## Build

**Makefile (Linux / macOS / MinGW):**
```
make test                      # all 17 tests (thread-safe build with simulation)
make test THREAD_SAFE=0        # single-threaded build, no pthread, 11 tests
make test SIMULATION=0         # loss/latency hooks compiled out
make sanitize                  # AddressSanitizer + UBSan
make tsan                      # ThreadSanitizer
make example                   # build and run examples/integration_example.c
make windows                   # cross-compile for Windows with x86_64-w64-mingw32-gcc (Linux host)
```

**CMake:**
```
cmake -S . -B build -DUDP_WRAPPER_THREAD_SAFE=ON -DUDP_WRAPPER_SIMULATION=ON
cmake --build build
ctest --test-dir build         # or run build/test_udp_wrapper
```
Options: `UDP_WRAPPER_THREAD_SAFE`, `UDP_WRAPPER_SIMULATION`, `UDP_WRAPPER_MAX_DATAGRAM` (default 1432).

**Linking your own program:**

| Platform | Thread-safe build | Single-threaded build |
|---|---|---|
| Linux | `cc app.c src/udp_wrapper.c -Iinclude -pthread` | `cc app.c src/udp_wrapper.c -Iinclude` |
| macOS | `cc app.c src/udp_wrapper.c -Iinclude -pthread` | same as Linux |
| Windows (MinGW) | `gcc app.c src/udp_wrapper.c -Iinclude -lws2_32` | `gcc ... -lws2_32` |
| Windows (MSVC) | link `ws2_32.lib`, compile `src/udp_wrapper.c` | same |

Add `-DUDP_WRAPPER_THREAD_SAFE=0` to remove all locking (and the pthread dependency).
Add `-DUDP_WRAPPER_SIMULATION=0` to compile out the loss/latency hooks.
Add `-lm` only if you build the test file (it uses `math.h`).

## Compile-time switches

| Macro | Default | Meaning |
|---|---|---|
| `UDP_WRAPPER_THREAD_SAFE` | 1 | mutex (CRITICAL_SECTION on Windows, pthread_mutex_t elsewhere) around the wrapper's shared state |
| `UDP_WRAPPER_SIMULATION` | 1 | loss, latency and jitter hooks |
| `UDP_WRAPPER_MAX_DATAGRAM` | 1432 | largest datagram sent or accepted: 1500 MTU minus IPv6 + UDP headers and a margin; never fragments on a normal LAN |

## What the API gives you

* **Lifecycle:** `udp_startup` / `udp_cleanup` (reference counted, `WSAStartup` on Windows), `udp_socket_create`,
  `udp_socket_bind`, `udp_socket_destroy`, `udp_socket_get_local_endpoint` (find the port after binding port 0).
* **Endpoints:** `udp_endpoint_t` is a plain value (IPv4 or IPv6). Parse with `udp_endpoint_from_string`, build with
  `udp_endpoint_any` / `udp_endpoint_broadcast` / `udp_endpoint_from_ipv4`, compare with `udp_endpoint_equal`,
  print with `udp_endpoint_format`. Use it directly as a key for your peer table (copy it and compare it).
* **I/O:** `udp_send_to` (size checked before sending), `udp_recv_from` (blocking or non-blocking, depending on the mode),
  and `udp_recv_timeout(sock, buf, cap, &n, &from, ms)` for ACK timeouts: millisecond precision, `0` = just check,
  `-1` = wait forever.
* **Status codes:** every call returns `udp_status_t`: `UDP_OK`, `UDP_TIMEOUT`, `UDP_WOULD_BLOCK`,
  `UDP_ERR_TRANSIENT` (retry later), `UDP_ERR_SOCKET` (permanent), `UDP_ERR_MSG_TOO_LARGE`, `UDP_ERR_ADDRESS`,
  `UDP_ERR_ADDR_IN_USE`, `UDP_ERR_INVALID_ARG`, `UDP_ERR_NOT_INITIALIZED`, `UDP_ERR_NO_MEMORY`, `UDP_ERR_NOT_SUPPORTED`.
  `udp_status_is_retryable()` tells you whether to try again.
* **Byte order and packets:** `udp_hton16/32/64`, `udp_ntoh*`, and bounds-checked `udp_writer_t` / `udp_reader_t`
  (big-endian, sticky overflow/underflow flags, `udp_write_u16_at` to fill a CRC afterwards).
* **Simulation:** `udp_socket_set_simulation` with `send_loss_percent`, `recv_loss_percent`, `latency_ms`, `jitter_ms`
  and a `seed` (same seed = same loss pattern, so tests are repeatable).
* **Statistics:** `udp_socket_get_stats` (sent, received, errors, simulated drops and delays).

## Thread safety

With `UDP_WRAPPER_THREAD_SAFE 1` one thread may wait in `udp_recv_timeout` while others send and read statistics on the
same socket. The lock is never held while a thread waits inside the operating system (`poll` / `WSAPoll`,
`recvmsg`, `sendto`). Rules the wrapper cannot enforce:

1. Stop the receiving threads before `udp_socket_destroy`. Receivers should use a short timeout (10-100 ms) and check
   a stop flag, as the tests and the example do.
2. Use one receiver at a time per socket if the order in which threads get datagrams matters.
3. Call `udp_startup` before any thread uses the library, and `udp_cleanup` after all threads have finished.

## Verification performed

| Check | Result |
|---|---|
| `make test` (thread-safe, simulation) | 17 tests, 250 checks, 0 failures |
| `make test THREAD_SAFE=0 SIMULATION=0` | 11 tests, 140 checks, 0 failures |
| AddressSanitizer + UBSan | clean |
| ThreadSanitizer (including a sender, a receiver and a statistics thread on one socket) | no data races reported |
| `gcc -std=c99 -Wall -Wextra -Wpedantic`, `-Wconversion` (C11) | no warnings in the library |
| MinGW-w64 cross-compile of library, tests and example for Windows | compiles, with and without thread safety; **not run on Windows** |
| CMake 3.28, default and reduced options, `ctest` | passes |

The Windows build was compiled but not executed. Run `make windows` and the tests on a Windows machine before relying on it.

## Limits

* IPv4 and IPv6 are supported; the IPv6 path has been compiled but not run, because the test machine has no IPv6 loopback.
* The simulation runs inside the socket layer (after the OS has received the datagram). It models loss and delay for
  protocol testing, not real network behaviour: real congestion, buffers and Wi-Fi effects are not reproduced.
* `udp_recv_*` returns one datagram per call and copies it into your buffer; there is no zero-copy interface.
* A simulated latency queue holds at most 1024 datagrams per socket; more are dropped, like a congested link.
