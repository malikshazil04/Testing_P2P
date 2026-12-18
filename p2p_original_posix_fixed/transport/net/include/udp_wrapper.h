/**
 * @file udp_wrapper.h
 * @brief Small, portable, thread-safe UDP socket wrapper (Winsock2 and POSIX sockets), C99.
 *
 * Purpose
 * -------
 * Hide every operating-system detail of UDP I/O so that a reliability protocol (sequence numbers, ACKs,
 * retransmission, flow control) can be written on top of plain byte buffers without ever touching
 * SOCKET / sockaddr / errno / WSAGetLastError. The wrapper knows NOTHING about your packet header: it moves
 * `const void*` + length in and out. Packet header packing is done by you (helpers for big-endian byte
 * order and bounds-checked writing/reading are included).
 *
 * What it gives you
 * -----------------
 *  - startup/cleanup (reference counted), create / bind / destroy
 *  - platform independent endpoints (IPv4 and IPv6): parse, format, compare, convert from/to a host-order IPv4 word
 *  - blocking, non-blocking and timed receive (millisecond precision, poll()/WSAPoll())
 *  - unified status codes (no raw OS error numbers in the API; the last OS error is available for diagnostics)
 *  - an MTU-safe maximum datagram size that is enforced on send and receive
 *  - optional network SIMULATION (packet loss, latency, jitter/reordering) for testing a reliability protocol
 *  - statistics counters
 *
 * Thread safety (compile time switch)
 * -----------------------------------
 * With `UDP_WRAPPER_THREAD_SAFE 1` (default) every function may be called concurrently from several threads on the
 * same socket, e.g. one thread in udp_recv_timeout() and others in udp_send_to(). The wrapper's own shared state
 * (statistics, simulation settings, random generator, delayed-packet queue) is protected by a mutex
 * (CRITICAL_SECTION on Windows, pthread_mutex_t elsewhere). **The mutex is never held while a thread waits in the
 * operating system** (poll / recvfrom / sendto), so a blocked receiver can never block a sender or the statistics.
 * With `UDP_WRAPPER_THREAD_SAFE 0` there are no locks and no pthread dependency; use it only from one thread.
 * Rules that no wrapper can remove: do not call udp_socket_destroy() while another thread is still using that socket
 * (stop the threads first; give receivers a short timeout such as 10-100 ms so that they notice a stop flag), and
 * call udp_recv_*() from one thread at a time if you care which thread gets which datagram.
 *
 * Quick example
 * -------------
 * @code
 * udp_startup();
 * udp_socket_t* s; udp_socket_create(&s, UDP_IPV4);
 * udp_endpoint_t any; udp_endpoint_any(&any, UDP_IPV4, 9000);
 * udp_socket_bind(s, &any);
 *
 * udp_endpoint_t peer; udp_endpoint_from_string(&peer, "192.168.1.20", 9000);
 * udp_send_to(s, packet, packet_len, &peer, NULL);
 *
 * uint8_t buf[UDP_WRAPPER_MAX_DATAGRAM]; size_t n; udp_endpoint_t from;
 * udp_status_t st = udp_recv_timeout(s, buf, sizeof buf, &n, &from, 50);   // 50 ms ACK timeout
 * if (st == UDP_TIMEOUT) { ... retransmit ... }
 * udp_socket_destroy(s); udp_cleanup();
 * @endcode
 */
#ifndef UDP_WRAPPER_H
#define UDP_WRAPPER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------------------------------------------
 * Compile-time configuration (define before including, or with -D on the command line; the library and its users
 * should agree)
 * ---------------------------------------------------------------------------------------------------------- */

/** 1 = protect shared state with a mutex (default), 0 = no locking, no pthread/CRITICAL_SECTION. */
#ifndef UDP_WRAPPER_THREAD_SAFE
#define UDP_WRAPPER_THREAD_SAFE 1
#endif

/** 1 = include the loss/latency simulation hooks (default), 0 = compile them out (the API then returns UDP_ERR_NOT_SUPPORTED). */
#ifndef UDP_WRAPPER_SIMULATION
#define UDP_WRAPPER_SIMULATION 1
#endif

/**
 * Largest datagram (bytes, excluding IP/UDP headers) the wrapper will send or accept.
 * Default 1432 = 1500 (Ethernet MTU) - 48 (IPv6 40 + UDP 8) - 20 (safety margin), which also fits IPv4 (1472).
 * A datagram of at most this size is never fragmented on a normal LAN. Use 1400 if you want a more conservative
 * limit. Can be lowered at run time per socket with udp_set_max_datagram().
 */
#ifndef UDP_WRAPPER_MAX_DATAGRAM
#define UDP_WRAPPER_MAX_DATAGRAM 1432
#endif

/** Buffer size that is always enough for udp_endpoint_format(). */
#define UDP_ENDPOINT_STRING_MAX 64

/* ------------------------------------------------------------------------------------------------------------
 * Status codes
 * ---------------------------------------------------------------------------------------------------------- */

/** Result of every function. Only UDP_OK means success; UDP_TIMEOUT and UDP_WOULD_BLOCK are normal, expected outcomes. */
typedef enum udp_status {
    UDP_OK = 0,                /**< success */
    UDP_TIMEOUT,               /**< no datagram arrived within the given time (udp_recv_timeout) */
    UDP_WOULD_BLOCK,           /**< non-blocking mode: nothing to receive / send buffer full right now */
    UDP_ERR_INVALID_ARG,       /**< NULL pointer, zero-size buffer, wrong address family, bad parameter */
    UDP_ERR_SOCKET,            /**< permanent socket error (closed, invalid, permission denied ...): retrying cannot help */
    UDP_ERR_TRANSIENT,         /**< temporary error (no buffer space, network/interface down, unreachable): retry later */
    UDP_ERR_MSG_TOO_LARGE,     /**< datagram larger than the maximum, or larger than the receive buffer (it was discarded) */
    UDP_ERR_ADDRESS,           /**< text/endpoint could not be parsed or converted */
    UDP_ERR_ADDR_IN_USE,       /**< bind(): port already used by another socket */
    UDP_ERR_NOT_INITIALIZED,   /**< udp_startup() was not called */
    UDP_ERR_NO_MEMORY,         /**< allocation failed */
    UDP_ERR_NOT_SUPPORTED      /**< feature compiled out (simulation) or not available on this platform */
} udp_status_t;

/** Static human readable name, e.g. "UDP_TIMEOUT". Never NULL. */
const char* udp_status_string(udp_status_t status);

/** 1 if retrying the same operation later may succeed (UDP_WOULD_BLOCK, UDP_TIMEOUT, UDP_ERR_TRANSIENT), else 0. */
int udp_status_is_retryable(udp_status_t status);

/* ------------------------------------------------------------------------------------------------------------
 * Types
 * ---------------------------------------------------------------------------------------------------------- */

/** Address family of a socket or endpoint. */
typedef enum udp_family {
    UDP_IPV4 = 4,
    UDP_IPV6 = 6              /**< dual-stack where the OS allows it: IPv4 peers appear as IPv4 endpoints */
} udp_family_t;

/**
 * Platform independent UDP endpoint (IP address + port). A plain value type: copy it, store it in your own tables,
 * compare it with udp_endpoint_equal(). Do not read the fields directly; use the functions.
 */
typedef struct udp_endpoint {
    uint8_t  family;          /**< 0 = unset, 4 = IPv4 (addr[0..3]), 6 = IPv6 (addr[0..15]) */
    uint8_t  addr[16];        /**< address in network byte order */
    uint16_t port;            /**< port in HOST byte order */
} udp_endpoint_t;

/** Opaque socket handle. */
typedef struct udp_socket udp_socket_t;

/** Counters since creation (or the last udp_socket_reset_stats). */
typedef struct udp_stats {
    uint64_t datagrams_sent;       /**< datagrams handed to the OS (simulated drops not included) */
    uint64_t bytes_sent;
    uint64_t datagrams_received;   /**< datagrams returned to the caller */
    uint64_t bytes_received;
    uint64_t send_errors;
    uint64_t recv_errors;
    uint64_t too_large_rejected;   /**< sends refused for size + received datagrams that did not fit the buffer */
    uint64_t sim_dropped_send;     /**< simulation: datagrams silently discarded on send */
    uint64_t sim_dropped_recv;     /**< simulation: datagrams silently discarded on receive */
    uint64_t sim_delayed;          /**< simulation: datagrams that were held back by latency/jitter */
} udp_stats_t;

/** Network simulation settings (see udp_socket_set_simulation). All zero = simulation off. */
typedef struct udp_sim_config {
    double   send_loss_percent;    /**< 0..100: chance that a datagram is dropped inside udp_send_to (reported as success) */
    double   recv_loss_percent;    /**< 0..100: chance that a received datagram is dropped before the caller sees it */
    uint32_t latency_ms;           /**< fixed delay added to every received datagram */
    uint32_t jitter_ms;            /**< extra random delay 0..jitter_ms per datagram; different delays reorder packets */
    uint32_t seed;                 /**< random seed; 0 = derive from the clock. Same seed = same loss pattern */
} udp_sim_config_t;

/* ------------------------------------------------------------------------------------------------------------
 * Lifecycle
 * ---------------------------------------------------------------------------------------------------------- */

/**
 * Initialise the networking layer (WSAStartup on Windows, nothing on POSIX). Reference counted and thread-safe:
 * every successful call must be paired with one udp_cleanup().
 */
udp_status_t udp_startup(void);

/** Undo one udp_startup(). The last call releases the OS resources (WSACleanup). Destroy all sockets before it. */
void udp_cleanup(void);

/**
 * Create a UDP socket (always internally non-blocking; blocking behaviour is provided with poll so timeouts are exact).
 * @param[out] out    receives the new socket
 * @param family      UDP_IPV4 or UDP_IPV6
 * @retval UDP_ERR_NOT_INITIALIZED if udp_startup() was not called
 */
udp_status_t udp_socket_create(udp_socket_t** out, udp_family_t family);

/** Bind to a local address/port. Use udp_endpoint_any() with port 0 to let the OS choose a free port. */
udp_status_t udp_socket_bind(udp_socket_t* sock, const udp_endpoint_t* local);

/** Close the socket and free everything (including datagrams held back by the latency simulation). NULL is allowed. */
void udp_socket_destroy(udp_socket_t* sock);

/** The address/port the socket is bound to (after bind, or implicitly after the first send). Useful after binding port 0. */
udp_status_t udp_socket_get_local_endpoint(udp_socket_t* sock, udp_endpoint_t* out);

/* ------------------------------------------------------------------------------------------------------------
 * Options
 * ---------------------------------------------------------------------------------------------------------- */

/** Non-blocking mode: udp_recv_from() returns UDP_WOULD_BLOCK instead of waiting. udp_recv_timeout() always honours its timeout. */
udp_status_t udp_set_nonblocking(udp_socket_t* sock, int enable);

/** Allow sending to broadcast addresses (needed for LAN discovery with udp_endpoint_broadcast()). */
udp_status_t udp_set_broadcast(udp_socket_t* sock, int enable);

/** Allow several sockets to bind the same port (SO_REUSEADDR). Off by default, so that a port clash is detected. */
udp_status_t udp_set_reuse_address(udp_socket_t* sock, int enable);

/** OS receive/send buffer sizes in bytes (0 = leave unchanged). A bigger receive buffer avoids drops during bursts. */
udp_status_t udp_set_buffer_sizes(udp_socket_t* sock, size_t recv_bytes, size_t send_bytes);

/**
 * Change the maximum datagram size of this socket (1..65507, default UDP_WRAPPER_MAX_DATAGRAM). Lowering it is always
 * safe; raising it above the default lets you send datagrams that the IP layer may fragment (your responsibility).
 */
udp_status_t udp_set_max_datagram(udp_socket_t* sock, size_t max_bytes);

/** Current maximum datagram size of the socket (the compile-time default if sock is NULL). */
size_t udp_max_datagram(const udp_socket_t* sock);

/** The most recent raw OS error code seen by this socket (errno / WSAGetLastError()), for logging only. 0 if none. */
int udp_socket_last_os_error(const udp_socket_t* sock);

/* ------------------------------------------------------------------------------------------------------------
 * Input / output
 * ---------------------------------------------------------------------------------------------------------- */

/**
 * Send one datagram.
 * @param sock     socket
 * @param data     bytes to send (may be NULL only when len == 0)
 * @param len      number of bytes, must be <= udp_max_datagram()
 * @param to       destination
 * @param[out] sent_out  optional (may be NULL): bytes sent
 * @retval UDP_OK                 handed to the OS (or silently dropped by the loss simulation: that is by design)
 * @retval UDP_ERR_MSG_TOO_LARGE  len exceeds the maximum: nothing was sent
 * @retval UDP_WOULD_BLOCK        non-blocking socket and the OS buffer is full
 * @retval UDP_ERR_TRANSIENT      e.g. no buffer space, interface down: retry later (do not count it as network loss)
 * @retval UDP_ERR_SOCKET         permanent failure
 */
udp_status_t udp_send_to(udp_socket_t* sock, const void* data, size_t len, const udp_endpoint_t* to, size_t* sent_out);

/**
 * Receive one datagram. Blocks until one arrives, unless the socket is in non-blocking mode (then UDP_WOULD_BLOCK).
 * @param[out] received  bytes written into buf
 * @param[out] from      optional (may be NULL): sender endpoint
 * @retval UDP_ERR_MSG_TOO_LARGE the datagram did not fit into `cap` bytes; it was discarded and *received is 0
 */
udp_status_t udp_recv_from(udp_socket_t* sock, void* buf, size_t cap, size_t* received, udp_endpoint_t* from);

/**
 * Receive one datagram, waiting at most `timeout_ms` milliseconds (poll / WSAPoll, millisecond precision).
 * timeout_ms == 0: just check; timeout_ms < 0: wait forever. Returns UDP_TIMEOUT if nothing arrived. This is the
 * building block for "wait for ACK, retransmit on timeout" loops.
 */
udp_status_t udp_recv_timeout(udp_socket_t* sock, void* buf, size_t cap, size_t* received, udp_endpoint_t* from,
                              int timeout_ms);

/* ------------------------------------------------------------------------------------------------------------
 * Endpoints
 * ---------------------------------------------------------------------------------------------------------- */

/** Parse a numeric IPv4 or IPv6 address ("192.168.1.5", "::1"; the name "localhost" means 127.0.0.1). No DNS lookup. */
udp_status_t udp_endpoint_from_string(udp_endpoint_t* ep, const char* ip, uint16_t port);

/** Wildcard address (0.0.0.0 or ::) with the given port, for binding. */
udp_status_t udp_endpoint_any(udp_endpoint_t* ep, udp_family_t family, uint16_t port);

/** Limited broadcast address 255.255.255.255 with the given port. */
udp_status_t udp_endpoint_broadcast(udp_endpoint_t* ep, uint16_t port);

/** Build an IPv4 endpoint from an address in HOST byte order (0x7F000001 = 127.0.0.1) and a host-order port. */
udp_status_t udp_endpoint_from_ipv4(udp_endpoint_t* ep, uint32_t ipv4_host_order, uint16_t port);

/** Inverse of udp_endpoint_from_ipv4(). Returns UDP_ERR_ADDRESS if `ep` is not an IPv4 endpoint. Either output may be NULL. */
udp_status_t udp_endpoint_to_ipv4(const udp_endpoint_t* ep, uint32_t* ipv4_host_order, uint16_t* port);

/** 1 if both endpoints have the same family, address and port. */
int udp_endpoint_equal(const udp_endpoint_t* a, const udp_endpoint_t* b);

/** Write "a.b.c.d:port" or "[v6addr]:port" into buf (UDP_ENDPOINT_STRING_MAX bytes are always enough). Returns buf, or "?" text on error. */
const char* udp_endpoint_format(const udp_endpoint_t* ep, char* buf, size_t cap);

/* ------------------------------------------------------------------------------------------------------------
 * Byte order and bounds-checked packet building / parsing (for YOUR header)
 * ---------------------------------------------------------------------------------------------------------- */

uint16_t udp_hton16(uint16_t host);
uint32_t udp_hton32(uint32_t host);
uint64_t udp_hton64(uint64_t host);
uint16_t udp_ntoh16(uint16_t net);
uint32_t udp_ntoh32(uint32_t net);
uint64_t udp_ntoh64(uint64_t net);

/** Sequential big-endian writer into a caller-provided buffer. Never writes past `capacity`; sets `overflow` instead. */
typedef struct udp_writer {
    uint8_t* data;
    size_t   capacity;
    size_t   length;        /**< bytes written so far */
    int      overflow;      /**< 1 after any write that did not fit (the buffer is then NOT valid to send) */
} udp_writer_t;

void udp_writer_init(udp_writer_t* w, void* buffer, size_t capacity);
int  udp_write_u8(udp_writer_t* w, uint8_t v);
int  udp_write_u16(udp_writer_t* w, uint16_t v);     /**< big-endian */
int  udp_write_u32(udp_writer_t* w, uint32_t v);     /**< big-endian */
int  udp_write_u64(udp_writer_t* w, uint64_t v);     /**< big-endian */
int  udp_write_bytes(udp_writer_t* w, const void* src, size_t len);
/** Overwrite 2 bytes at an earlier offset (e.g. a CRC field filled in after the payload is written). */
int  udp_write_u16_at(udp_writer_t* w, size_t offset, uint16_t v);
/** 1 if no overflow occurred and the length is a legal datagram size for `sock` (sock may be NULL: compile-time limit). */
int  udp_writer_ok(const udp_writer_t* w, const udp_socket_t* sock);

/** Sequential big-endian reader over a received buffer. Never reads past `length`; sets `underflow` instead (values are 0). */
typedef struct udp_reader {
    const uint8_t* data;
    size_t         length;
    size_t         pos;
    int            underflow;
} udp_reader_t;

void     udp_reader_init(udp_reader_t* r, const void* buffer, size_t length);
uint8_t  udp_read_u8(udp_reader_t* r);
uint16_t udp_read_u16(udp_reader_t* r);
uint32_t udp_read_u32(udp_reader_t* r);
uint64_t udp_read_u64(udp_reader_t* r);
int      udp_read_bytes(udp_reader_t* r, void* dst, size_t len);
size_t   udp_reader_remaining(const udp_reader_t* r);

/* ------------------------------------------------------------------------------------------------------------
 * Statistics, time and network simulation
 * ---------------------------------------------------------------------------------------------------------- */

/** Snapshot of the counters (consistent: taken under the lock). */
udp_status_t udp_socket_get_stats(udp_socket_t* sock, udp_stats_t* out);
udp_status_t udp_socket_reset_stats(udp_socket_t* sock);

/** Monotonic millisecond clock (not affected by wall-clock changes). Handy for retransmission timers. */
uint64_t udp_now_ms(void);

/**
 * Turn the network simulation on/off at run time (UDP_WRAPPER_SIMULATION must be 1).
 *  - send loss: a datagram is dropped inside udp_send_to and the call still returns UDP_OK, exactly like loss in the network.
 *  - receive loss: a datagram that arrived is dropped before the caller sees it.
 *  - latency/jitter: received datagrams are held back until their delivery time. They are released by udp_recv_*()
 *    calls, so keep receiving (a loop with udp_recv_timeout is enough). A random jitter reorders packets.
 * To emulate a link with delay D in each direction set latency_ms = D on both endpoints' sockets (each socket delays what it receives).
 * Pass cfg == NULL (or an all-zero config) to turn the simulation off.
 * @retval UDP_ERR_INVALID_ARG loss outside 0..100
 */
udp_status_t udp_socket_set_simulation(udp_socket_t* sock, const udp_sim_config_t* cfg);
udp_status_t udp_socket_get_simulation(udp_socket_t* sock, udp_sim_config_t* out);

#ifdef __cplusplus
}
#endif

#endif /* UDP_WRAPPER_H */
