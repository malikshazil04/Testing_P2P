/**
 * @file udp_wrapper.c
 * @brief Implementation of the portable UDP wrapper (see udp_wrapper.h for the documentation).
 *
 * Design notes
 *  - The OS socket is ALWAYS non-blocking. "Blocking" and "timed" receives are implemented with poll()/WSAPoll(),
 *    so timeouts are exact, a spurious wake-up can never hang a thread, and switching modes needs no OS call.
 *  - The wrapper's mutex protects only the wrapper's own state (statistics, simulation, RNG, delayed-packet queue,
 *    flags). It is released before every call that can wait in the operating system.
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "udp_wrapper.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  ifndef SIO_UDP_CONNRESET
#    define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#  endif
typedef SOCKET os_socket_t;
#  define OS_INVALID_SOCKET INVALID_SOCKET
#else
#  include <arpa/inet.h>
#  include <fcntl.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <sys/types.h>
#  include <sys/uio.h>
#  include <time.h>
#  include <unistd.h>
typedef int os_socket_t;
#  define OS_INVALID_SOCKET (-1)
#endif

/* ------------------------------------------------------------------------------------------------------------
 * Locking (compiled out when UDP_WRAPPER_THREAD_SAFE == 0)
 * ---------------------------------------------------------------------------------------------------------- */
#if UDP_WRAPPER_THREAD_SAFE
#  ifdef _WIN32
typedef CRITICAL_SECTION udp_lock_t;
#    define LOCK_INIT(l)    InitializeCriticalSection(l)
#    define LOCK_DESTROY(l) DeleteCriticalSection(l)
#    define LOCK(l)         EnterCriticalSection(l)
#    define UNLOCK(l)       LeaveCriticalSection(l)
#  else
#    include <pthread.h>
typedef pthread_mutex_t udp_lock_t;
#    define LOCK_INIT(l)    pthread_mutex_init((l), NULL)
#    define LOCK_DESTROY(l) pthread_mutex_destroy(l)
#    define LOCK(l)         pthread_mutex_lock(l)
#    define UNLOCK(l)       pthread_mutex_unlock(l)
#  endif
#else
typedef int udp_lock_t;
#  define LOCK_INIT(l)    ((void)(l))
#  define LOCK_DESTROY(l) ((void)(l))
#  define LOCK(l)         ((void)(l))
#  define UNLOCK(l)       ((void)(l))
#endif

#define SIM_MAX_QUEUE        1024      /* datagrams the latency simulation may hold back per socket */
#define SEND_BLOCK_TIMEOUT_MS 1000     /* blocking-mode send waits at most this long for buffer space */
#define MAX_UDP_PAYLOAD      65507u

#if UDP_WRAPPER_SIMULATION
typedef struct sim_entry {
    uint64_t       due_ms;
    size_t         len;
    udp_endpoint_t from;
    uint8_t*       data;
} sim_entry_t;
#endif

struct udp_socket {
    os_socket_t  fd;
    udp_family_t family;
    int          nonblocking;      /* logical mode seen by the caller (the OS socket is always non-blocking) */
    size_t       max_datagram;
    int          last_os_error;
    udp_lock_t   lock;
    udp_stats_t  stats;
#if UDP_WRAPPER_SIMULATION
    udp_sim_config_t sim;
    uint64_t         rng;
    sim_entry_t*     queue;        /* sorted by due_ms, earliest first */
    size_t           queue_count;
    size_t           queue_capacity;
#endif
};

/* ------------------------------------------------------------------------------------------------------------
 * Global initialisation (reference counted)
 * ---------------------------------------------------------------------------------------------------------- */
static int g_init_count = 0;

#if UDP_WRAPPER_THREAD_SAFE
#  ifdef _WIN32
static volatile LONG g_init_lock = 0;      /* tiny spin lock: no static initialiser exists for CRITICAL_SECTION */
static void global_lock(void)   { while (InterlockedCompareExchange(&g_init_lock, 1, 0) != 0) Sleep(0); }
static void global_unlock(void) { InterlockedExchange(&g_init_lock, 0); }
#  else
static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;
static void global_lock(void)   { pthread_mutex_lock(&g_init_mutex); }
static void global_unlock(void) { pthread_mutex_unlock(&g_init_mutex); }
#  endif
#else
static void global_lock(void)   {}
static void global_unlock(void) {}
#endif

udp_status_t udp_startup(void) {
    udp_status_t st = UDP_OK;
    global_lock();
    if (g_init_count == 0) {
#ifdef _WIN32
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) st = UDP_ERR_SOCKET;
#endif
    }
    if (st == UDP_OK) g_init_count++;
    global_unlock();
    return st;
}

void udp_cleanup(void) {
    global_lock();
    if (g_init_count > 0) {
        g_init_count--;
#ifdef _WIN32
        if (g_init_count == 0) WSACleanup();
#endif
    }
    global_unlock();
}

static int is_initialized(void) {
    int n;
    global_lock();
    n = g_init_count;
    global_unlock();
    return n > 0;
}

/* ------------------------------------------------------------------------------------------------------------
 * Small helpers: strings, time, OS errors
 * ---------------------------------------------------------------------------------------------------------- */
const char* udp_status_string(udp_status_t status) {
    switch (status) {
        case UDP_OK:                 return "UDP_OK";
        case UDP_TIMEOUT:            return "UDP_TIMEOUT";
        case UDP_WOULD_BLOCK:        return "UDP_WOULD_BLOCK";
        case UDP_ERR_INVALID_ARG:    return "UDP_ERR_INVALID_ARG";
        case UDP_ERR_SOCKET:         return "UDP_ERR_SOCKET";
        case UDP_ERR_TRANSIENT:      return "UDP_ERR_TRANSIENT";
        case UDP_ERR_MSG_TOO_LARGE:  return "UDP_ERR_MSG_TOO_LARGE";
        case UDP_ERR_ADDRESS:        return "UDP_ERR_ADDRESS";
        case UDP_ERR_ADDR_IN_USE:    return "UDP_ERR_ADDR_IN_USE";
        case UDP_ERR_NOT_INITIALIZED:return "UDP_ERR_NOT_INITIALIZED";
        case UDP_ERR_NO_MEMORY:      return "UDP_ERR_NO_MEMORY";
        case UDP_ERR_NOT_SUPPORTED:  return "UDP_ERR_NOT_SUPPORTED";
    }
    return "UDP_STATUS_UNKNOWN";
}

int udp_status_is_retryable(udp_status_t status) {
    return status == UDP_WOULD_BLOCK || status == UDP_TIMEOUT || status == UDP_ERR_TRANSIENT;
}

uint64_t udp_now_ms(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (uint64_t)(now.QuadPart / freq.QuadPart) * 1000u +
           (uint64_t)(now.QuadPart % freq.QuadPart) * 1000u / (uint64_t)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

static int os_last_error(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

/* Translate an OS error number into the unified status codes. */
static udp_status_t map_os_error(int e) {
#ifdef _WIN32
    switch (e) {
        case WSAEWOULDBLOCK:   return UDP_WOULD_BLOCK;
        case WSAEMSGSIZE:      return UDP_ERR_MSG_TOO_LARGE;
        case WSAEADDRINUSE:    return UDP_ERR_ADDR_IN_USE;
        case WSAEADDRNOTAVAIL: return UDP_ERR_ADDRESS;
        case WSAEINTR: case WSAENOBUFS: case WSAENETDOWN: case WSAENETUNREACH: case WSAEHOSTUNREACH:
        case WSAENETRESET: case WSAECONNRESET: case WSAECONNREFUSED: case WSAECONNABORTED:
            return UDP_ERR_TRANSIENT;
        default:               return UDP_ERR_SOCKET;
    }
#else
    if (e == EAGAIN || e == EWOULDBLOCK) return UDP_WOULD_BLOCK;
    switch (e) {
        case EMSGSIZE:      return UDP_ERR_MSG_TOO_LARGE;
        case EADDRINUSE:    return UDP_ERR_ADDR_IN_USE;
        case EADDRNOTAVAIL: return UDP_ERR_ADDRESS;
        case EINTR: case ENOBUFS: case ENOMEM: case ENETDOWN: case ENETUNREACH: case EHOSTUNREACH:
        case ENETRESET: case ECONNRESET: case ECONNREFUSED: case ECONNABORTED:
            return UDP_ERR_TRANSIENT;
        default:            return UDP_ERR_SOCKET;
    }
#endif
}

static void remember_os_error(udp_socket_t* s, int e) {
    LOCK(&s->lock);
    s->last_os_error = e;
    UNLOCK(&s->lock);
}

/* ------------------------------------------------------------------------------------------------------------
 * Endpoints
 * ---------------------------------------------------------------------------------------------------------- */
udp_status_t udp_endpoint_from_string(udp_endpoint_t* ep, const char* ip, uint16_t port) {
    struct in_addr a4;
    struct in6_addr a6;
    if (ep == NULL || ip == NULL) return UDP_ERR_INVALID_ARG;
    memset(ep, 0, sizeof(*ep));
    if (strcmp(ip, "localhost") == 0) ip = "127.0.0.1";
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        ep->family = 4;
        memcpy(ep->addr, &a4, 4);
    } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
        ep->family = 6;
        memcpy(ep->addr, &a6, 16);
    } else {
        return UDP_ERR_ADDRESS;
    }
    ep->port = port;
    return UDP_OK;
}

udp_status_t udp_endpoint_any(udp_endpoint_t* ep, udp_family_t family, uint16_t port) {
    if (ep == NULL || (family != UDP_IPV4 && family != UDP_IPV6)) return UDP_ERR_INVALID_ARG;
    memset(ep, 0, sizeof(*ep));
    ep->family = (uint8_t)family;
    ep->port = port;
    return UDP_OK;
}

udp_status_t udp_endpoint_broadcast(udp_endpoint_t* ep, uint16_t port) {
    return udp_endpoint_from_ipv4(ep, 0xFFFFFFFFu, port);
}

udp_status_t udp_endpoint_from_ipv4(udp_endpoint_t* ep, uint32_t ip, uint16_t port) {
    if (ep == NULL) return UDP_ERR_INVALID_ARG;
    memset(ep, 0, sizeof(*ep));
    ep->family = 4;
    ep->addr[0] = (uint8_t)(ip >> 24);
    ep->addr[1] = (uint8_t)(ip >> 16);
    ep->addr[2] = (uint8_t)(ip >> 8);
    ep->addr[3] = (uint8_t)ip;
    ep->port = port;
    return UDP_OK;
}

udp_status_t udp_endpoint_to_ipv4(const udp_endpoint_t* ep, uint32_t* ip, uint16_t* port) {
    if (ep == NULL) return UDP_ERR_INVALID_ARG;
    if (ep->family != 4) return UDP_ERR_ADDRESS;
    if (ip != NULL) *ip = ((uint32_t)ep->addr[0] << 24) | ((uint32_t)ep->addr[1] << 16) |
                          ((uint32_t)ep->addr[2] << 8) | (uint32_t)ep->addr[3];
    if (port != NULL) *port = ep->port;
    return UDP_OK;
}

int udp_endpoint_equal(const udp_endpoint_t* a, const udp_endpoint_t* b) {
    if (a == NULL || b == NULL) return 0;
    if (a->family != b->family || a->port != b->port) return 0;
    if (a->family == 4) return memcmp(a->addr, b->addr, 4) == 0;
    if (a->family == 6) return memcmp(a->addr, b->addr, 16) == 0;
    return 1;   /* both unset */
}

const char* udp_endpoint_format(const udp_endpoint_t* ep, char* buf, size_t cap) {
    char text[INET6_ADDRSTRLEN + 1];
    if (buf == NULL || cap == 0) return "?";
    buf[0] = '\0';
    if (ep == NULL || (ep->family != 4 && ep->family != 6)) { snprintf(buf, cap, "?"); return buf; }
    if (ep->family == 4) {
        struct in_addr a; memcpy(&a, ep->addr, 4);
        if (inet_ntop(AF_INET, &a, text, sizeof(text)) == NULL) { snprintf(buf, cap, "?"); return buf; }
        snprintf(buf, cap, "%s:%u", text, (unsigned)ep->port);
    } else {
        struct in6_addr a; memcpy(&a, ep->addr, 16);
        if (inet_ntop(AF_INET6, &a, text, sizeof(text)) == NULL) { snprintf(buf, cap, "?"); return buf; }
        snprintf(buf, cap, "[%s]:%u", text, (unsigned)ep->port);
    }
    return buf;
}

/* ---- conversion to / from the OS address structures (these types never appear in the public header) ---- */
static udp_status_t endpoint_to_os(const udp_endpoint_t* ep, udp_family_t sock_family,
                                   struct sockaddr_storage* ss, socklen_t* len) {
    memset(ss, 0, sizeof(*ss));
    if (ep->family != 4 && ep->family != 6) return UDP_ERR_INVALID_ARG;
    if (sock_family == UDP_IPV4) {
        struct sockaddr_in* sin = (struct sockaddr_in*)ss;
        if (ep->family != 4) return UDP_ERR_INVALID_ARG;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(ep->port);
        memcpy(&sin->sin_addr, ep->addr, 4);
        *len = (socklen_t)sizeof(*sin);
    } else {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(ep->port);
        if (ep->family == 6) {
            memcpy(&sin6->sin6_addr, ep->addr, 16);
        } else {                                    /* IPv4 peer through an IPv6 socket: v4-mapped address ::ffff:a.b.c.d */
            if (ep->addr[0] == 0 && ep->addr[1] == 0 && ep->addr[2] == 0 && ep->addr[3] == 0) {
                memset(&sin6->sin6_addr, 0, 16);   /* 0.0.0.0 means "any" */
            } else {
                unsigned char* b = (unsigned char*)&sin6->sin6_addr;
                memset(b, 0, 16);
                b[10] = 0xFF; b[11] = 0xFF;
                memcpy(b + 12, ep->addr, 4);
            }
        }
        *len = (socklen_t)sizeof(*sin6);
    }
    return UDP_OK;
}

static void os_to_endpoint(const struct sockaddr_storage* ss, udp_endpoint_t* ep) {
    memset(ep, 0, sizeof(*ep));
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)ss;
        ep->family = 4;
        memcpy(ep->addr, &sin->sin_addr, 4);
        ep->port = ntohs(sin->sin_port);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)ss;
        const unsigned char* b = (const unsigned char*)&sin6->sin6_addr;
        static const unsigned char mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        ep->port = ntohs(sin6->sin6_port);
        if (memcmp(b, mapped_prefix, 12) == 0) {    /* v4-mapped: report it as a plain IPv4 endpoint */
            ep->family = 4;
            memcpy(ep->addr, b + 12, 4);
        } else {
            ep->family = 6;
            memcpy(ep->addr, b, 16);
        }
    }
}

/* ------------------------------------------------------------------------------------------------------------
 * Socket lifecycle
 * ---------------------------------------------------------------------------------------------------------- */
static int os_set_nonblocking(os_socket_t fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    return (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) ? 0 : -1;
#endif
}

udp_status_t udp_socket_create(udp_socket_t** out, udp_family_t family) {
    udp_socket_t* s;
    os_socket_t fd;
    if (out == NULL || (family != UDP_IPV4 && family != UDP_IPV6)) return UDP_ERR_INVALID_ARG;
    *out = NULL;
    if (!is_initialized()) return UDP_ERR_NOT_INITIALIZED;

    fd = socket(family == UDP_IPV4 ? AF_INET : AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == OS_INVALID_SOCKET) return map_os_error(os_last_error());
    if (os_set_nonblocking(fd) != 0) {
        udp_status_t st = map_os_error(os_last_error());
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
        return st;
    }
#ifdef _WIN32
    {   /* Windows reports ICMP "port unreachable" of an earlier send as WSAECONNRESET on the next recvfrom: switch that off. */
        DWORD bytes = 0; BOOL behaviour = FALSE;
        WSAIoctl(fd, SIO_UDP_CONNRESET, &behaviour, sizeof(behaviour), NULL, 0, &bytes, NULL, NULL);
    }
#endif
    if (family == UDP_IPV6) {                      /* dual stack: IPv4 peers can talk to an IPv6 socket */
        int off = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&off, sizeof(off));
    }

    s = (udp_socket_t*)calloc(1, sizeof(*s));
    if (s == NULL) {
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
        return UDP_ERR_NO_MEMORY;
    }
    s->fd = fd;
    s->family = family;
    s->max_datagram = UDP_WRAPPER_MAX_DATAGRAM;
    LOCK_INIT(&s->lock);
    *out = s;
    return UDP_OK;
}

void udp_socket_destroy(udp_socket_t* s) {
    if (s == NULL) return;
    if (s->fd != OS_INVALID_SOCKET) {
#ifdef _WIN32
        closesocket(s->fd);
#else
        close(s->fd);
#endif
    }
#if UDP_WRAPPER_SIMULATION
    {
        size_t i;
        for (i = 0; i < s->queue_count; i++) free(s->queue[i].data);
        free(s->queue);
    }
#endif
    LOCK_DESTROY(&s->lock);
    free(s);
}

udp_status_t udp_socket_bind(udp_socket_t* s, const udp_endpoint_t* local) {
    struct sockaddr_storage ss;
    socklen_t len = 0;
    udp_status_t st;
    if (s == NULL || local == NULL) return UDP_ERR_INVALID_ARG;
    st = endpoint_to_os(local, s->family, &ss, &len);
    if (st != UDP_OK) return st;
    if (bind(s->fd, (struct sockaddr*)&ss, len) != 0) {
        int e = os_last_error();
        remember_os_error(s, e);
        return map_os_error(e);
    }
    return UDP_OK;
}

udp_status_t udp_socket_get_local_endpoint(udp_socket_t* s, udp_endpoint_t* out) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)sizeof(ss);
    if (s == NULL || out == NULL) return UDP_ERR_INVALID_ARG;
    memset(&ss, 0, sizeof(ss));
    if (getsockname(s->fd, (struct sockaddr*)&ss, &len) != 0) {
        int e = os_last_error();
        remember_os_error(s, e);
        return map_os_error(e);
    }
    os_to_endpoint(&ss, out);
    return UDP_OK;
}

/* ------------------------------------------------------------------------------------------------------------
 * Options
 * ---------------------------------------------------------------------------------------------------------- */
udp_status_t udp_set_nonblocking(udp_socket_t* s, int enable) {
    if (s == NULL) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    s->nonblocking = enable ? 1 : 0;
    UNLOCK(&s->lock);
    return UDP_OK;
}

static udp_status_t set_int_option(udp_socket_t* s, int level, int name, int value) {
    if (s == NULL) return UDP_ERR_INVALID_ARG;
    if (setsockopt(s->fd, level, name, (const char*)&value, sizeof(value)) != 0) {
        int e = os_last_error();
        remember_os_error(s, e);
        return map_os_error(e);
    }
    return UDP_OK;
}

udp_status_t udp_set_broadcast(udp_socket_t* s, int enable) { return set_int_option(s, SOL_SOCKET, SO_BROADCAST, enable ? 1 : 0); }
udp_status_t udp_set_reuse_address(udp_socket_t* s, int enable) { return set_int_option(s, SOL_SOCKET, SO_REUSEADDR, enable ? 1 : 0); }

udp_status_t udp_set_buffer_sizes(udp_socket_t* s, size_t recv_bytes, size_t send_bytes) {
    udp_status_t st = UDP_OK;
    if (s == NULL) return UDP_ERR_INVALID_ARG;
    if (recv_bytes > 0) st = set_int_option(s, SOL_SOCKET, SO_RCVBUF, (int)recv_bytes);
    if (st == UDP_OK && send_bytes > 0) st = set_int_option(s, SOL_SOCKET, SO_SNDBUF, (int)send_bytes);
    return st;
}

udp_status_t udp_set_max_datagram(udp_socket_t* s, size_t max_bytes) {
    if (s == NULL || max_bytes < 1 || max_bytes > MAX_UDP_PAYLOAD) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    s->max_datagram = max_bytes;
    UNLOCK(&s->lock);
    return UDP_OK;
}

size_t udp_max_datagram(const udp_socket_t* s) {
    size_t v;
    if (s == NULL) return UDP_WRAPPER_MAX_DATAGRAM;
    LOCK(&((udp_socket_t*)s)->lock);
    v = s->max_datagram;
    UNLOCK(&((udp_socket_t*)s)->lock);
    return v;
}

int udp_socket_last_os_error(const udp_socket_t* s) {
    int v;
    if (s == NULL) return 0;
    LOCK(&((udp_socket_t*)s)->lock);
    v = s->last_os_error;
    UNLOCK(&((udp_socket_t*)s)->lock);
    return v;
}

/* ------------------------------------------------------------------------------------------------------------
 * Statistics and simulation state helpers
 * ---------------------------------------------------------------------------------------------------------- */
udp_status_t udp_socket_get_stats(udp_socket_t* s, udp_stats_t* out) {
    if (s == NULL || out == NULL) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    *out = s->stats;
    UNLOCK(&s->lock);
    return UDP_OK;
}

udp_status_t udp_socket_reset_stats(udp_socket_t* s) {
    if (s == NULL) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    memset(&s->stats, 0, sizeof(s->stats));
    UNLOCK(&s->lock);
    return UDP_OK;
}

#if UDP_WRAPPER_SIMULATION
/* xorshift64*: tiny, fast, and independent of rand() (which is not thread-safe). Called with the lock held. */
static uint64_t rng_next(uint64_t* state) {
    uint64_t x = *state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static double rng_percent(uint64_t* state) {       /* uniform in [0, 100) */
    return (double)(rng_next(state) >> 11) * (100.0 / 9007199254740992.0);
}

udp_status_t udp_socket_set_simulation(udp_socket_t* s, const udp_sim_config_t* cfg) {
    udp_sim_config_t c;
    if (s == NULL) return UDP_ERR_INVALID_ARG;
    memset(&c, 0, sizeof(c));
    if (cfg != NULL) c = *cfg;
    if (!(c.send_loss_percent >= 0.0 && c.send_loss_percent <= 100.0) ||
        !(c.recv_loss_percent >= 0.0 && c.recv_loss_percent <= 100.0)) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    s->sim = c;
    s->rng = ((uint64_t)(c.seed != 0 ? c.seed : (uint32_t)(udp_now_ms() ^ (uint64_t)(size_t)s)) * 0x9E3779B97F4A7C15ULL) | 1u;
    UNLOCK(&s->lock);
    return UDP_OK;
}

udp_status_t udp_socket_get_simulation(udp_socket_t* s, udp_sim_config_t* out) {
    if (s == NULL || out == NULL) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    *out = s->sim;
    UNLOCK(&s->lock);
    return UDP_OK;
}

/* Insert a delayed datagram, keeping the queue sorted by delivery time (stable for equal times). Lock held. */
static int sim_queue_insert(udp_socket_t* s, uint64_t due, const uint8_t* data, size_t len, const udp_endpoint_t* from) {
    sim_entry_t entry;
    size_t i;
    if (s->queue_count >= SIM_MAX_QUEUE) return 0;
    if (s->queue_count == s->queue_capacity) {
        size_t cap = s->queue_capacity ? s->queue_capacity * 2 : 16;
        sim_entry_t* bigger = (sim_entry_t*)realloc(s->queue, cap * sizeof(*bigger));
        if (bigger == NULL) return 0;
        s->queue = bigger;
        s->queue_capacity = cap;
    }
    entry.data = (uint8_t*)malloc(len > 0 ? len : 1);
    if (entry.data == NULL) return 0;
    if (len > 0) memcpy(entry.data, data, len);
    entry.len = len;
    entry.due_ms = due;
    entry.from = *from;
    i = s->queue_count;
    while (i > 0 && s->queue[i - 1].due_ms > due) { s->queue[i] = s->queue[i - 1]; i--; }
    s->queue[i] = entry;
    s->queue_count++;
    return 1;
}
#else
udp_status_t udp_socket_set_simulation(udp_socket_t* s, const udp_sim_config_t* cfg) {
    (void)s; (void)cfg;
    return UDP_ERR_NOT_SUPPORTED;
}
udp_status_t udp_socket_get_simulation(udp_socket_t* s, udp_sim_config_t* out) {
    (void)s; (void)out;
    return UDP_ERR_NOT_SUPPORTED;
}
#endif

/* ------------------------------------------------------------------------------------------------------------
 * Waiting in the OS (never called with the wrapper lock held)
 * ---------------------------------------------------------------------------------------------------------- */
/* returns 1 = ready, 0 = timeout, -1 = error (OS error number in *err). timeout_ms < 0 waits forever. */
static int wait_fd(os_socket_t fd, int for_write, int timeout_ms, int* err) {
#ifdef _WIN32
    WSAPOLLFD p;
    int r;
    p.fd = fd; p.events = for_write ? POLLWRNORM : POLLRDNORM; p.revents = 0;
    r = WSAPoll(&p, 1, timeout_ms);
    if (r == SOCKET_ERROR) { *err = WSAGetLastError(); return -1; }
    if (r == 0) return 0;
    if (p.revents & POLLNVAL) { *err = WSAENOTSOCK; return -1; }
    return 1;
#else
    struct pollfd p;
    int r;
    p.fd = fd; p.events = for_write ? POLLOUT : POLLIN; p.revents = 0;
    r = poll(&p, 1, timeout_ms);
    if (r < 0) { *err = errno; return -1; }
    if (r == 0) return 0;
    if (p.revents & POLLNVAL) { *err = EBADF; return -1; }
    return 1;
#endif
}

/* ------------------------------------------------------------------------------------------------------------
 * Send
 * ---------------------------------------------------------------------------------------------------------- */
udp_status_t udp_send_to(udp_socket_t* s, const void* data, size_t len, const udp_endpoint_t* to, size_t* sent_out) {
    struct sockaddr_storage ss;
    socklen_t addr_len = 0;
    size_t max;
    int nonblocking;
    uint64_t deadline;
    udp_status_t st;

    if (sent_out != NULL) *sent_out = 0;
    if (s == NULL || to == NULL || (data == NULL && len > 0)) return UDP_ERR_INVALID_ARG;

    LOCK(&s->lock);
    max = s->max_datagram;
    nonblocking = s->nonblocking;
    if (len > max) s->stats.too_large_rejected++;
    UNLOCK(&s->lock);
    if (len > max) return UDP_ERR_MSG_TOO_LARGE;       /* MTU guard: never let the IP layer fragment (or the OS reject) it */

    st = endpoint_to_os(to, s->family, &ss, &addr_len);
    if (st != UDP_OK) return st;

#if UDP_WRAPPER_SIMULATION
    LOCK(&s->lock);
    if (s->sim.send_loss_percent > 0.0 && rng_percent(&s->rng) < s->sim.send_loss_percent) {
        s->stats.sim_dropped_send++;                   /* the network "lost" it: the caller is not told */
        UNLOCK(&s->lock);
        if (sent_out != NULL) *sent_out = len;
        return UDP_OK;
    }
    UNLOCK(&s->lock);
#endif

    deadline = udp_now_ms() + SEND_BLOCK_TIMEOUT_MS;
    for (;;) {
#ifdef _WIN32
        int r = sendto(s->fd, (const char*)data, (int)len, 0, (struct sockaddr*)&ss, addr_len);
        if (r != SOCKET_ERROR) {
#else
        ssize_t r = sendto(s->fd, data, len, 0, (struct sockaddr*)&ss, addr_len);
        if (r >= 0) {
#endif
            LOCK(&s->lock);
            s->stats.datagrams_sent++;
            s->stats.bytes_sent += (uint64_t)len;
            UNLOCK(&s->lock);
            if (sent_out != NULL) *sent_out = len;
            return UDP_OK;
        } else {
            int e = os_last_error();
            st = map_os_error(e);
            remember_os_error(s, e);
            if (st == UDP_WOULD_BLOCK && !nonblocking) {      /* blocking mode: wait for buffer space, bounded */
                uint64_t now = udp_now_ms();
                int werr = 0;
                if (now < deadline) {
                    int w = wait_fd(s->fd, 1, (int)(deadline - now), &werr);
                    if (w > 0) continue;
                    if (w < 0) { remember_os_error(s, werr); st = map_os_error(werr); }
                }
            }
            LOCK(&s->lock);
            s->stats.send_errors++;
            UNLOCK(&s->lock);
            return st;
        }
    }
}

/* ------------------------------------------------------------------------------------------------------------
 * Receive
 * ---------------------------------------------------------------------------------------------------------- */
#if UDP_WRAPPER_SIMULATION
/* Deliver the earliest delayed datagram if it is due. Returns 0 = nothing due, 1 = delivered, 2 = consumed but too large. */
static int sim_take_due(udp_socket_t* s, void* buf, size_t cap, size_t* received, udp_endpoint_t* from, uint64_t now) {
    int result = 0;
    LOCK(&s->lock);
    if (s->queue_count > 0 && s->queue[0].due_ms <= now) {
        sim_entry_t e = s->queue[0];
        memmove(&s->queue[0], &s->queue[1], (s->queue_count - 1) * sizeof(sim_entry_t));
        s->queue_count--;
        if (e.len > cap) {
            s->stats.too_large_rejected++;
            *received = 0;
            result = 2;
        } else {
            if (e.len > 0) memcpy(buf, e.data, e.len);
            *received = e.len;
            if (from != NULL) *from = e.from;
            s->stats.datagrams_received++;
            s->stats.bytes_received += (uint64_t)e.len;
            result = 1;
        }
        free(e.data);
    }
    UNLOCK(&s->lock);
    return result;
}

/* Milliseconds until the earliest delayed datagram is due (-1 if the queue is empty, at least 1 otherwise). */
static int sim_next_due_in(udp_socket_t* s, uint64_t now) {
    int result = -1;
    LOCK(&s->lock);
    if (s->queue_count > 0) {
        uint64_t due = s->queue[0].due_ms;
        result = due > now ? (int)(due - now) : 1;
        if (result < 1) result = 1;
    }
    UNLOCK(&s->lock);
    return result;
}
#endif

/* The one receive routine behind udp_recv_from() and udp_recv_timeout(). timeout_ms < 0 = wait forever. */
static udp_status_t recv_core(udp_socket_t* s, void* buf, size_t cap, size_t* received, udp_endpoint_t* from,
                              int timeout_ms) {
    uint64_t start = udp_now_ms();
    uint64_t deadline = timeout_ms < 0 ? 0 : start + (uint64_t)timeout_ms;

    for (;;) {
        uint64_t now = udp_now_ms();
        int wait_ms, w, err = 0;
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        size_t n = 0;
        int truncated = 0;

#if UDP_WRAPPER_SIMULATION
        {   /* 1) a delayed datagram that has become due goes first */
            int due = sim_take_due(s, buf, cap, received, from, now);
            if (due == 1) return UDP_OK;
            if (due == 2) return UDP_ERR_MSG_TOO_LARGE;
        }
#endif
        /* 2) how long may we sleep? the caller's remaining time, shortened to the next delayed datagram */
        if (timeout_ms < 0) wait_ms = -1;
        else wait_ms = now >= deadline ? 0 : (int)(deadline - now);
#if UDP_WRAPPER_SIMULATION
        {
            int next = sim_next_due_in(s, now);
            if (next >= 0 && (wait_ms < 0 || next < wait_ms)) wait_ms = next;
        }
#endif
        w = wait_fd(s->fd, 0, wait_ms, &err);          /* the lock is NOT held while we sleep here */
        if (w < 0) {
            udp_status_t st = map_os_error(err);
            remember_os_error(s, err);
#ifdef _WIN32
            if (err == WSAEINTR) continue;
#else
            if (err == EINTR) continue;
#endif
            LOCK(&s->lock); s->stats.recv_errors++; UNLOCK(&s->lock);
            return st;
        }
        if (w == 0) {
            if (timeout_ms >= 0 && udp_now_ms() >= deadline) {
#if UDP_WRAPPER_SIMULATION
                /* last chance: a delayed datagram may have become due while we slept */
                int due = sim_take_due(s, buf, cap, received, from, udp_now_ms());
                if (due == 1) return UDP_OK;
                if (due == 2) return UDP_ERR_MSG_TOO_LARGE;
#endif
                return UDP_TIMEOUT;
            }
            continue;                                   /* woke up for a delayed datagram: go round again */
        }

        /* 3) read one datagram (the OS socket is non-blocking, so this cannot hang) */
        memset(&ss, 0, sizeof(ss));
#ifdef _WIN32
        {
            int r = recvfrom(s->fd, (char*)buf, (int)(cap > 65536u ? 65536u : cap), 0, (struct sockaddr*)&ss, &slen);
            if (r == SOCKET_ERROR) {
                int e = WSAGetLastError();
                if (e == WSAEMSGSIZE) truncated = 1;
                else if (e == WSAEWOULDBLOCK || e == WSAECONNRESET || e == WSAEINTR) continue;
                else { remember_os_error(s, e); LOCK(&s->lock); s->stats.recv_errors++; UNLOCK(&s->lock); return map_os_error(e); }
            } else {
                n = (size_t)r;
            }
        }
#else
        {
            struct iovec iov;
            struct msghdr msg;
            ssize_t r;
            iov.iov_base = buf;
            iov.iov_len = cap;
            memset(&msg, 0, sizeof(msg));
            msg.msg_name = &ss;
            msg.msg_namelen = slen;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            r = recvmsg(s->fd, &msg, 0);
            if (r < 0) {
                int e = errno;
                if (e == EAGAIN || e == EWOULDBLOCK || e == EINTR || e == ECONNREFUSED || e == ECONNRESET) continue;
                remember_os_error(s, e);
                LOCK(&s->lock); s->stats.recv_errors++; UNLOCK(&s->lock);
                return map_os_error(e);
            }
            n = (size_t)r;
            if (msg.msg_flags & MSG_TRUNC) truncated = 1;
        }
#endif
        if (truncated) {                                /* datagram did not fit: it is gone, tell the caller */
            LOCK(&s->lock); s->stats.too_large_rejected++; UNLOCK(&s->lock);
            *received = 0;
            return UDP_ERR_MSG_TOO_LARGE;
        }

        {
            udp_endpoint_t peer;
            os_to_endpoint(&ss, &peer);
#if UDP_WRAPPER_SIMULATION
            {   /* 4) simulation: receive-side loss, then latency / jitter */
                int drop = 0, delayed = 0;
                uint32_t delay = 0;
                LOCK(&s->lock);
                if (s->sim.recv_loss_percent > 0.0 && rng_percent(&s->rng) < s->sim.recv_loss_percent) {
                    drop = 1;
                    s->stats.sim_dropped_recv++;
                } else if (s->sim.latency_ms > 0 || s->sim.jitter_ms > 0) {
                    delay = s->sim.latency_ms;
                    if (s->sim.jitter_ms > 0) delay += (uint32_t)(rng_next(&s->rng) % ((uint64_t)s->sim.jitter_ms + 1u));
                    if (delay > 0) {
                        if (sim_queue_insert(s, udp_now_ms() + delay, (const uint8_t*)buf, n, &peer)) {
                            delayed = 1;
                            s->stats.sim_delayed++;
                        } else {
                            drop = 1;                  /* queue full: behave like a congested link */
                            s->stats.sim_dropped_recv++;
                        }
                    }
                }
                UNLOCK(&s->lock);
                if (drop || delayed) continue;
            }
#endif
            *received = n;
            if (from != NULL) *from = peer;
            LOCK(&s->lock);
            s->stats.datagrams_received++;
            s->stats.bytes_received += (uint64_t)n;
            UNLOCK(&s->lock);
            return UDP_OK;
        }
    }
}

udp_status_t udp_recv_from(udp_socket_t* s, void* buf, size_t cap, size_t* received, udp_endpoint_t* from) {
    int nonblocking;
    udp_status_t st;
    if (received != NULL) *received = 0;
    if (s == NULL || buf == NULL || cap == 0 || received == NULL) return UDP_ERR_INVALID_ARG;
    LOCK(&s->lock);
    nonblocking = s->nonblocking;
    UNLOCK(&s->lock);
    st = recv_core(s, buf, cap, received, from, nonblocking ? 0 : -1);
    if (st == UDP_TIMEOUT) st = UDP_WOULD_BLOCK;       /* non-blocking mode reports "nothing right now" this way */
    return st;
}

udp_status_t udp_recv_timeout(udp_socket_t* s, void* buf, size_t cap, size_t* received, udp_endpoint_t* from,
                              int timeout_ms) {
    if (received != NULL) *received = 0;
    if (s == NULL || buf == NULL || cap == 0 || received == NULL) return UDP_ERR_INVALID_ARG;
    return recv_core(s, buf, cap, received, from, timeout_ms);
}

/* ------------------------------------------------------------------------------------------------------------
 * Byte order and packet building helpers
 * ---------------------------------------------------------------------------------------------------------- */
static int host_is_little_endian(void) {
    const uint16_t probe = 1;
    return *(const unsigned char*)&probe == 1;
}

static uint16_t swap16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }
static uint32_t swap32(uint32_t v) {
    return ((v >> 24) & 0xFFu) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | ((v << 24) & 0xFF000000u);
}
static uint64_t swap64(uint64_t v) { return ((uint64_t)swap32((uint32_t)v) << 32) | swap32((uint32_t)(v >> 32)); }

uint16_t udp_hton16(uint16_t v) { return host_is_little_endian() ? swap16(v) : v; }
uint32_t udp_hton32(uint32_t v) { return host_is_little_endian() ? swap32(v) : v; }
uint64_t udp_hton64(uint64_t v) { return host_is_little_endian() ? swap64(v) : v; }
uint16_t udp_ntoh16(uint16_t v) { return udp_hton16(v); }
uint32_t udp_ntoh32(uint32_t v) { return udp_hton32(v); }
uint64_t udp_ntoh64(uint64_t v) { return udp_hton64(v); }

void udp_writer_init(udp_writer_t* w, void* buffer, size_t capacity) {
    if (w == NULL) return;
    w->data = (uint8_t*)buffer;
    w->capacity = buffer != NULL ? capacity : 0;
    w->length = 0;
    w->overflow = 0;
}

int udp_write_bytes(udp_writer_t* w, const void* src, size_t len) {
    if (w == NULL) return 0;
    if (w->overflow || len > w->capacity - w->length || (src == NULL && len > 0)) { w->overflow = 1; return 0; }
    if (len > 0) memcpy(w->data + w->length, src, len);
    w->length += len;
    return 1;
}

int udp_write_u8(udp_writer_t* w, uint8_t v) { return udp_write_bytes(w, &v, 1); }

int udp_write_u16(udp_writer_t* w, uint16_t v) {
    uint8_t b[2];
    b[0] = (uint8_t)(v >> 8); b[1] = (uint8_t)v;
    return udp_write_bytes(w, b, 2);
}

int udp_write_u32(udp_writer_t* w, uint32_t v) {
    uint8_t b[4];
    b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v;
    return udp_write_bytes(w, b, 4);
}

int udp_write_u64(udp_writer_t* w, uint64_t v) {
    uint8_t b[8];
    int i;
    for (i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    return udp_write_bytes(w, b, 8);
}

int udp_write_u16_at(udp_writer_t* w, size_t offset, uint16_t v) {
    if (w == NULL || w->overflow || offset > w->length || w->length - offset < 2) return 0;
    w->data[offset] = (uint8_t)(v >> 8);
    w->data[offset + 1] = (uint8_t)v;
    return 1;
}

int udp_writer_ok(const udp_writer_t* w, const udp_socket_t* s) {
    return w != NULL && !w->overflow && w->length <= udp_max_datagram(s);
}

void udp_reader_init(udp_reader_t* r, const void* buffer, size_t length) {
    if (r == NULL) return;
    r->data = (const uint8_t*)buffer;
    r->length = buffer != NULL ? length : 0;
    r->pos = 0;
    r->underflow = 0;
}

int udp_read_bytes(udp_reader_t* r, void* dst, size_t len) {
    if (r == NULL) return 0;
    if (r->underflow || len > r->length - r->pos || (dst == NULL && len > 0)) { r->underflow = 1; return 0; }
    if (len > 0) memcpy(dst, r->data + r->pos, len);
    r->pos += len;
    return 1;
}

uint8_t udp_read_u8(udp_reader_t* r) {
    uint8_t b = 0;
    udp_read_bytes(r, &b, 1);
    return b;
}

uint16_t udp_read_u16(udp_reader_t* r) {
    uint8_t b[2] = {0, 0};
    if (!udp_read_bytes(r, b, 2)) return 0;
    return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

uint32_t udp_read_u32(udp_reader_t* r) {
    uint8_t b[4] = {0, 0, 0, 0};
    if (!udp_read_bytes(r, b, 4)) return 0;
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

uint64_t udp_read_u64(udp_reader_t* r) {
    uint8_t b[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint64_t v = 0;
    int i;
    if (!udp_read_bytes(r, b, 8)) return 0;
    for (i = 0; i < 8; i++) v = (v << 8) | b[i];
    return v;
}

size_t udp_reader_remaining(const udp_reader_t* r) {
    return (r == NULL || r->underflow) ? 0 : r->length - r->pos;
}
