/**
 * @file integration_example.c
 * @brief How a reliability protocol uses udp_wrapper. Build with `make example`.
 *
 * The wrapper only moves bytes. This file owns the custom header: it packs it into a buffer with udp_writer_t,
 * sends it with udp_send_to(), and parses received bytes with udp_reader_t. Header layout (16 bytes, big-endian):
 *
 *   byte 0      version (2 bits) | flags (6 bits)
 *   byte 1      msg_type
 *   bytes 2-3   stream_id
 *   bytes 4-5   payload_len
 *   bytes 6-7   crc16   (CRC-16/CCITT-FALSE over the whole datagram, these 2 bytes taken as 0)
 *   bytes 8-11  seq
 *   bytes 12-15 ack
 *
 * Modes
 *   integration_example single   one thread: stop-and-wait with a timeout loop, 30% simulated loss
 *   integration_example threads  sender thread + receiver thread, windowed, 10% simulated loss, 200 messages
 */
#include "udp_wrapper.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#define HDR_LEN    16
#define VERSION    2
#define MSG_DATA   1
#define MSG_ACK    2
#define MAX_PAY    256

typedef struct {
    uint8_t  msg_type;
    uint16_t stream_id;
    uint32_t seq;
    uint32_t ack;
    uint16_t payload_len;
    uint8_t  payload[MAX_PAY];
} my_packet_t;

/* CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF), bitwise. Clear rather than fast. */
static uint16_t crc16(const uint8_t* d, size_t n) {
    uint16_t crc = 0xFFFF;
    size_t i; int b;
    for (i = 0; i < n; i++) {
        crc ^= (uint16_t)((uint16_t)d[i] << 8);
        for (b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

/* Pack header + payload into buf. Returns the datagram length, or 0 if it does not fit. */
static size_t pack_packet(const my_packet_t* p, uint8_t* buf, size_t cap) {
    udp_writer_t w;
    udp_writer_init(&w, buf, cap);
    udp_write_u8(&w, (uint8_t)(VERSION << 6));          /* version 2, flags 0 */
    udp_write_u8(&w, p->msg_type);
    udp_write_u16(&w, p->stream_id);
    udp_write_u16(&w, p->payload_len);
    udp_write_u16(&w, 0);                               /* CRC placeholder */
    udp_write_u32(&w, p->seq);
    udp_write_u32(&w, p->ack);
    udp_write_bytes(&w, p->payload, p->payload_len);
    if (!udp_writer_ok(&w, NULL)) return 0;
    udp_write_u16_at(&w, 6, crc16(buf, w.length));
    return w.length;
}

/* Parse a datagram. Returns 1 if it is a well-formed packet of ours, 0 if it must be ignored. */
static int unpack_packet(const uint8_t* buf, size_t len, my_packet_t* p) {
    udp_reader_t r;
    uint8_t first;
    uint16_t crc_field, plen;
    uint8_t copy[HDR_LEN + MAX_PAY];
    if (len < HDR_LEN || len > sizeof(copy)) return 0;
    memcpy(copy, buf, len);
    copy[6] = 0; copy[7] = 0;
    udp_reader_init(&r, buf, len);
    first = udp_read_u8(&r);
    p->msg_type = udp_read_u8(&r);
    p->stream_id = udp_read_u16(&r);
    plen = udp_read_u16(&r);
    crc_field = udp_read_u16(&r);
    p->seq = udp_read_u32(&r);
    p->ack = udp_read_u32(&r);
    if ((first >> 6) != VERSION) return 0;
    if (plen > MAX_PAY || len != (size_t)HDR_LEN + plen) return 0;
    if (crc16(copy, len) != crc_field) return 0;        /* corrupted: ignore, the sender will retransmit */
    p->payload_len = plen;
    udp_read_bytes(&r, p->payload, plen);
    return !r.underflow;
}

/* ------------------------------------------------------------------ portable helpers */
static void sleep_ms(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts; ts.tv_sec = ms / 1000; ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

static void open_pair(udp_socket_t** a, udp_socket_t** b, udp_endpoint_t* ea, udp_endpoint_t* eb, int loss_percent) {
    udp_endpoint_t local; udp_sim_config_t sim;
    udp_endpoint_from_string(&local, "127.0.0.1", 0);
    udp_socket_create(a, UDP_IPV4); udp_socket_create(b, UDP_IPV4);
    udp_socket_bind(*a, &local); udp_socket_bind(*b, &local);
    udp_socket_get_local_endpoint(*a, ea); udp_socket_get_local_endpoint(*b, eb);
    memset(&sim, 0, sizeof(sim));
    sim.send_loss_percent = (double)loss_percent; sim.seed = 11;     /* the "network" drops this share of datagrams */
    udp_socket_set_simulation(*a, &sim); udp_socket_set_simulation(*b, &sim);
}

/* ------------------------------------------------------------------ mode 1: single thread, timeout loop */
static int run_single_thread(void) {
    udp_socket_t *a, *b; udp_endpoint_t ea, eb;
    uint8_t out[1500], in[1500];
    const int messages = 50;
    const uint64_t rto_ms = 40;
    uint32_t next_send = 1, expected = 1;        /* sender's next seq; receiver's next expected seq */
    int sends = 0;

    open_pair(&a, &b, &ea, &eb, 30);
    while (next_send <= (uint32_t)messages) {
        my_packet_t p; size_t len, n; udp_endpoint_t from;
        uint64_t sent_at;

        memset(&p, 0, sizeof(p));
        p.msg_type = MSG_DATA; p.stream_id = 1; p.seq = next_send;
        p.payload_len = (uint16_t)snprintf((char*)p.payload, MAX_PAY, "message %u", next_send);
        len = pack_packet(&p, out, sizeof(out));
        udp_send_to(a, out, len, &eb, NULL); sends++;
        sent_at = udp_now_ms();

        for (;;) {                                /* wait for the ACK; retransmit when the RTO expires */
            my_packet_t r;
            uint64_t now = udp_now_ms();

            /* receiver: take whatever arrived, deliver in order, ACK cumulatively */
            if (udp_recv_timeout(b, in, sizeof(in), &n, &from, 1) == UDP_OK && unpack_packet(in, n, &r) &&
                r.msg_type == MSG_DATA) {
                my_packet_t ack; size_t alen;
                if (r.seq == expected) expected++;              /* new in-order message: "deliver" it */
                memset(&ack, 0, sizeof(ack));
                ack.msg_type = MSG_ACK; ack.stream_id = 1; ack.ack = expected - 1;
                alen = pack_packet(&ack, in, sizeof(in));
                udp_send_to(b, in, alen, &ea, NULL);
            }
            /* sender: look for an ACK that covers our message */
            if (udp_recv_timeout(a, in, sizeof(in), &n, NULL, 1) == UDP_OK && unpack_packet(in, n, &r) &&
                r.msg_type == MSG_ACK && r.ack >= next_send) break;

            if (now - sent_at >= rto_ms) {               /* timeout: retransmit the same datagram */
                udp_send_to(a, out, len, &eb, NULL); sends++;
                sent_at = udp_now_ms();
            }
        }
        next_send++;
    }
    printf("single thread: %u messages delivered in order, %d datagrams sent (30%% loss)\n",
           expected - 1, sends);
    udp_socket_destroy(a); udp_socket_destroy(b);
    return expected - 1 == (uint32_t)messages ? 0 : 1;
}

/* ------------------------------------------------------------------ mode 2: sender and receiver threads */
/* Small cross-platform atomic long, so the example is race-free under ThreadSanitizer. */
#ifdef _WIN32
static long atomic_load_long(volatile long* p) { return InterlockedCompareExchange((volatile LONG*)p, 0, 0); }
static void atomic_store_long(volatile long* p, long v) { InterlockedExchange((volatile LONG*)p, v); }
#else
static long atomic_load_long(volatile long* p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }
static void atomic_store_long(volatile long* p, long v) { __atomic_store_n(p, v, __ATOMIC_SEQ_CST); }
#endif

typedef struct {
    udp_socket_t* a;                 /* sender socket  (used by the main thread and the ACK reader) */
    udp_socket_t* b;                 /* receiver socket (used by the receiver thread) */
    udp_endpoint_t ea, eb;
    volatile long highest_ack;       /* written by the ACK reader, read by the sender */
    volatile long delivered;         /* written by the receiver, read by main */
    volatile long stop;
} shared_t;

#ifdef _WIN32
static DWORD WINAPI receiver_thread(LPVOID arg) {
#else
static void* receiver_thread(void* arg) {
#endif
    shared_t* s = (shared_t*)arg;
    uint8_t buf[1500]; size_t n; uint32_t expected = 1;
    while (!atomic_load_long(&s->stop)) {
        udp_endpoint_t from; my_packet_t p, ack; size_t alen;
        if (udp_recv_timeout(s->b, buf, sizeof(buf), &n, &from, 20) != UDP_OK) continue;
        if (!unpack_packet(buf, n, &p) || p.msg_type != MSG_DATA) continue;
        if (p.seq == expected) { expected++; atomic_store_long(&s->delivered, (long)expected - 1); }
        memset(&ack, 0, sizeof(ack));                       /* cumulative ACK of everything accepted so far */
        ack.msg_type = MSG_ACK; ack.stream_id = 1; ack.ack = expected - 1;
        alen = pack_packet(&ack, buf, sizeof(buf));
        udp_send_to(s->b, buf, alen, &from, NULL);
    }
    return 0;
}

#ifdef _WIN32
static DWORD WINAPI ack_reader_thread(LPVOID arg) {
#else
static void* ack_reader_thread(void* arg) {
#endif
    shared_t* s = (shared_t*)arg;
    uint8_t buf[1500]; size_t n;
    while (!atomic_load_long(&s->stop)) {
        my_packet_t p;
        if (udp_recv_timeout(s->a, buf, sizeof(buf), &n, NULL, 20) != UDP_OK) continue;
        if (unpack_packet(buf, n, &p) && p.msg_type == MSG_ACK && (long)p.ack > atomic_load_long(&s->highest_ack))
            atomic_store_long(&s->highest_ack, (long)p.ack);
    }
    return 0;
}

static int run_threads(void) {
    shared_t s;
    const long messages = 200;
    const long window = 16;
    const uint64_t rto_ms = 40;
    static uint64_t sent_at[201];
    long next = 1;                           /* next message the sender has never sent */
    uint8_t out[1500];
#ifdef _WIN32
    HANDLE rx, ack_rx;
#else
    pthread_t rx, ack_rx;
#endif

    memset(&s, 0, sizeof(s));
    open_pair(&s.a, &s.b, &s.ea, &s.eb, 10);

#ifdef _WIN32
    rx = CreateThread(NULL, 0, receiver_thread, &s, 0, NULL);
    ack_rx = CreateThread(NULL, 0, ack_reader_thread, &s, 0, NULL);
#else
    pthread_create(&rx, NULL, receiver_thread, &s);
    pthread_create(&ack_rx, NULL, ack_reader_thread, &s);
#endif

    /* sender loop (main thread): keep up to `window` messages in flight, resend overdue ones */
    while (atomic_load_long(&s.highest_ack) < messages) {
        long i;
        for (i = 1; i <= messages && i < next + window; i++) {
            uint64_t now = udp_now_ms();
            my_packet_t p; size_t len;
            if (i <= atomic_load_long(&s.highest_ack)) continue;          /* already acknowledged */
            if (sent_at[i] != 0 && now - sent_at[i] < rto_ms) continue;    /* sent recently, not yet overdue */
            memset(&p, 0, sizeof(p));
            p.msg_type = MSG_DATA; p.stream_id = 1; p.seq = (uint32_t)i;
            p.payload_len = (uint16_t)snprintf((char*)p.payload, MAX_PAY, "message %ld", i);
            len = pack_packet(&p, out, sizeof(out));
            udp_send_to(s.a, out, len, &s.eb, NULL);
            sent_at[i] = now;
            if (i == next) next++;
        }
        sleep_ms(1);
    }
    atomic_store_long(&s.stop, 1);

#ifdef _WIN32
    WaitForSingleObject(rx, INFINITE); WaitForSingleObject(ack_rx, INFINITE);
    CloseHandle(rx); CloseHandle(ack_rx);
#else
    pthread_join(rx, NULL); pthread_join(ack_rx, NULL);
#endif
    printf("threads: all %ld messages acknowledged, receiver accepted %ld in order (10%% loss)\n",
           messages, atomic_load_long(&s.delivered));
    udp_socket_destroy(s.a); udp_socket_destroy(s.b);
    return atomic_load_long(&s.delivered) == messages ? 0 : 1;
}

int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "single";
    int rc;
    if (udp_startup() != UDP_OK) { fprintf(stderr, "startup failed\n"); return 1; }
    rc = (strcmp(mode, "threads") == 0) ? run_threads() : run_single_thread();
    udp_cleanup();
    return rc;
}
