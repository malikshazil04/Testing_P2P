> Historical original-project documentation. Some test counts and startup/control details describe the supplied upstream modules, not this repaired integrated build. See root README and docs/REPAIR_NOTES.md for current instructions and verification.

# P2P UDP Protocol Specification (version 2)

Status: **FINAL for the 4-member group.** This is the single authoritative wire-protocol document.
`include/protocol.hpp` implements it exactly; section 9 contains test vectors that `tests/test_reliability.cpp`
checks against the code. Any change needs agreement of all members and an update of this file and
`protocol.hpp` in the same commit.

All multi-byte fields are **big-endian** (network byte order). Never send C++ structs with `memcpy`.

Changes compared with version 1 are listed in section 11. A version 1 peer and a version 2 peer reject each
other's datagrams (`UNSUPPORTED_VERSION`) instead of silently misbehaving.

---

## 1. Common header (16 bytes)

```
 byte:   0            1            2 3          4 5            6 7        8 9 10 11     12 13 14 15
      +------------+------------+------------+--------------+-----------+------------+------------+
      | ver | flags| msg_type   | stream_id  | payload_len  |  crc16    |  seq_num   |  ack_num   |
      | 2b  | 6b   | 8 bits     | 16 bits    | 16 bits      |  16 bits  |  32 bits   |  32 bits   |
      +------------+------------+------------+--------------+-----------+------------+------------+
```

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 1 | version (bits 7..6) + flags (bits 5..0) | version = **2** (legal values 0..3); other versions are rejected |
| 1 | 1 | msg_type | section 3 |
| 2 | 2 | stream_id | flow identifier, section 4 |
| 4 | 2 | payload_len | payload bytes after the header, 0..1408 (the authentication tag is **not** counted) |
| 6 | 2 | crc16 | CRC-16/CCITT-FALSE over the whole datagram (including the tag, if any) with these 2 bytes treated as 0 |
| 8 | 4 | seq_num | packet number, valid only if the RELIABLE flag is set (otherwise send 0) |
| 12 | 4 | ack_num | valid only in `DATA_ACK` (otherwise send 0, receiver ignores) |

After the header come `payload_len` payload bytes and, **only if the AUTH flag is set**, an 8-byte authentication tag.
The datagram size must equal **exactly** `16 + payload_len + (AUTH ? 8 : 0)`; shorter or longer datagrams are rejected
(trailing bytes are not covered by the CRC).

### Flags (6 bits, low bits of byte 0)

| Mask | Name | Meaning |
|---:|---|---|
| 0x20 | RELIABLE | packet uses the Selective Repeat channel (seq valid, must be ACKed) |
| 0x10 | RETX | retransmission (set by the engine only; requires RELIABLE) |
| 0x08 | FIN | last packet of a message/stream; the receiver ACKs it immediately |
| 0x04 | PRIV | private one-to-one chat message |
| 0x02 | ENC | **reserved, NOT implemented.** Nothing is encrypted. Packets with this flag are rejected (`INVALID_FLAGS`) |
| 0x01 | AUTH | an 8-byte HMAC tag follows the payload (section 8). Set by the engine only |

(Version 1 called 0x01 `RSV`. It is now `AUTH`; 0x02 `ENC` is kept but rejected so nobody believes a payload is encrypted.)
No "ACK valid" flag exists: `ack_num` is meaningful only when `msg_type == DATA_ACK`; ACKs are never piggybacked on data.

### CRC-16/CCITT-FALSE
Polynomial `0x1021`, init `0xFFFF`, no reflection, xor-out `0x0000`. Check value: `crc16("123456789") = 0x29B1`.
A CRC detects **accidental** corruption only. It is not authentication: anyone can recompute it (section 8).

### Receive-side validation order
1. empty datagram -> `EMPTY_INPUT`; fewer than 16 bytes -> `TOO_SHORT`
2. version != 2 -> `UNSUPPORTED_VERSION`
3. `payload_len > 1408` -> `PAYLOAD_TOO_LARGE`
4. datagram size != `16 + payload_len + (AUTH ? 8 : 0)` -> `LENGTH_MISMATCH`
5. CRC wrong -> `CRC_MISMATCH`
6. unknown msg_type -> `UNKNOWN_MSG_TYPE`
7. flags: ENC set, RETX without RELIABLE, RELIABLE on an unreliable-only type, no RELIABLE on a reliable-only type -> `INVALID_FLAGS`
8. RELIABLE or DATA_ACK on stream 0 -> `INVALID_STREAM`
9. payload size wrong for the message type -> `INVALID_PAYLOAD_SIZE`
10. (engine) authentication: key configured and tag missing -> `AUTH_REQUIRED`; tag wrong, or tag present but no key configured -> `AUTH_FAILED`

A rejected datagram is dropped silently (counted, reported through the error callback, never ACKed).

---

## 2. Packet size

| Item | Bytes |
|---|---:|
| Header | 16 |
| Max payload (`CHUNK_DATA` = 8 meta + 1400 file bytes) | 1408 |
| Authentication tag (only with AUTH) | 8 |
| Max datagram | 1432 |
| plus UDP 8 + IPv4 20 = 1460, or UDP 8 + IPv6 40 = 1480 (both <= 1500) | |

Fits one Ethernet frame (MTU 1500) for IPv4 and IPv6, so there is no IP fragmentation on a normal LAN/Wi-Fi.
VPNs, tunnels and hotspots can have a smaller MTU (the IPv6 minimum is 1280). **Recommendation:** the file module
uses `DEFAULT_CHUNK_SIZE = 1024` (datagram <= 1056 bytes, safe even at MTU 1280) and 1400 only on a known-good LAN.
`EngineConfig::max_payload_size` lowers the limit (e.g. to 1200) without any protocol change.
One message = one datagram; the reliability layer does **not** fragment: applications split their own data.

---

## 3. Message types

| Value | Name | Delivery | Payload |
|---:|---|---|---|
| 1 | DISCOVER | unreliable | MemberInfo (9 B) |
| 2 | JOIN | unreliable (sender retries until JOIN_ACK) | MemberInfo |
| 3 | JOIN_ACK | unreliable | MemberInfo (`status` = OK / ID_TAKEN) |
| 4 | LEAVE | unreliable (may be sent 2-3 times) | MemberInfo |
| 5 | PEER_LIST | either (membership module chooses) | 2 + 8N B |
| 6 | HEARTBEAT | unreliable | empty (0 B) |
| 7 | CHAT_MSG | **reliable** | UTF-8 text, 1..1408 B (flag PRIV = private) |
| 8 | DATA_ACK | unreliable, generated by the engine | 4 B SACK bitmap |
| 9 | FILE_LIST_REQ | **reliable** | empty |
| 10 | FILE_MANIFEST | **reliable** | file_id(4) file_size(8) chunk_size(2) name_len(2) name sha256(32) |
| 11 | CHUNK_HAVE | **reliable** | file_id(4) first_chunk(4) bitmap(1..1400) |
| 12 | CHUNK_REQ | **reliable** | file_id(4) chunk_index(4) |
| 13 | CHUNK_DATA | **reliable** | file_id(4) chunk_index(4) bytes(1..1400) |
| 14 | CHUNK_STORE | **reliable** | file_id(4) chunk_index(4): "you are a replica holder: pull it from me with CHUNK_REQ" |
| 15 | CHUNK_NAK | **reliable** | file_id(4) chunk_index(4) reason(1): 1 no file, 2 no chunk, 3 busy |

"Unreliable-only" types (1, 2, 3, 4, 6, 8) with the RELIABLE flag and "reliable-only" types (7, 9..15) without it are rejected.

### Payload layouts
* **MemberInfo (9 B, fixed)**: `peer_id(2) udp_port(2) status(1) incarnation(4)`. `incarnation` is a random non-zero
  number chosen once per process start (`generateIncarnation()`), announced in every JOIN/JOIN_ACK, and used by the
  reliability layer to bind sequence numbers and keys to the session (sections 5.4 and 8).
* **PEER_LIST**: `peer_count(2)` + N x `[peer_id(2) ipv4(4) udp_port(2)]` = **2 + 8N** bytes, at most 175 entries.
* **FILE_MANIFEST**: the 32-byte whole-file SHA-256 is verified by the downloader (`p2p::sha256`). `chunk_size` must be
  1..1400; chunk i starts at offset `i * chunk_size`; the last chunk may be shorter.
* **CHUNK_HAVE bitmap**: bit i (byte i/8, bit i%8, LSB first) = "I store chunk `first_chunk + i`".
* **HEARTBEAT / FILE_LIST_REQ**: empty.
* **DATA_ACK**: 4 bytes `sack_bitmap`, big-endian (section 5.1).

---

## 4. Streams, peers and identity

* `stream_id` identifies an independent reliable flow. Sequence numbers, windows and ACKs are kept **per
  (peer, stream_id, direction)**; A->B and B->A are independent.
* 0 = CONTROL (unreliable traffic only). 1 = CHAT. 2 = FILE_META. 16 and above = one stream per file-transfer
  session/source. **Never reuse a stream id** within a session (or call `resetStream` on both sides first).
* The header has no sender id: the sender is the UDP source address (ip:port). Therefore **no relaying**: every
  message is sent directly by its origin (group chat = one reliable unicast per member). `peer_id` appears only inside
  membership payloads.

---

## 5. Reliability: Selective Repeat ARQ

### 5.1 Sequence numbers and ACK convention
* `seq_num` is 32 bits, counts **packets** (not bytes), wraps modulo 2^32. All comparisons use serial-number arithmetic:
  `a < b <=> (int32_t)(a - b) < 0`.
* The **initial sequence number** (ISN) of every stream and direction is derived from the session (section 5.4).
  The first packet of a stream has `seq = ISN`; a receiver that has received nothing has `ack = ISN - 1`.
* `ack_num` in `DATA_ACK` = **the highest consecutively received sequence number**: everything `<= ack_num` has been
  delivered. The packet the receiver waits for is `ack_num + 1`.
* The `DATA_ACK` payload is the `sack_bitmap` (32 bits, big-endian):

| Item | Definition |
|---|---|
| bit 0 | `ack_num + 1` (always 0 by definition: if it had arrived, `ack_num` would have advanced) |
| bit i | `ack_num + 1 + i` |
| bit 31 | `ack_num + 32` |
| bit = 1 / 0 | that packet is received and buffered out of order / missing |
| receive window | `[ack_num + 1, ack_num + 32]` = exactly 32 positions = 32 bits |
| invalid | bit 0 set -> the sender rejects the whole ACK |

* When the receiver's `ack_num` advances by k, the bitmap shifts: `bitmap >>= k` (k >= 32 gives 0, no undefined shift).
* Why 32 slots are safe: ring index = `seq & 31`; the 32 live sequence numbers are consecutive so they map to 32
  different slots, every slot also stores its full sequence number, and serial arithmetic is valid because the window (32)
  is far below 2^31.

### 5.2 Sender
* Window: `next_seq - send_base <= max_in_flight` (configurable 1..32). Extra messages wait in a backlog queue.
* On `DATA_ACK(ack, bitmap)`:
  1. reject (`INVALID_ACK`) if bit 0 is set, if `ack` or any SACK bit refers to a packet never sent;
  2. ignore as *stale* if `ack` is more than 32 behind `send_base - 1` (earlier session, or delayed for ages);
  3. release everything `<= ack`; 4. mark each SACK bit as acked (never retransmitted again);
  5. slide `send_base` over acked slots; 6. send queued messages that now fit.
* Timer: each unacked packet has its own timeout `RTO * 2^(retransmissions so far)` (clamped). Only that packet is
  retransmitted (RETX flag). After `max_retransmissions` (default 8) the peer is declared **unreachable**
  (`PEER_UNREACHABLE` + one `DELIVERY_FAILED` per stream with undelivered messages) and retransmission stops.
* RTO: Jacobson/Karels `RTO = SRTT + 4*RTTVAR`, alpha 1/8, beta 1/4, initial 200 ms, clamp 50..2000 ms.
  **Karn:** RTT samples come only from packets that were never retransmitted.
* **Local send failures** (the socket owner's `sendto()` fails) are not network loss: they do not consume the
  retransmission budget (section 7).

### 5.3 Receiver
For every reliable packet let `d = seq - ack_num`:
* `-31 <= d <= 0` -> duplicate (typically a retransmission after a lost ACK): not delivered again, **ACK immediately**.
  A genuine duplicate can never be older than 31 packets because the sender never has more than 32 outstanding.
* `d < -31` -> **stale** (earlier session, replay): dropped, **no ACK**, counted.
* `1 <= d <= 32` -> buffered in slot `seq & 31` (ignored if already buffered), bit `d-1` set; then while bit 0 is set:
  deliver `ack_num + 1`, `ack_num++`, `bitmap >>= 1`.
* `d > 32` -> outside the window: dropped, no ACK, counted.
* Eight packets in a row that fit neither the window nor the recent past raise `SESSION_MISMATCH` (once): the peer
  probably restarted and membership has not re-registered it yet.
* Reliable data from an endpoint that was never registered by the membership module is dropped (no state is created).

**ACK policy** (`ack_every_n_packets` = N, `max_ack_delay_ms` = T; defaults 2 and 10 ms; N is clamped to 1..16):
an ACK is sent **immediately** when the packet is a duplicate, arrived out of order, filled a gap, leaves holes (non-zero
bitmap), carries FIN, or N in-order packets are waiting. Otherwise the ACK is sent when T expires (fired by
`handleTimeouts`). N = 1 means an immediate ACK for every packet. ACKs are cumulative, so a lost ACK is repaired by the
next one; a lost last ACK is repaired by the sender's retransmission, which is a duplicate and therefore ACKed at once.
ACK-only packets are unreliable (no seq) and are never ACKed: no ACK loops.

### 5.4 Sessions (restart handling)
A peer is identified on the wire only by ip:port, which survives a restart. To make a restarted peer distinguishable
without a central coordinator and without an extra handshake:

* Every process picks a random non-zero 32-bit **incarnation** at start and announces it in JOIN / JOIN_ACK (MemberInfo).
* Both peers know both incarnations (their own and, via membership, the other's). For the direction `S -> R` and
  stream `k`:

```
x   = (incS << 32) | incR
x  ^= k * 0x9E3779B97F4A7C15
x  += 0x9E3779B97F4A7C15
x   = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9        (64-bit arithmetic, wraps)
x   = (x ^ (x >> 27)) * 0x94D049BB133111EB
x  ^= x >> 31
ISN(S -> R, k) = high 32 bits of x   (x >> 32)
```
  The sender starts at `ISN`, the receiver expects `ISN` (`ack = ISN - 1`). Both compute the same number.
* After a restart the new incarnation gives every stream a new, unrelated sequence space. A datagram or ACK of the
  old session falls outside the new window (receive: `d > 32` or `d < -31`; ACK: ahead of `last_sent` or more than 32
  behind) except with probability about 2^-26 per datagram. The protection is **probabilistic** unless authentication
  (section 8) is on, where the session key makes it deterministic.
* Membership must call `registerPeer(peer, incarnation)` with the **real** value on both sides. Registering with a
  different incarnation resets all streams, sequence numbers, RTT state and keys of that peer.
* If the peer's incarnation is unknown/wrong the streams do not line up: nothing is delivered and
  `SESSION_MISMATCH` (receiver) or `PEER_UNREACHABLE` (sender) is reported; once membership registers the right
  incarnation the sender's retransmissions are accepted (no data lost).

---

## 6. Expected message sequences

```
JOIN        new peer --JOIN(MemberInfo, incarnation)--> bootstrap/broadcast  (retry every ~500 ms until JOIN_ACK)
            bootstrap --JOIN_ACK(MemberInfo)--> new peer ; bootstrap --PEER_LIST--> new peer
            BOTH sides call registerPeer(other, other's incarnation) BEFORE the first reliable message
HEARTBEAT   every peer --HEARTBEAT--> every peer, periodically; silence for N intervals => removePeer()
LEAVE       leaving peer --LEAVE--> all (2-3 times); receivers removePeer()
RESTART     known ip:port with a NEW incarnation in JOIN => registerPeer(peer, new incarnation) (resets the session)
CHAT        sender --CHAT_MSG[RELIABLE, stream 1, seq k]--> receiver --DATA_ACK(ack, sack)--> sender
FILE LIST   new peer --FILE_LIST_REQ--> peer --FILE_MANIFEST (one per file)--> new peer --(CHUNK_HAVE)-->
DOWNLOAD    downloader --CHUNK_REQ--> source --CHUNK_DATA | CHUNK_NAK--> downloader   (stream >= 16 per source)
            source dies: PEER_UNREACHABLE/DELIVERY_FAILED, the file module re-requests from another replica
REPLICATE   holder --CHUNK_STORE--> new replica --CHUNK_REQ--> holder --CHUNK_DATA--> new replica
```

Three different things (do not mix them): **transport retransmission** (reliability engine, per packet),
**application chunk retry** (file module, other replica), **chunk replication** (file module, copies of a chunk).
An ACKed packet proves only that the remote *engine* received it, not that the chunk was stored or replicated.

---

## 7. Local send failures (engine behaviour, no wire change)

The engine does not own the socket. The `SendCallback` returns `SendStatus` after `sendto()`:

| Status | Meaning | Engine reaction |
|---|---|---|
| `OK` | handed to the OS | nothing |
| `TEMPORARY_FAILURE` | EAGAIN, ENOBUFS, ENETDOWN, ... | re-send after `send_retry_delay_ms` (20 ms); does **not** use the retransmission budget; RTT is measured from the real send |
| `PERMANENT_FAILURE` | EBADF, EINVAL, EMSGSIZE, bad address ... | immediately `LOCAL_SEND_FAILURE` |

`max_consecutive_send_failures` (default 100, about 2 s) temporary failures in a row for one peer also raise
`LOCAL_SEND_FAILURE`. In both cases the peer is marked unreachable with `local_failure = true`, every stream with
undelivered messages gets `DELIVERY_FAILED`, and the error code differs from `PEER_UNREACHABLE` (remote failure), so the
application knows whom to blame. A failed ACK is retried; a failed unreliable datagram is reported by
`sendUnreliable()` (`LOCAL_SEND_ERROR`) and not retried. `resetPeerSession()` clears the failure state.

---

## 8. Packet authentication (optional) and its limits

**Implemented:** optional HMAC-SHA-256 authentication with a **group key** supplied at run time.
**Not implemented:** encryption (the `ENC` flag is rejected), per-peer identities, key exchange, replay protection for
unreliable control messages.

* Enabled by `EngineConfig::group_key` (non-empty). The key comes from `deriveGroupKey(passphrase)`
  (PBKDF2-HMAC-SHA256, salt `"p2p-udp-group-key-v1"`, 20000 iterations, 32 bytes) of a passphrase typed or passed at run
  time by every member. **No key is hard-coded anywhere.** When enabled, every datagram carries the AUTH flag and an
  8-byte tag; datagrams without a valid tag are rejected.
* `tag = HMAC-SHA256(key, datagram_without_tag_with_CRC_field_zero)[0..7]`. The CRC is computed afterwards over
  the whole datagram including the tag, so accidental corruption is rejected cheaply before the HMAC is computed.
* Two kinds of keys, both derived from the group key `K`:
  * **session key** for reliable data and `DATA_ACK` sender `S` -> receiver `R`:
    `HMAC(K, "p2p-auth-v1-session" || be32(incS) || be32(incR))`. Different per direction and per session pair, so an
    authentic datagram of an old session never verifies (deterministic replay protection across restarts).
  * **control key** for unreliable control traffic (DISCOVER, JOIN, JOIN_ACK, LEAVE, HEARTBEAT, unreliable PEER_LIST):
    `HMAC(K, "p2p-auth-v1-control")`, because the receiver may not know the sender yet.
* Reliable data and ACKs from an unregistered endpoint are dropped (no key, no state).

What it protects against (all tested): forged DATA / DATA_ACK from outsiders, modified packets with a recomputed CRC,
forged or manipulated cumulative ACK / SACK values, replay of authentic packets from an earlier session, outsiders
joining with the wrong passphrase.

What it does **not** protect against:
* **Insiders:** every member knows the group key, so any member can impersonate another (a test documents this).
* **Replay of authentic control messages** (HEARTBEAT, JOIN, ...) within their lifetime (the control key has no session).
  Replayed reliable data inside a session is rejected by the sequence rules.
* Confidentiality: payloads are readable by anyone on the LAN.
* Traffic analysis, denial of service by flooding (an attacker can still make us spend CPU on rejecting packets), a
  weak passphrase (offline guessing against captured tags).
* Without a group key configured the protocol offers **no** protection against forged packets from the same LAN: CRC is
  not authentication (a test documents that a forged ACK is accepted in that mode).

Recommended future work (not done): per-peer public-key identities (e.g. Ed25519) exchanged at JOIN, an authenticated
key exchange, AEAD encryption for the ENC flag.

---

## 9. Test vectors (checked by `spec_test_vectors_in_protocol_spec_md_match_the_implementation`)

```
ISN(S inc 1  -> R inc 2, stream 1)          = 0x0072a247
ISN(S inc 2  -> R inc 1, stream 1)          = 0x47c937cc
ISN(S inc 0xAABBCCDD -> R inc 0x11223344, stream 16) = 0x41ede55d

CHAT_MSG, flags RELIABLE, stream 1, seq 5, ack 0, payload "hello" (no AUTH):
a007000100055d42000000050000000068656c6c6f

same packet with AUTH, group key = bytes 00 01 02 ... 1f used directly as the HMAC key:
a10700010005ad27000000050000000068656c6c6f2a6100ffa1ca8460

DATA_ACK, stream 1, ack 100, sack 0x0000000A (data 102 and 104 received out of order):
800800010004b6bd00000000000000640000000a

HEARTBEAT, stream 0:
800600000000b4100000000000000000

session key (group key 00..1f, S inc 1 -> R inc 2):
e04bc45b4148040c76ab3ef5adfdd0392c9adfb1b193c32940cdb4528412a52c
control key (group key 00..1f):
9f3c2e94717024d0af162f2c08b6acfc4e4b4c374d84059512bd5d5d9234941c

crc16("123456789") = 0x29B1
SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

---

## 10. Packet size and fragmentation: summary

Maximum UDP datagram 1432 bytes (with tag). IPv4: 1432 + 28 = 1460 bytes, IPv6: 1432 + 48 = 1480 bytes, both within
an Ethernet MTU of 1500. Smaller path MTUs fragment the IP packet (any lost fragment loses the whole datagram):
use 1024-byte chunks, or lower `max_payload_size`.

---

## 11. Changes from version 1 (what the other members must know)

| # | Version 1 | Version 2 |
|---|---|---|
| 1 | version field 1 | version **2**; v1 peers are rejected |
| 2 | every stream starts at seq 1, ACK 0 | ISN **derived** from both incarnations; initial ack = ISN - 1 |
| 3 | `registerPeer` incarnation only reset state | incarnation also binds sequence numbers and keys; **pass the real value on both sides** |
| 4 | flag 0x01 `RSV` (rejected) | flag 0x01 `AUTH` (tag follows payload) |
| 5 | flag 0x02 `ENC` accepted | `ENC` **rejected** (not implemented) |
| 6 | duplicates of any age re-ACKed | duplicates older than 31 packets are stale: dropped, not ACKed |
| 7 | ACKs older than the window accepted as duplicates | ACKs more than 32 behind are ignored (`stale_acks`) |
| 8 | one ACK per received packet | ACK policy (every 2 packets or 10 ms; immediate for gaps/duplicates/FIN); `ack_every_n_packets = 1` restores the old behaviour |
| 9 | `SendCallback` returns void | returns `SendStatus` (void callbacks still compile and mean "always OK") |
| 10 | max datagram 1424 | 1432 with tag (1424 without) |
| 11 | no authentication | optional HMAC group authentication |

Unchanged: header layout, byte order, message types and payloads, ACK/SACK semantics (`ack` = highest consecutive,
bit i = ack + 1 + i), 32-packet window, CRC, one message = one datagram, stream rules.

Header01.txt inconsistencies resolved earlier (kept): PEER_LIST is 2 + 8N; max payload 1408 / chunk bytes 1400;
datagram length must match exactly; HEARTBEAT has no payload; JOIN-family payload is fixed 9 bytes; `FILE_MANIFEST`
has a SHA-256; sender = UDP source address, no relaying.
