> Historical original-project documentation. Some test counts and startup/control details describe the supplied upstream modules, not this repaired integrated build. See root README and docs/REPAIR_NOTES.md for current instructions and verification.

# ROADMAP: development and integration plan

Project: decentralized UDP P2P group chat and file sharing (Computer Networks CEP).
Team: **Muzammil** (reliability), **Noman** (discovery and membership), **Umer** (group chat), **Shazil** (file distribution and replication).
Authoritative documents: `protocol_spec.md` (wire format), `INTEGRATION_GUIDE.md` (how to use the engine), `README.md`.

---

## 1. Status in one paragraph

The reliability module is finished and tested: **78 tests, 9875 checks, 0 failures** (also clean under AddressSanitizer,
UndefinedBehaviorSanitizer and ThreadSanitizer), and the whole flow (JOIN handshake, group chat, multi-source download
with a source killed in the middle, SHA-256 verification) was run over real UDP sockets on localhost with 5% simulated
loss. A re-audit found four weaknesses in the first version; all four are fixed in **protocol version 2** (section 4).
What remains is the work of the other three members on top of the engine (section 8) and the integration/demo steps.

## 2. What was already implemented (first package)

Selective Repeat ARQ over UDP with a 32-slot ring and 32-bit SACK, cumulative ACK, per-packet retransmission timers with
exponential backoff, Jacobson/Karels RTO with Karn's rule, duplicate detection, in-order delivery, CRC-16 validation,
independent state per peer **and** per stream (no fixed peer limit), sequence-number wraparound, peer registration/removal,
statistics, error callbacks, thread-safe API without callbacks under the lock. See `protocol_spec.md` section 5.

## 3. Issues discovered by the audit (reproduced on the first version before any change)

| # | Issue | Evidence on the first version |
|---|---|---|
| 1 | **Stale packets of an old peer session were accepted after a restart.** Incarnation only reset local state; DATA and ACK carry no session information and both sessions started at sequence 1. | After B restarted and sent `NEW-1`, a delayed old datagram (seq 2) was **delivered** into the new session as a message. |
| 2 | **One ACK per received packet.** | 100 in-order packets produced 100 ACK datagrams (48 bytes each on the wire, plus one receive-and-process event each). |
| 3 | **Local `sendto()` failures were invisible.** The send callback returned `void`, so a full buffer, a down interface or a closed socket looked exactly like network loss and burned the remote retransmission budget until the peer was wrongly declared dead. | By construction (no return path); confirmed in the code review of every `send_callback_` call. |
| 4 | **CRC-16 was the only integrity check.** A forged or modified ACK with a recomputed CRC was accepted. | A forged `ACK(2)` made the sender drop 2 pending packets that the peer never received. |

## 4. Issues corrected

### Issue 1: session identification (protocol change)
* **Design.** The initial sequence number of every stream and direction is derived from the **two incarnations and the
  stream id** (`deriveInitialSequence`). Both peers compute the same value, so there is no handshake and no coordinator.
  After a restart the sequence space is unrelated to the old one, so old DATA and ACK datagrams are outside the window.
* **Tightened rules.** Duplicates older than 31 packets are *stale* (dropped, not acknowledged); ACKs more than 32 behind are ignored;
  eight unfitting packets in a row raise `SESSION_MISMATCH` once (peer restarted but not yet re-registered).
* **Honest limit.** Without authentication the protection is probabilistic (about 2^-26 per datagram can still fall into the window).
  With authentication it is deterministic (the session key contains both incarnations).
* **Cost.** Wire semantic change (first seq is no longer 1) -> protocol version 2; `registerPeer` must get the real incarnation.
* **Tests.** 8 session tests (stale DATA, delayed old ACK, old retransmission, several streams across a restart, restart not yet
  known and recovery, derived-sequence properties, normal derived-mode run, and a test documenting that legacy fixed-seq mode accepts the stale packet).

### Issue 2: acknowledgement traffic (policy, no wire change)
Measured with 1000 messages A to B (simulated network, 10 ms RTT; ACK = 48 bytes on the wire):

| Strategy | ACKs, no loss | ACKs, 5% loss | Retransmissions, 5% loss | Completion, 5% loss |
|---|---:|---:|---:|---:|
| immediate (old behaviour) | 1000 | 1000 | 61 | 1455 ms |
| **every 2 packets or 10 ms (new default)** | **500** | **872** | 73 | 1520 ms |
| every 4 or 10 ms | 250 | 806 | 76 | 1865 ms |
| every 8 or 10 ms | 125 | 786 | 69 | 1565 ms |

Decision: **every 2 packets or 10 ms**. It halves ACK traffic on a clean path, adds no spurious retransmission (0 in all lossless
runs), costs about 5% completion time under loss, and keeps the code simple. Bigger N saves little under loss (gaps force immediate
ACKs) and recovers slower. ACKs are immediate for duplicates, out-of-order packets, gap fills, open holes and FIN, so recovery is
never delayed. A lost delayed ACK is covered by the next cumulative ACK, a lost last ACK by the sender's retransmission (duplicate ->
immediate ACK); no deadlock is possible. `ack_every_n_packets = 1` restores immediate ACKs. Honest note: a single chat message to
each of several peers still costs one ACK per message; only bursts are coalesced. Piggybacking ACKs on data was rejected (it needs
header space and complicates the stream state for little gain at this scale).

### Issue 3: local send failures (API addition, source-compatible)
* `SendCallback` now returns `SendStatus` (`OK`, `TEMPORARY_FAILURE`, `PERMANENT_FAILURE`); `sendStatusFromErrno(errno)` classifies.
  Old callbacks returning `void` still compile.
* Local failures **do not consume the remote retransmission budget**; a failed first send is retried every 20 ms and the RTT is
  measured from the real send; a failed retransmission gives its budget back; a failed ACK is retried.
* After 100 consecutive failures (or one permanent failure) the engine reports **`LOCAL_SEND_FAILURE`** (not `PEER_UNREACHABLE`),
  `DELIVERY_FAILED` per stream, and stops; `resetPeerSession` recovers. `sendUnreliable` returns `LOCAL_SEND_ERROR`.
* Callbacks still never run under the engine lock; the engine locks again only when something failed. A threaded test (and a ThreadSanitizer run) covers it.
* **Tests.** 12 (errno mapping, void-callback compatibility, temporary failure, streak recovery, persistent failure + reset, permanent failure, local-versus-remote, unreliable send, failed ACK, failed retransmission, re-entrancy from callbacks, and a real-thread smoke test).

### Issue 4: authentication (optional feature, wire change)
* **Implemented:** HMAC-SHA-256 (8-byte tag, AUTH flag) with a group key derived at run time from a passphrase (PBKDF2); separate
  session keys for DATA/ACK bound to both incarnations; control key for unreliable control traffic; constant-time comparison.
  SHA-256, HMAC and PBKDF2 are verified against RFC/NIST vectors and Python.
* **Not implemented (stated plainly):** encryption (the `ENC` flag is now rejected), per-peer identity, key exchange. Any member knows the
  group key and can impersonate another; control messages can be replayed; weak passphrases can be guessed offline. CRC is not authentication
  (a test documents that forged ACKs are accepted when no key is configured).
* **Tests.** 13 (crypto vectors, tag framing, forged/modified/wrong-key ACK and DATA, replay across and inside a session, unregistered senders, key mismatch,
  tag tampering, ENC rejection, insider limitation, no-auth limitation) plus a test that checks the interoperability vectors printed in `protocol_spec.md`.

## 5. Optional or future work (not required for the demo)

* Per-peer signatures (Ed25519) and an authenticated key exchange; encryption for the `ENC` flag.
* Session tag in the header (deterministic stale-packet rejection without authentication).
* Adaptive window / congestion control (explicitly not required by the project).
* Piggybacked ACKs, ACK timer driven by an event loop instead of polling.
* Re-replication scheduling and rarest-first chunk selection (Shazil), peer-list gossip and join retry policy (Noman).

## 6. Final reliability architecture

```
Application modules:  Noman (membership)   Umer (chat)   Shazil (files)
                          | register/remove   | sendReliable  | sendReliable / cancelStream
                          v                   v               v
           +------------------------ ReliabilityEngine ------------------------+
           | peers: unordered_map<ip:port, PeerState>                          |
           |   PeerState: incarnation, RTT/RTO, session keys, statistics        |
           |     streams: unordered_map<stream_id, StreamState>                 |
           |       send: ring[32], send_base, next_seq, backlog, SACK handling  |
           |       recv: ring[32], recv_ack, SACK bitmap, ACK policy            |
           +--------^----------------------------------------+-----------------+
   processIncomingDatagram / handleTimeouts                SendCallback -> SendStatus
                    |                                        v
              Socket owner: ONE UDP socket, ONE receive thread, sendto()
```

## 7. Dependencies between the modules and recommended order

```
protocol_spec.md + reliability engine (DONE)
        |
        +--> socket loop (Noman) --> discovery/JOIN/heartbeat (Noman) --> peer list ready
                                          |                                     |
                                          +--> chat (Umer)  -------------------+--> integration test 1
                                          +--> manifests/chunks/download (Shazil) --> integration test 2 --> demo
```
Order: (1) agree the open decisions in section 12; (2) Noman: socket loop + JOIN/JOIN_ACK/PEER_LIST with `registerPeer`; (3) Umer:
chat on top of the registered peers; (4) Shazil: manifests and single-source download first, then replicas and failover; (5) Noman:
heartbeat + restart handling; (6) full integration; (7) measurements and report; (8) demo rehearsal. Umer and Shazil can start with
two hand-registered peers (call `registerPeer` themselves with fixed incarnations) before membership is finished.

## 8. Tasks per member

### Muzammil: reliability
Done: everything in sections 2 and 4. Available to others: the API in `INTEGRATION_GUIDE.md` (`registerPeer`, `removePeer`,
`resetPeerSession`, `sendReliable`, `sendUnreliable`, `cancelStream`, `resetStream`, `processIncomingDatagram`, `handleTimeouts`,
`getPendingPackets`, `getPeerStatistics`, `getEngineStatistics`, `stop`; `SendStatus`, `ErrorCode`, `SendResult`, `DecodeStatus`).
Remaining for me: answer integration questions, fix engine bugs found during integration, produce the measurement graphs for the
report (loss rate versus completion time and retransmissions; ACK strategy table; RTT/RTO traces; throughput with 1, 2, 3 sources),
protocol section of the report and the flow diagrams, and the live-demo statistics print (`printPeerStatistics` example).

### Noman: discovery and membership (see INTEGRATION_GUIDE sections 6, 11)
1. Own (or hand over) the UDP socket loop; copy the reference `UdpNode`.
2. Pick a unique `peer_id` (1..65534, 0 and 65535 reserved); generate `incarnation = generateIncarnation()` once; set `EngineConfig::local_incarnation`.
3. Discovery: broadcast/multicast `DISCOVER` or send `JOIN` to a bootstrap peer (`sendUnreliable`, stream 0). Repeat JOIN every ~500 ms until `JOIN_ACK`.
4. On `JOIN`: decode `MemberInfo`, reject duplicate `peer_id` with `JOIN_ACK.status = JOIN_STATUS_ID_TAKEN`, else **`registerPeer(endpoint, info.incarnation)`**, answer `JOIN_ACK` and `PEER_LIST`.
5. On `JOIN_ACK`/`PEER_LIST`: `registerPeer` for every listed peer after exchanging JOINs with it (you need each peer's incarnation).
6. `HEARTBEAT` every second to everybody; no heartbeat for ~4 intervals => `removePeer`.
7. `LEAVE` (3 copies) on graceful exit; on receipt `removePeer`.
8. **Restart handling:** a known endpoint JOINing with a different incarnation => `registerPeer(endpoint, new incarnation)` (it returns true and resets reliability state), and tell Shazil that peer lost its chunks. On `SESSION_MISMATCH` send JOIN again. On `PEER_UNREACHABLE` => `removePeer`. On `LOCAL_SEND_FAILURE` do **not** remove peers.
9. Ignore your own broadcast datagrams (`peer_id` equals yours).
10. Expose to the others: the active peer list and callbacks `onPeerJoined`, `onPeerLeft`, `onPeerRestarted`.

### Umer: group chat (see INTEGRATION_GUIDE section 17)
1. Fan-out: for every active peer `sendReliable(peer, STREAM_CHAT, CHAT_MSG, encodeText(text))`; private message with flag `F_PRIV` to one peer.
2. Ordering/duplicates: nothing to implement; the engine delivers per sender in order and exactly once. Do not try to order messages of different senders.
3. Split texts longer than about 1200 bytes (example `splitUtf8`); handle `SendResult` (`BACKLOG_FULL` -> tell the user to slow down).
4. Delivery callback `CHAT_MSG` -> UI; show "undelivered" if `DELIVERY_FAILED` arrives on stream 1.
5. A peer that joins later receives no history (not required).

### Shazil: file distribution and replication (see INTEGRATION_GUIDE section 17)
1. Split files into 1024-byte chunks; compute whole-file SHA-256 (`sha256`/`Sha256`) and put it in `FILE_MANIFEST`; at least 2 shared files of >= 2 MB.
2. Placement: choose the replica holders of every chunk (>= 2, no peer holds a whole file; e.g. rendezvous hashing over the peer list); announce with `CHUNK_HAVE`; tell a holder with `CHUNK_STORE` (it then pulls with `CHUNK_REQ`).
3. New peer: `FILE_LIST_REQ` -> `FILE_MANIFEST`s -> chunk locations -> takes over its share.
4. Download: one stream per source (`STREAM_FILE_BASE + n`, never reused), up to ~16 outstanding `CHUNK_REQ` per source, reassemble, verify SHA-256.
5. **Chunk retry:** on `DELIVERY_FAILED(peer, stream)` or `CHUNK_NAK`, re-request the chunks on another replica; `cancelStream` the dead stream. Transport retransmission is not your job.
6. Re-replication when a peer leaves (`onPeerLeft`) or restarts (`onPeerRestarted`: its storage is gone).
7. Remember: an ACK means "the other engine got the packet", never "the chunk is stored".

## 9. Integration sequence
1. **Same package everywhere:** everybody builds `reliability/` unchanged (protocol version 2). `make test` must pass on every machine.
2. Two peers on one machine (different ports), hand-registered: chat both ways, one chunk request/response.
3. Real JOIN handshake over loopback, then over the LAN (broadcast permitted on the network? lab Wi-Fi often blocks it: keep the bootstrap-peer fallback).
4. Four peers: group chat with everybody sending.
5. File manifest exchange, 2 MB download from one source, then from two sources in parallel.
6. Kill a source during the download (Ctrl-C or `kill -9`): failover must complete the file with a correct hash.
7. Restart a peer (same port): membership detects the new incarnation, chat and downloads continue.
8. Loss injection (wrap the send callback to drop 5-10%): everything still completes.

## 10. Testing milestones
* M1: `make test` green on all machines (78 tests).
* M2: loopback chat between two processes. M3: four-process chat with 5% loss. M4: download verified by SHA-256.
* M5: source killed mid-download. M6: peer restart. M7: demo rehearsal three times without a failure.
* Evidence for the report: save `make test` output, the ACK-strategy table (test `ack_policy_comparison_1000_packets`), statistics prints during the demo.

## 11. Final demonstration preparation
Checklist: 4 laptops (or 4 processes with distinct ports), same package version, same passphrase if authentication is used, a 2+ MB file and a second file
shared, firewall allows UDP, demo script: (1) start 4 peers, show the peer list; (2) chat from every peer; (3) start a download on peer 4;
(4) **kill the peer that serves most chunks** while it runs; (5) show that the download finishes and the SHA-256 matches; (6) restart the killed peer
and show it rejoins; (7) show `printPeerStatistics` (retransmissions, RTT, RTO). Backups: pre-recorded terminal output, a spare laptop, the loss-injection switch to show reliability.
Prepare answers: why Selective Repeat, how RTO is computed, what SACK says, what an incarnation is, what authentication does not protect.

## 12. Decisions needed from the team (open)
1. **Who owns the socket loop?** Recommended: Noman (the reference `UdpNode` is in the guide).
2. Accept the ACK default (every 2 packets / 10 ms)? Recommended: yes.
3. Use authentication in the demo? Optional; if yes, agree one passphrase and pass it at start-up.
4. Chunk size: 1024 recommended (safe on any MTU >= 1280); 1400 only on a clean LAN.
5. Peer-id policy: user-chosen unique id (1..65534) with `ID_TAKEN` rejection.
6. Where `peer_id` and endpoint are mapped (Noman) and how Shazil asks for it.

## 13. Test-suite changes (nothing was removed)

All 39 original tests still exist and pass. Changes made on purpose:
* The shared test harness (`SimNet`, `Standalone`) runs the old tests in an explicit **legacy mode** (`legacyConfig()`: every stream starts at seq 1,
  every packet ACKed immediately), because their expectations quote exact sequence/ACK numbers and ACK counts of protocol version 1 behaviour.
  Production defaults (derived sequence numbers, delayed ACKs) are exercised by the new session, ACK, send-failure, authentication and threading tests, including a hostile-network stress run.
* Nodes now have real, different incarnations (needed for session binding); `t23_peer_restart` uses the restarted node's new incarnation.
* `unit_protocol_header_layout_and_roundtrip`: version bits are now 2 (`PROTOCOL_VERSION`), so byte 0 of a RELIABLE|PRIV packet is `0xA4` (version 2 in the top two bits, flags `0x24`).
* `unit_protocol_encode_limits`: the maximum datagram without a tag is `HEADER_SIZE + MAX_PAYLOAD_SIZE` (1424); with a tag `MAX_DATAGRAM_SIZE` is 1432.
* `t20_malformed_packets`: unsupported-version cases use versions 1 and 3 (v1 peers are rejected); the reserved-bit case is now the `ENC` flag (rejected).
* `t14` and the other tests that set their own configuration start from `legacyConfig()`; `initial_sequence_for_testing` became `fixed_initial_sequence_for_testing`.
