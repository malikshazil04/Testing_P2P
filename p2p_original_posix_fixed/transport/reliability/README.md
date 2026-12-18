> Historical original-project documentation. Some test counts and startup/control details describe the supplied upstream modules, not this repaired integrated build. See root README and docs/REPAIR_NOTES.md for current instructions and verification.

# Reliability Module (Selective Repeat ARQ over UDP), protocol version 2

Shared by all 4 members of the P2P UDP group project.

| Read this | When |
|---|---|
| **`INTEGRATION_GUIDE.md`** | you are Noman, Umer or Shazil and want to use the engine |
| **`protocol_spec.md`** | exact wire format, ACK/SACK rules, sessions, authentication, test vectors (the single authoritative spec) |
| **`ROADMAP.md`** | status, issues found and fixed, tasks per member, integration order, demo plan |

## 1. Final project status

* Reliability engine: **complete and tested**. 78 tests, 9875 checks, 0 failures; also clean under AddressSanitizer,
  UndefinedBehaviorSanitizer and ThreadSanitizer; no compiler warnings with `-Wall -Wextra -Wpedantic`.
* The integration examples in `INTEGRATION_GUIDE.md` compile against these headers, and the full flow (JOIN, 4-peer group chat,
  multi-source download, a source killed mid-transfer, SHA-256 check) was run over real UDP sockets on localhost with 5% simulated loss.
* The tests use a simulated network (loss, duplication, reordering, corruption, crash, restart, local send errors, forged packets) and, for
  one test, real threads. **They do not prove behaviour on a real congested or wireless LAN**; run the integration steps in `ROADMAP.md` section 9 there.
* Protocol **version 2** (breaking change from the first package, see `protocol_spec.md` section 11): derived initial sequence numbers
  (restart safety), delayed ACKs, send-failure reporting, optional HMAC authentication.

## 2. Build and test (Linux / WSL / macOS, g++ with C++17)

```
make          # builds build/test_reliability
make test     # builds and runs all 78 tests (takes a few seconds)
make clean
```
Use it in your own program:
```
g++ -std=c++17 -pthread -I reliability/include your_main.cpp reliability/src/*.cpp -o p2p_app
```
Extra checks used during development: `-fsanitize=address,undefined` and `-fsanitize=thread` on `src/*.cpp tests/test_reliability.cpp`.

## 3. Folder structure

```
reliability/
  include/   protocol.hpp          wire format: header, flags, message types, payload codecs, session/key derivation
             crc16.hpp             CRC-16/CCITT-FALSE
             auth.hpp              SHA-256, HMAC-SHA256, PBKDF2 (optional authentication; sha256() is also for file integrity)
             sack_bitmap.hpp       32-bit SACK bitmap and sequence arithmetic
             ring_buffer.hpp       32-slot send/receive rings
             rtt_estimator.hpp     Jacobson/Karels RTT and RTO
             reliability_engine.hpp  THE API
  src/       crc16.cpp  auth.cpp  sack_bitmap.cpp  ring_buffer.cpp  rtt_estimator.cpp  reliability_engine.cpp
  tests/     test_reliability.cpp  (unit tests + simulated-network tests)
  protocol_spec.md  ROADMAP.md  INTEGRATION_GUIDE.md  README.md  Makefile  .gitignore
```
`auth.hpp` / `auth.cpp` are the only files added to the originally planned structure: they hold SHA-256 (needed for file integrity by Shazil and for
authentication) so no external crypto library is required.

## 4. API overview (`include/reliability_engine.hpp`)

```cpp
EngineConfig config;  config.local_incarnation = generateIncarnation();   // + optional config.group_key = deriveGroupKey(passphrase)
ReliabilityEngine engine(config, sendCallback /* returns SendStatus */, deliverCallback, errorCallback);

// membership                          // chat / files                              // socket owner
engine.registerPeer(peer, incarnation);  engine.sendReliable(peer, stream, type, payload, flags);   engine.processIncomingDatagram(from, data, len);
engine.removePeer(peer);                 engine.sendUnreliable(peer, stream, type, payload, flags); engine.handleTimeouts();   // every <= 20 ms
engine.resetPeerSession(peer, inc);      engine.cancelStream(peer, stream);  engine.resetStream(peer, stream);   engine.stop();
engine.isPeerRegistered(peer);           engine.getPendingPackets(peer, stream);
engine.peerCount();                      engine.getPeerStatistics(peer, stats); engine.getEngineStatistics();
```
Types: `PeerIdentity{ip,port}`, `Packet`, `SendStatus`, `SendResult`, `ErrorCode`, `DecodeStatus`, `EngineConfig`, `PeerStatistics`.

## 5. Integration requirements (short)

1. One UDP socket, one receive thread calling `processIncomingDatagram`; `handleTimeouts` at least every 20 ms.
2. The send callback returns the real `SendStatus` (`sendStatusFromErrno(errno)` after a failed `sendto`).
3. Membership calls `registerPeer(endpoint, real incarnation)` on both sides **before** reliable traffic; `removePeer` on leave/crash.
4. One message = one datagram (<= 1408 payload bytes; file chunks 1024 bytes by default). One stream per file-transfer session, never reused.
5. React to `PEER_UNREACHABLE` (remote), `DELIVERY_FAILED` (retry on another replica), `LOCAL_SEND_FAILURE` (our socket), `SESSION_MISMATCH` (peer restarted).

## 6. Known limitations

* Without a group key there is **no authentication**: CRC-16 only detects accidental corruption, so someone on the LAN can forge packets (a test documents this).
  With a group key, outsiders cannot forge or modify packets, but every member can impersonate another, control messages can be replayed and nothing is encrypted
  (`ENC` is not implemented and is rejected).
* Restart protection is probabilistic without authentication (about 2^-26 per stale datagram) and deterministic with it.
* The engine does not fragment messages, does not do congestion control (not required), and does not store files, choose replicas, or discover peers.
* IPv4 only (`PeerIdentity` holds an IPv4 address). A 1432-byte datagram can fragment on paths with MTU < 1500 (VPN, hotspot): use smaller chunks.
* A peer that never calls `handleTimeouts` gets no retransmissions, delayed ACKs or failure detection.
* Tests on a simulated network cannot reveal OS-level effects (socket buffer overflow under bursts, Wi-Fi power saving). Test on the real LAN before the demo.

## 7. Team responsibilities

| Member | Responsibility |
|---|---|
| **Muzammil** | reliability engine, protocol specification, measurements and graphs, engine support |
| **Noman** | discovery, JOIN/JOIN_ACK/LEAVE, active peer list, heartbeat and failure detection, restart detection (recommended owner of the socket loop) |
| **Umer** | group chat, fan-out to all peers, private messages, delivery to the UI |
| **Shazil** | file chunks, manifests, replicas (>= 2), multi-source download, failover, SHA-256 verification |

Details, order of work and milestones: `ROADMAP.md`. How to call the engine: `INTEGRATION_GUIDE.md`.
