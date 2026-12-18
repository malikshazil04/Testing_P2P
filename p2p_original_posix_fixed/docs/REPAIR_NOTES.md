# Targeted repair notes

| Original issue | Repair |
|---|---|
| Bootstrap replied to advertised port, including NAT-internal port | Direct observed IPv4/source UDP port used for JOIN/ACK, membership and reliability registration. |
| PEER_LIST inserted phantom ALIVE peers, incarnation zero | Lists are discovery hints only; direct challenge/echo/confirmation needed to establish a transport session. Periodic bounded list exchange repairs missing links. |
| Startup-only discovery, lost ACK, isolated nodes | Retriable two-way challenge/confirmation, deterministic initiator, periodic unicast bootstrap and discovered endpoint probes, optional broadcast. |
| ID collision regenerated local ID after file/chat initialization | Stable ID from per-node data dir, local collisions refused; never silently replace a live mapping. |
| Unauthenticated control bypassed reliability authentication | All integrated control messages pass existing reliability HMAC. Group key required except explicit lab mode. |
| Replayable membership/restart and dead transport session | Fresh challenge pair derives distinct per-peer session incarnations/sequence keys. Heartbeat/leave validate marker, boot, endpoint and increasing counter. Transport fatal errors queue membership reconnect instead of permanently leaving unreachable RDT state. |
| Short heartbeat timeout and unbounded table | 5s suspect, 12s dead, bounded active and candidate tables, persistent previously verified endpoint cache. |
| File list overwrote conflicting compact ID or oversized dimensions | Capped manifest geometry, safe name, hash prefix check, conflicting full file IDs rejected, immutable dimensions. |
| Single-byte chunk HAVE erased up to seven valid neighbors | Original single 0/1 update distinguished from full availability snapshot; snapshots refresh withdrawals as well. |
| CHUNK_DATA allocated unbounded data or accepted unsolicited indices | Require outstanding peer/stream/file/index; bound offset/slice/chunk length and assembly buffer; validate known hash and actual bytes; enforce final whole-file hash. |
| Replica announcements sent before disk was safely committed | POSIX unique temporary file, fsync, atomic rename and metadata flush, then HAVE. Quota rejects writes, no silent eviction. |
| Unbounded new streams, request overlap, stale failed sources, permanent pending placement | Bounded multiplexed data stream, one request per endpoint, rarest-first scheduling, source cooldown, retries, expiry, periodic refresh. |
| No persistent catalog, new random ID on restart | Stable per-port data root and identity file, durable catalog sidecars, rehash local chunks on recovery, cached endpoint list, persistent download job. |
| Existing output truncated or deleted on verification failure | Temporary assembly file, verify entire SHA-256 before atomic no-clobber commit. Corrupt local chunks withdrawn; good cached chunks are not deleted because the output path failed. |
| Abrupt or graceful source disappearance | Direct mesh survives bootstrap loss; surviving nodes re-replicate when possible. Bounded eight-second graceful-drain check; preserve local source chunks when incomplete. |
| CLI exceptions or reentrant reliability failures could crash worker | Catch command/worker exceptions, queue engine error callbacks, bounded console/history, no bind reuse on the same port, directory lock. |
| Legacy auxiliary storage helpers | Bound paths and chunk sizes, no silent eviction, atomic writes, refuse unverified legacy replica pushes. They are not the live FileModule data path. |

## Original design kept

The 16-byte header, original protocol message IDs, CRC16, SACK windows, RTO estimator, existing SHA-256/HMAC, chat and file cipher, 64 KiB storage chunks, HRW selection, POSIX socket wrapper, C++17 and modules are retained. No OpenSSL or other external libraries added. Two original membership payload sizes coexist in codec for legacy unit helpers; the integrated app uses the extended form. Every node must be updated together.

## Decisions and remaining risk

- The original control payload gets two optional 64-bit fields. JOIN carries a fresh nonce, JOIN_ACK challenge/echo and confirmations use original message type with statuses 2/3; authenticated HEARTBEAT and LEAVE carry a session marker and increasing counter. RDT stream IDs, data frame sizes and base header are unchanged. Old live peers are not interoperable.
- Per-file IDs still have a 32-bit compact wire identifier and peer IDs are 16-bit. A collision is rejected, but cannot be resolved automatically without modifying catalog identity. Use separate node data roots and a new identity if a collision is diagnosed.
- The shared HMAC group key authenticates group possession, not a unique human or hardware identity. It cannot protect against a compromised member who knows the group secret. Original HMAC tag length and cryptographic primitives are retained; custom cipher is not independently audited.
- Partial chunks are verified against their provider-declared SHA-256 and any already-known hash. There is no signed or Merkle-authenticated chunk manifest in the original format. The full SHA-256 is checked for reconstructed output, but false advertisements, malicious insiders and compromised original publishers remain possible. No unchecked partial output is delivered.
- Finite best-effort replication is not consensus or proof of independent disk durability, and cannot survive destruction of every copy. Store backups separately. Known holder advertisements by a malicious authorized peer are not independently verifiable.
- A POSIX local filesystem with hard links, same-filesystem atomic rename and directory fsync is required for the durable store; WSL users should prefer the Linux filesystem, not /mnt/c for node_data.
- No network NAT traversal, no DHT, no native-Windows console port, no IPv6 application support. Keep the test network authorized and local. The physical WSL/network reachability conditions in LAN_TESTING are external to the application.
