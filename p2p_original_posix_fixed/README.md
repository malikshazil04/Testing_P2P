# Original P2P UDP mesh — repaired POSIX build

This is a targeted repair of the supplied C/C++17 project, **not the OpenSSL-based rewrite**. The existing BSD/POSIX socket wrapper, Selective Repeat ARQ, SACK, RTT, CRC16, original SHA-256/HMAC implementation, membership, chat, catalog, HRW placement and file modules remain. No OpenSSL, Boost, or other third-party runtime library is required.

The uploaded files arrived flat; the original include relationships have been reconstructed into the module folders below. The previously supplied reliability-only Makefile could not build the full node from those files, so the root Makefile now builds the integrated application and regression tests.

## Build

Linux / WSL (Ubuntu):

```sh
sudo apt install build-essential make
make -j4
./p2p_node --help
```

Python 3 is needed **only for the optional integration-test runner**:

```sh
make test
```

## Start a mesh

Generate a random group secret once (no OpenSSL required):

```sh
od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; echo
```

On every terminal enter the SAME secret privately:

```sh
read -rs -p "Group key: " P2P_GROUP_KEY; echo
export P2P_GROUP_KEY
```

On PC A (example LAN IPv4 192.168.1.10):

```sh
./p2p_node --port 9000 --data-dir node_a
```

On PC B, C and D, use PC A's **actual reachable** IPv4 and port:

```sh
./p2p_node --port 9000 --data-dir node_b --bootstrap 192.168.1.10:9000
```

Use a different local data directory on each node. Port 9000 may be reused on DIFFERENT PCs, not for multiple nodes on the same IP. On a single PC use 9000, 9001, 9002, etc. and bootstrap 127.0.0.1:9000. Add `--no-broadcast` to demonstrate explicit unicast discovery; it is not needed on normal LANs.

The app requires a shared group key by default to protect membership, peer lists and data against unauthenticated hosts. For an isolated classroom demonstration only, `--insecure-lab` deliberately restores the original unkeyed mode. Do not mix keyed and unkeyed builds. Optional original `P2P_CHAT_KEY` and `P2P_FILE_KEY` remain supported (each must match between participants using that facility); the group authentication key is separate. Original chat/file encryption is a custom shared-key construction, not an externally audited standard.

| Command | Purpose |
|---|---|
| /help | Commands |
| /peers | Active authenticated peer IDs (hex) and real IP:port |
| /stats | Auth failures, unknown-peer and malformed drops, chat stats |
| /chat hello | Chat all active peers |
| /msg PEER_ID hello | Private-addressed chat; not private from a member possessing the shared chat key |
| /share /path/file.bin | Share regular file (2 MiB to 128 MiB; 64 KiB chunks) |
| /files | Compact ID, file name, size, holder count and full SHA-256 |
| /download 8_HEX_ID [output_path] | Queue/resume verified file download; default output is safe basename in current directory |
| /filekey [secret or off] | Original optional file encryption; change only when idle and consistently across peers |
| /filestats | File transfer, failure and pending job counters |
| /quit | Attempt bounded replica drain, notify peers, keep data on disk |

An existing unrelated output will not be overwritten. If a default output already exists, specify another path.

## Layout and persistence

```
app.cpp
chat/
membership/
storage/
transport/net/include/          # original wrapper
transport/net/src/
transport/reliability/include/  # original protocol and RDT
transport/reliability/src/
tests/
docs/
```

Data defaults to `.p2p_chunks_<listen_port>/`, not the old random-ID directory. Use `--data-dir` to choose a stable dedicated directory. It holds the persistent two-byte node ID, cached verified peer endpoints, original full-hash chunk filenames, durable catalog sidecars and pending download jobs. Do not copy a node's identity to another computer. The old flat chunk stores had no persistent verified metadata, so the safe migration is to re-share original files into the new data directory; old directories are not deleted.

- Up to 128 active peers, 256 candidates, 128 catalog files, 2,048 chunks per file, 2 GiB local chunk quota.
- Up to four sources per user job, sixteen concurrent source/replication records, bounded slices, one outstanding request per endpoint. A multiplexed file data stream avoids stream-ID exhaustion.
- Source replicas are retained; no automatic eviction. Best-effort HRW placement attempts two independently reachable peer IDs. A graceful exit attempts up to eight seconds of redistribution; it clearly reports incomplete drain and retains local chunks.

## Compatibility and limitations

The wire header remains original protocol v2, but the repaired membership uses a backward-decodable extension of the original MemberInfo payload and fresh two-way challenge/confirmation. The live node rejects legacy unchallenged joins. HEARTBEAT/LEAVE carry session marker and increasing counter. **All PCs must use this repaired version**; unmodified live nodes should not be mixed. The reliable engine retains its old public API defaults; the integrated node supplies per-session incarnations.

This is still a trusted, authorized LAN project, not production security. The original 16-bit member IDs and 32-bit compact wire file IDs are retained; collisions are rejected, not silently overwritten. There is no public-key peer identity, individual authorization or malicious-member-resistant admission. The shared key can be abused by insiders; the original per-chunk hash is a provider's assertion, not an independently authenticated hash manifest. All assembled output is verified against the complete SHA-256, but an authorized malicious publisher can advertise misleading content or poison provisional partial chunks. Group HMAC does not encrypt data; optional original file/chat cipher is needed for confidentiality. Keep original source backups. Limits bound common DoS paths, not every possible attack.

See `docs/LAN_TESTING.md`, `docs/REPAIR_NOTES.md` and `docs/TEST_RESULTS.txt`. The original coursework documents and auxiliary modules are retained for reference; the integrated runtime uses FileModule/FileCatalog/FileChunker and MembershipManager, not the alternate legacy StorageSyncHandler or standalone HeartbeatManager. The old upstream README claims refer to the original module tests, not to newly run tests.
