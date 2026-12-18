# Physical PCs and WSL

## Recommended same-LAN test

1. Put all laptops on the same ordinary trusted Wi-Fi/LAN. Avoid guest networks with AP/client isolation. Use the IP of the selected physical network interface, not a VPN or unrelated adapter.
2. Compile the same repaired zip on every POSIX environment. Use a unique data directory per node and identical high-entropy P2P_GROUP_KEY values.
3. Find the reachable IPv4 address with `ip -4 addr` / `ip route` in Linux, or `ipconfig` in PowerShell. Allow inbound UDP 9000 from the local subnet in the applicable host and guest firewall. Do not turn off the firewall globally.
4. Start A on 9000. On B, C, D use A_IP:9000 as the bootstrap. Verify /peers on each node shows the other N-1 nodes. Block broadcast as a test using --no-broadcast, not a requirement.
5. Share a file larger than 2 MiB, list it elsewhere, request it by its eight-hex ID, compare `sha256sum` on the original and output. Check /filestats and /stats.
6. Wait for replication, then /quit the bootstrap. B/C/D should remain directly connected; join a new peer using an existing peer instead of the original bootstrap. Abruptly kill one process and restart with the SAME data dir; its ID, stored catalog and verified chunks should survive.
7. Wrong group key: /peers should remain empty and /stats should report auth failure counts. If there are no packets at all, check firewall, actual address and UDP reachability.

## Windows constraints

This revision intentionally remains BSD/POSIX C/C++ and does not add a Winsock application port or UDP relay. Native PowerShell without WSL cannot directly run a Linux ELF POSIX executable. PowerShell can launch a WSL executable via `wsl`, but WSL networking still applies.

- Windows 11: WSL2 mirrored networking on supported Windows 11 versions can make the LAN address reachable. Check `wsl -l -v`, networking mode and Windows/Hyper-V firewall. Mirrored mode is not guaranteed on all Windows 11 installations.
- Windows 10: WSL2 normally uses a NAT/private IP distinct from the Wi-Fi IP. Correct software handling of observed UDP endpoints and fresh authenticated membership fixes the application-side mistakes, but cannot conjure inbound UDP reachability through Windows NAT. Windows `netsh interface portproxy` is TCP-only; do not use it as a UDP proxy. Either use a compatible WSL1 setup (test reachability; no claim it was tested here), a Linux machine or a bridged Linux VM. A true native Windows build or UDP relay would require an additional platform-specific change, outside the strict original POSIX-only request.

Microsoft WSL reference: https://learn.microsoft.com/windows/wsl/networking
Microsoft portproxy reference: https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-interface

No real Windows 10, Windows 11, WSL or multi-laptop Wi-Fi experiment was available in the build environment. The integration test instead uses actual POSIX UDP sockets and independent processes, including a deliberately lossy UDP relay.
