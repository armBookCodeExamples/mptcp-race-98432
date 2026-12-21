# mptcp-race

IPv4-option (TS-SYN) egress acceptance test + CVE-2026-98432 race against a live
MPTCP CometBFT p2p listener. Runs on Codeberg hosted Forgejo Actions runners.

- `scripts/accept.py` — TS-SYN (IHL 8) to 1.1.1.1:443, expects a SYN-ACK with IP options.
- `scripts/mptcp_connect_probe.py` — MPTCP socket probe.
- `alucard_poc.py` — CVE-2026-98432 PoC (race).
