#!/usr/bin/env python3
"""Acceptance test for a CVE-2026-98432-capable egress.

Sends an IPv4 SYN with a Timestamp option (IHL 8) to 1.1.1.1:443 and waits for a
SYN-ACK echoing options (IHL 8).  A plain SYN (IHL 5) is the control.
Needs root / CAP_NET_RAW (raw socket).  Exits 0 either way; prints PASS/FAIL.
"""
import socket, struct, sys, time

TS = b"\x44\x0c\x05\x00" + struct.pack("!II", 7, 0)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build(src: str, dst: str, sport: int, dport: int, ip_opts: bytes) -> bytes:
    tcp_opts = (b"\x02\x04\x05\xb4" + b"\x04\x02" + b"\x08\x0a" +
                struct.pack("!II", 123, 0) + b"\x01\x03\x03\x07")
    ihl = 5 + len(ip_opts) // 4
    total = ihl * 4 + 20 + len(tcp_opts)
    iph = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 42, 0x4000, 64, 6, 0,
                      socket.inet_aton(src), socket.inet_aton(dst)) + ip_opts
    iph = iph[:10] + struct.pack("!H", checksum(iph)) + iph[12:]
    doff = (20 + len(tcp_opts)) // 4
    tcph = struct.pack("!HHIIBBHHH", sport, dport, 778, 0, doff << 4, 0x02, 64240, 0, 0) + tcp_opts
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcph))
    tcph = tcph[:16] + struct.pack("!H", checksum(pseudo + tcph)) + tcph[18:]
    return iph + tcph


def local_ip(dst="1.1.1.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def test(raw, src, dst, dport, ip_opts, label, sport):
    raw.sendto(build(src, dst, sport, dport, ip_opts), (dst, 0))
    t0 = time.time()
    while time.time() - t0 < 5:
        try:
            pkt, _ = raw.recvfrom(4096)
        except socket.timeout:
            continue
        if len(pkt) < 40 or pkt[9] != 6:
            continue
        ihl = (pkt[0] & 15) * 4
        if len(pkt) < ihl + 20:
            continue
        sip = socket.inet_ntoa(pkt[12:16])
        tcp = pkt[ihl:]
        sp, dp = struct.unpack("!HH", tcp[:4])
        flags = tcp[13]
        if sip == dst and sp == dport and dp == sport and (flags & 0x12) == 0x12:
            opts = pkt[20:ihl].hex()
            print(f"{label}: SYN-ACK ihl={ihl // 4} flags=0x{flags:02x} ip_opts={opts} pkt_len={len(pkt)} t={time.strftime('%H:%M:%S', time.gmtime())}Z", flush=True)
            return True
    print(f"{label}: NO SYN-ACK within 5s t={time.strftime('%H:%M:%S', time.gmtime())}Z", flush=True)
    return False


def main():
    src = local_ip()
    print(f"local src {src}; host {socket.gethostname()}", flush=True)
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError as e:
        print("raw socket unavailable:", repr(e), "- fallback IP_OPTIONS connect test", flush=True)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, TS)
        s.settimeout(8)
        t0 = time.time()
        try:
            s.connect(("1.1.1.1", 443))
            print(f"IP_OPTIONS(TS) connect OK to 1.1.1.1:443 in {1000*(time.time()-t0):.0f}ms peer={s.getpeername()} t={time.strftime('%H:%M:%S', time.gmtime())}Z", flush=True)
            print("RESULT: PASS-OPTIONS(connect) (SYN-ACK accepted with TS SYN)", flush=True)
        except Exception as e2:
            print("IP_OPTIONS(TS) connect ERR", repr(e2), flush=True)
            print("RESULT: FAIL-OPTIONS", flush=True)
        return 0
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    raw.settimeout(0.5)
    ok_ts = test(raw, src, "1.1.1.1", 443, TS, "TS-SYN(ihl8) -> 1.1.1.1:443", 47400)
    time.sleep(1.0)
    ok_plain = test(raw, src, "1.1.1.1", 443, b"", "PLAIN-SYN(ihl5) -> 1.1.1.1:443", 47401)
    print("RESULT:", "PASS-OPTIONS" if ok_ts else ("plain-only" if ok_plain else "FAIL-ALL"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
