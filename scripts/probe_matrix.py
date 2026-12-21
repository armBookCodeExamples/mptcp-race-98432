#!/usr/bin/env python3
"""Send a TS-option SYN (ihl 8) to each target:port and report the SYN-ACK IHL.

Prints one MATRIX line per target.  ECHO-ANY means at least one host returned a
SYN-ACK that carries IP options (ihl>=8), i.e. the path BOTH passes IPv4
options forward and the host echoes them back.
"""
import socket, struct, sys, time

TS = b"\x44\x0c\x05\x00" + struct.pack("!II", 7, 0)


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build(src, dst, sport, dport, ip_opts):
    tcp_opts = (b"\x02\x04\x05\xb4" + b"\x04\x02" + b"\x08\x0a" +
                struct.pack("!II", 123, 0) + b"\x01\x03\x03\x07")
    ihl = 5 + len(ip_opts) // 4
    total = ihl * 4 + 20 + len(tcp_opts)
    iph = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 42, 0x4000,
                      64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst)) + ip_opts
    iph = iph[:10] + struct.pack("!H", checksum(iph)) + iph[12:]
    doff = (20 + len(tcp_opts)) // 4
    tcph = struct.pack("!HHIIBBHHH", sport, dport, 778, 0, doff << 4, 0x02,
                       64240, 0, 0) + tcp_opts
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcph))
    tcph = tcph[:16] + struct.pack("!H", checksum(pseudo + tcph)) + tcph[18:]
    return iph + tcph


def local_ip(dst):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def probe(raw, host, port, sport, timeout=3.0):
    src = local_ip(host)
    raw.sendto(build(src, host, sport, port, TS), (host, 0))
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            pkt, _ = raw.recvfrom(4096)
        except socket.timeout:
            continue
        if len(pkt) < 40 or pkt[9] != 6:
            continue
        ihl = (pkt[0] & 15) * 4
        if len(pkt) < ihl + 20:
            continue
        if socket.inet_ntoa(pkt[12:16]) != host:
            continue
        tcp = pkt[ihl:]
        sp, dp = struct.unpack("!HH", tcp[:4])
        flags = tcp[13]
        if sp == port and dp == sport and (flags & 0x12) == 0x12:
            return ihl, pkt[20:ihl].hex(), src
    return None, None, src


def main():
    targets = sys.argv[1:]
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    raw.settimeout(0.5)
    any_echo = 0
    for i, t in enumerate(targets):
        host, port = t.split(":")
        port = int(port)
        sport = 47500 + (i % 200)
        ihl, opts, src = probe(raw, host, port, sport)
        ts = time.strftime("%H:%M:%S", time.gmtime())
        if ihl is None:
            print(f"MATRIX {t} src={src} NONE t={ts}Z", flush=True)
        else:
            echo = ihl >= 32
            any_echo |= int(echo)
            print(f"MATRIX {t} src={src} ihl={ihl // 4} opts={opts} echo={'YES' if echo else 'no'} t={ts}Z", flush=True)
        time.sleep(0.6)
    print(f"MATRIX-ECHO-ANY={any_echo}", flush=True)


if __name__ == "__main__":
    main()
