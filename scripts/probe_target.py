#!/usr/bin/env python3
import socket, struct, sys, time
TS = b"\x44\x0c\x05\x00" + struct.pack("!II", 7, 0)

def checksum(data):
    if len(data) % 2: data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return (~s) & 0xFFFF

def build(src, dst, sport, dport, ip_opts):
    tcp_opts = (b"\x02\x04\x05\xb4" + b"\x04\x02" + b"\x08\x0a" + struct.pack("!II", 123, 0) + b"\x01\x03\x03\x07")
    ihl = 5 + len(ip_opts) // 4; total = ihl * 4 + 20 + len(tcp_opts)
    iph = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 42, 0x4000, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst)) + ip_opts
    iph = iph[:10] + struct.pack("!H", checksum(iph)) + iph[12:]
    doff = (20 + len(tcp_opts)) // 4
    tcph = struct.pack("!HHIIBBHHH", sport, dport, 778, 0, doff << 4, 0x02, 64240, 0, 0) + tcp_opts
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcph))
    tcph = tcph[:16] + struct.pack("!H", checksum(pseudo + tcph)) + tcph[18:]
    return iph + tcph

def local_ip(dst):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 80)); return s.getsockname()[0]
    finally:
        s.close()

def main():
    host, port = sys.argv[1].split(":"); port = int(port)
    src = local_ip(host)
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1); raw.settimeout(0.5)
    raw.sendto(build(src, host, 47410, port, TS), (host, 0))
    t0 = time.time(); got = None
    while time.time() - t0 < 4:
        try: pkt, _ = raw.recvfrom(4096)
        except socket.timeout: continue
        if len(pkt) < 40 or pkt[9] != 6: continue
        ihl = (pkt[0] & 15) * 4
        tcp = pkt[ihl:]; sp, dp = struct.unpack("!HH", tcp[:4]); flags = tcp[13]
        if socket.inet_ntoa(pkt[12:16]) == host and sp == port and dp == 47410 and (flags & 0x12) == 0x12:
            got = (ihl, pkt[20:ihl].hex()); break
    if got is None:
        print("PROBE target SYNACK: none (TS-SYN got no reply)"); return
    ihl, opts = got
    print(f"PROBE target SYNACK ihl={ihl // 4} ip_opts={opts}")
    print("PROBE RESULT:", "ECHO-OPTIONS" if ihl >= 32 else "NO-ECHO")

main()
