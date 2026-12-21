import socket, sys, time

MPTCP_INFO = 1
SOL_MPTCP = 284

def probe(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262)
        s.settimeout(6)
        t0 = time.time()
        s.connect((ip, port))
        rtt = 1000 * (time.time() - t0)
        info = None
        try:
            info = s.getsockopt(SOL_MPTCP, MPTCP_INFO, 64)
        except Exception as e:
            info = repr(e)
        print(f"{ip}:{port} MPTCP-socket connect OK in {rtt:.0f}ms; MPTCP_INFO={info.hex() if isinstance(info,(bytes,bytearray)) else info}", flush=True)
        s.close()
    except Exception as e:
        print(f"{ip}:{port} MPTCP-socket connect ERR {e!r}", flush=True)

if __name__ == "__main__":
    for hp in sys.argv[1:]:
        ip, port = hp.split(":")
        probe(ip, int(port))
