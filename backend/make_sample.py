"""Write samples/sample.pcap: synthetic traffic packed with the cases a pcap HTTP parser gets wrong.

python -m backend.make_sample   (also used by test_analyzer.py)
"""
import gzip
import json
import socket
from pathlib import Path

import dpkt

OUT = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"
CLIENT = "192.168.1.20"
PNG_1PX = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                        "1f15c4890000000d49444154789c6360f8cfc0f01f0005000201e5273bd50000000049454e44ae426082")


class Capture:
    def __init__(self, f):
        self.w = dpkt.pcap.Writer(f, linktype=dpkt.pcap.DLT_EN10MB)
        self.t = 1796716800.0  # 2026-12-08 08:00 UTC
        self.wifi = False  # True: raw 802.11 frames under the Ethernet link type, as Windows pktmon writes them

    def packet(self, src, dst, l4, proto):
        self.t += 0.003
        ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4, ttl=64)
        ip.len = 20 + len(bytes(l4))
        if self.wifi:  # 26-byte QoS-data 802.11 header, LLC/SNAP, IPv4
            frame = b"\x88\x01" + bytes(24) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + bytes(ip)
        else:
            frame = bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
        self.w.writepkt(frame, ts=self.t)

    def udp(self, src, sport, dst, dport, data):
        self.packet(src, dst, dpkt.udp.UDP(sport=sport, dport=dport, data=data, ulen=8 + len(data)), dpkt.ip.IP_PROTO_UDP)

    def dns(self, qid, name, ip, sport):
        q = dpkt.dns.DNS(id=qid, qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A)])
        query = bytes(q)
        self.udp(CLIENT, sport, "1.1.1.1", 53, query)
        self.udp(CLIENT, sport, "1.1.1.1", 53, query)  # duplicate copy: must count once
        r = dpkt.dns.DNS(id=qid, qr=dpkt.dns.DNS_R, qd=q.qd,
                         an=[dpkt.dns.DNS.RR(name=name, type=dpkt.dns.DNS_A, ttl=60, ip=socket.inet_aton(ip))])
        # plus an HTTPS (type 65) record, as browsers' resolvers return; dpkt.dns rejects the whole message
        rdata = b"\x00\x01\x00\x00\x01\x00\x03\x02h2"
        https_rr = b"\xc0\x0c" + (65).to_bytes(2, "big") + b"\x00\x01" + (60).to_bytes(4, "big") \
            + len(rdata).to_bytes(2, "big") + rdata
        raw = bytes(r)
        self.udp("1.1.1.1", 53, CLIENT, sport, raw[:6] + (2).to_bytes(2, "big") + raw[8:] + https_rr)


class Conn:
    """A TCP connection; send() emits segments with correct seq/ack numbers."""

    def __init__(self, cap, sport, server, dport, isn_c=1000, isn_s=90000, handshake=True):
        self.cap, self.c, self.s = cap, (CLIENT, sport), (server, dport)
        self.seq = {self.c: isn_c, self.s: isn_s}
        if handshake:
            self._seg(self.c, b"", dpkt.tcp.TH_SYN)
            self._seg(self.s, b"", dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
            self._seg(self.c, b"", dpkt.tcp.TH_ACK)

    def _seg(self, frm, data, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, seq=None):
        to = self.s if frm == self.c else self.c
        tcp = dpkt.tcp.TCP(sport=frm[1], dport=to[1], seq=(self.seq[frm] if seq is None else seq) & 0xFFFFFFFF,
                           ack=self.seq[to] & 0xFFFFFFFF, flags=flags, data=data)
        self.cap.packet(frm[0], to[0], tcp, dpkt.ip.IP_PROTO_TCP)
        if seq is None:
            self.seq[frm] += len(data) + (1 if flags & dpkt.tcp.TH_SYN else 0)

    def send(self, frm, data, mss=1400):
        frm = self.c if frm == "c" else self.s
        for i in range(0, len(data), mss):
            self._seg(frm, data[i:i + mss])

    def send_out_of_order(self, data, cut):
        """Client sends data in two segments, second arrives first, then the first is retransmitted."""
        start = self.seq[self.c]
        self._seg(self.c, data[cut:], seq=start + cut)
        self._seg(self.c, data[:cut], seq=start)
        self._seg(self.c, data[:cut], seq=start)  # retransmission
        self.seq[self.c] = start + len(data)


def req(method, path, host, headers=(), body=b""):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "User-Agent: curl/8.9.1", "Accept: */*", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def resp(status, reason, body=b"", ctype="text/html", headers=(), length=True):
    lines = [f"HTTP/1.1 {status} {reason}", "Server: nginx", f"Content-Type: {ctype}", *headers]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def chunked(data, size):
    return b"".join(b"%x\r\n%s\r\n" % (len(data[i:i + size]), data[i:i + size])
                    for i in range(0, len(data), size)) + b"0\r\n\r\n"


def client_hello(sni):
    name = sni.encode()
    ext_sni = (0).to_bytes(2, "big") + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big") \
        + b"\x00" + len(name).to_bytes(2, "big") + name
    ext_pad = (21).to_bytes(2, "big") + (1600).to_bytes(2, "big") + bytes(1600)  # big hello, like post-quantum key shares
    exts = ext_pad + ext_sni
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


HTML = b"<!doctype html><html><head><title>Example Domain</title></head><body><h1>Example Domain</h1></body></html>"


def write(path=OUT):
    path.parent.mkdir(exist_ok=True)
    with open(path, "wb") as f:
        cap = Capture(f)
        cap.dns(0x1a2b, "example.com", "93.184.215.14", 53001)
        cap.dns(0x3c4d, "httpbin.org", "54.204.25.1", 53002)
        cap.dns(0x5e6f, "github.com", "140.82.112.3", 53003)
        cap.dns(0x7a8b, "www.google.com", "142.250.183.4", 53004)

        # 1. keep-alive + pipelining: two requests in one segment, responses back to back
        a = Conn(cap, 50001, "93.184.215.14", 80)
        a.send("c", req("GET", "/", "example.com") + req("GET", "/users/42", "example.com"))
        a.send("s", resp(200, "OK", HTML) + resp(200, "OK", b'{"id":42,"name":"Ash"}', "application/json"))
        a.send("c", req("GET", "/users/43", "example.com"))
        a.send("s", resp(200, "OK", b'{"id":43,"name":"Misty"}', "application/json"))

        # 2. JSON POST with Expect: 100-continue; request arrives out of order + retransmitted
        b = Conn(cap, 50002, "54.204.25.1", 80)
        payload = json.dumps({"pokemon": "pikachu", "level": 25}).encode()
        b.send_out_of_order(req("POST", "/post", "httpbin.org", ["Content-Type: application/json",
                                                                 "Expect: 100-continue"], payload), cut=60)
        b.send("s", b"HTTP/1.1 100 Continue\r\n\r\n" + resp(200, "OK", json.dumps(
            {"json": {"pokemon": "pikachu", "level": 25}, "url": "http://httpbin.org/post"}).encode(), "application/json"))

        # 3. chunked + gzip response, split into many small segments
        c = Conn(cap, 50003, "54.204.25.1", 80)
        c.send("c", req("GET", "/gzip", "httpbin.org", ["Accept-Encoding: gzip"]))
        gz = gzip.compress(json.dumps({"gzipped": True, "method": "GET"}).encode())
        c.send("s", resp(200, "OK", chunked(gz, 16), "application/json",
                         ["Content-Encoding: gzip", "Transfer-Encoding: chunked"], length=False), mss=40)

        # 4. HEAD (no body despite Content-Length) then a 404 on the same connection
        d = Conn(cap, 50004, "93.184.215.14", 80)
        d.send("c", req("HEAD", "/", "example.com"))
        d.send("s", (f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(HTML)}\r\n\r\n").encode())
        d.send("c", req("GET", "/missing", "example.com"))
        d.send("s", resp(404, "Not Found", b"not found", "text/plain"))

        # 5. non-standard port + sequence numbers that wrap past 2^32 mid-stream
        e = Conn(cap, 50005, "127.0.0.1", 8080, isn_c=0xFFFFFFF0, isn_s=0xFFFFFF00)
        e.send("c", req("GET", "/api/v1/items?page=2", "localhost:8080", ["Authorization: Bearer demo-token"]))
        e.send("s", resp(200, "OK", json.dumps({"items": [{"id": i} for i in range(3)], "page": 2}).encode(),
                         "application/json"), mss=50)

        # 6. binary body: image
        g = Conn(cap, 50006, "93.184.215.14", 80)
        g.send("c", req("GET", "/logo.png", "example.com"))
        g.send("s", resp(200, "OK", PNG_1PX, "image/png"))

        # 7. HTTPS: ClientHello bigger than one segment; SNI is only readable after reassembly
        h = Conn(cap, 50007, "140.82.112.3", 443)
        h.send("c", client_hello("github.com"))
        h.send("s", b"\x16\x03\x03\x00\x02\x02\x00")  # stand-in ServerHello bytes

        # 8. capture starts mid-connection (no SYN) and ends before the response body does
        m = Conn(cap, 50008, "93.184.215.14", 80, handshake=False)
        m.send("c", req("GET", "/", "example.com"))
        m.send("s", resp(200, "OK", HTML)[:-40])

        # 9. Wi-Fi frames under the Ethernet link type (what Windows pktmon produces)
        cap.wifi = True
        w = Conn(cap, 50010, "34.223.124.45", 80)
        w.send("c", req("GET", "/online", "neverssl.com"))
        w.send("s", resp(200, "OK", b"<html>online</html>"))
        cap.wifi = False

        # 10. HTTP/3: QUIC over UDP 443, named through the DNS answer above
        cap.udp(CLIENT, 50009, "142.250.183.4", 443, b"\xc3\x00\x00\x00\x01" + bytes(60))
        cap.udp("142.250.183.4", 443, CLIENT, 50009, b"\xc3\x00\x00\x00\x01" + bytes(40))
    return path


if __name__ == "__main__":
    print("wrote", write())
