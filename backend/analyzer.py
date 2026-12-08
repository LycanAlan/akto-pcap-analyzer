"""Turn a pcap/pcapng capture into HTTP transactions, URL frequencies, encrypted hosts and DNS names.

analyze(fileobj, name) -> JSON-serialisable dict. Pipeline is described in DESIGN.md section 5.
CLI: python -m backend.analyzer capture.pcap
"""
import base64
import bisect
import json
import re
import socket
import struct
import sys
import zlib
from collections import Counter
from urllib.parse import urlsplit

import dpkt

MAX_BODY = 64 * 1024  # bytes of each body sent back to the client
MAX_DECODED = 1024 * 1024  # zip-bomb guard for gzip/deflate bodies
METHODS = tuple(f"{m} ".encode() for m in "GET POST PUT DELETE HEAD OPTIONS PATCH CONNECT TRACE".split())
TEXTY = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")
ID_SEGMENT = re.compile(r"\d+|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}")


# ---------------------------------------------------------------- packet layers

def _reader(f):
    magic = f.read(4)
    f.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return dpkt.pcapng.Reader(f), "pcapng"
    return dpkt.pcap.Reader(f), "pcap"


def _raw_ip(buf):
    return (dpkt.ip6.IP6 if buf[0] >> 4 == 6 else dpkt.ip.IP)(buf)


def _wifi(buf):
    """802.11 data frame -> IP, via the LLC/SNAP header that follows the variable-length 802.11 header."""
    # ponytail: signature scan instead of decoding 802.11 frame control; enough for data frames
    i = buf.find(b"\xaa\xaa\x03\x00\x00\x00", 24, 48)
    if i < 0 or buf[i + 6:i + 8] not in (b"\x08\x00", b"\x86\xdd"):
        return None
    return _raw_ip(buf[i + 8:])


def _ethernet(buf):
    ip = dpkt.ethernet.Ethernet(buf).data  # also unwraps 802.1Q VLAN tags
    # Windows pktmon writes Wi-Fi driver frames as raw 802.11 under the Ethernet link type
    return _wifi(buf) if isinstance(ip, bytes) else ip


def _link_decoder(dlt):
    if dlt == dpkt.pcap.DLT_EN10MB:
        return _ethernet
    if dlt == 105:  # IEEE 802.11
        return _wifi
    if dlt in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
        return lambda b: dpkt.loopback.Loopback(b).data
    if dlt == dpkt.pcap.DLT_LINUX_SLL:
        return lambda b: dpkt.sll.SLL(b).data
    if dlt in (12, 14, 101, 228, 229):  # the raw-IP link types
        return _raw_ip
    raise ValueError(f"unsupported link type {dlt}")


def _addr(raw):
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def _ep(endpoint):
    ip, port = endpoint
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# ---------------------------------------------------------------- TCP reassembly

def _add_tcp(conns, ts, src, dst, tcp):
    a, b = (src, tcp.sport), (dst, tcp.dport)
    syn_only = tcp.flags & dpkt.tcp.TH_SYN and not tcp.flags & dpkt.tcp.TH_ACK
    lst = conns.setdefault((a, b) if a < b else (b, a), [])
    # a fresh SYN on a 4-tuple that already carried data is a new connection (port reuse)
    if not lst or (syn_only and any(h["segs"] for h in lst[-1]["halves"].values())):
        lst.append({"halves": {}, "client": None})
    conn = lst[-1]
    half = conn["halves"].setdefault(a, {"segs": [], "isn": None})
    if tcp.flags & dpkt.tcp.TH_SYN:
        half["isn"] = tcp.seq
        if syn_only:
            conn["client"] = a
    if tcp.data:
        half["segs"].append((tcp.seq, ts, bytes(tcp.data)))


def _stitch(half):
    """One direction's byte stream -> (data, segment offsets, segment timestamps, hit_gap)."""
    segs = half["segs"]
    if not segs:
        return b"", [], [], False
    base = half["isn"] + 1 if half["isn"] is not None else segs[0][0]
    # signed 32-bit distance from base: sorts correctly across wrap-around and reordering
    items = sorted((((s - base + 2**31) & 0xFFFFFFFF) - 2**31, ts, d) for s, ts, d in segs)
    out, offs, tss = bytearray(), [], []
    pos = items[0][0]
    for rel, ts, data in items:
        if rel > pos:
            return bytes(out), offs, tss, True  # lost segment: bytes after it can't be trusted
        if rel + len(data) <= pos:
            continue  # retransmission or duplicate copy
        offs.append(len(out))
        tss.append(ts)
        out += data[pos - rel:]
        pos = rel + len(data)
    return bytes(out), offs, tss, False


def _ts_at(stream, offset):
    _, offs, tss, _ = stream
    return tss[max(bisect.bisect_right(offs, offset) - 1, 0)]


# ---------------------------------------------------------------- HTTP/1.x

def _hget(headers, name):
    return next((v for k, v in headers if k.lower() == name), None)


def _head(buf, pos):
    end = buf.find(b"\r\n\r\n", pos)
    if end < 0:
        return None
    lines = buf[pos:end].decode("latin-1").split("\r\n")
    headers = [[k.strip(), v.strip()] for k, sep, v in (ln.partition(":") for ln in lines[1:]) if sep]
    return lines[0], headers, end + 4


def _body(buf, pos, headers, until_close):
    """Read one message body starting at pos -> (raw_body, next_pos, complete)."""
    if "chunked" in (_hget(headers, "transfer-encoding") or "").lower():
        out = bytearray()
        while True:
            nl = buf.find(b"\r\n", pos)
            try:
                size = int(buf[pos:nl].split(b";")[0], 16) if nl >= 0 else None
            except ValueError:
                size = None
            if size is None:
                return bytes(out), len(buf), False
            pos = nl + 2
            if size == 0:  # last chunk, then optional trailers and a blank line
                end = buf.find(b"\r\n\r\n", pos - 2)
                return bytes(out), (len(buf) if end < 0 else end + 4), True
            out += buf[pos:pos + size]
            if pos + size + 2 > len(buf):
                return bytes(out), len(buf), False
            pos += size + 2
    length = (_hget(headers, "content-length") or "").strip()
    if length.isdigit():
        body = buf[pos:pos + int(length)]
        return body, pos + len(body), len(body) == int(length)
    if until_close:  # response with no length: body runs to connection close
        return buf[pos:], len(buf), True
    return b"", pos, True


def _parse_requests(buf):
    msgs, pos = [], 0
    while buf.startswith(METHODS, pos) and (head := _head(buf, pos)):
        start, headers, bpos = head
        method, target, version = (start.split(" ", 2) + ["", ""])[:3]
        body, end, complete = _body(buf, bpos, headers, until_close=False)
        msgs.append({"offset": pos, "method": method, "target": target, "version": version,
                     "headers": headers, "raw": body, "complete": complete})
        pos = end
        if method == "CONNECT":
            break  # a tunnel follows, not HTTP
    return msgs


def _parse_responses(buf, methods):
    msgs, pos = [], 0
    while buf.startswith(b"HTTP/", pos) and (head := _head(buf, pos)):
        start, headers, bpos = head
        version, status, reason = (start.split(" ", 2) + ["", ""])[:3]
        status = int(status) if status.isdigit() else 0
        if 100 <= status < 200 and status != 101:
            pos = bpos  # interim response (100 Continue); the real one follows
            continue
        method = methods[len(msgs)] if len(msgs) < len(methods) else "GET"
        tunnel = status == 101 or (method == "CONNECT" and 200 <= status < 300)
        if method == "HEAD" or status in (204, 304) or tunnel:
            body, end, complete = b"", bpos, True
        else:
            body, end, complete = _body(buf, bpos, headers, until_close=True)
        msgs.append({"offset": pos, "status": status, "reason": reason, "version": version,
                     "headers": headers, "raw": body, "complete": complete})
        pos = end
        if tunnel:
            break
    return msgs


def _body_view(raw, headers, complete):
    if not raw:
        return None
    enc = (_hget(headers, "content-encoding") or "").strip().lower()
    ctype = (_hget(headers, "content-type") or "").split(";")[0].strip().lower()
    data, note = raw, None
    if enc in ("gzip", "x-gzip", "deflate"):
        try:  # wbits 47 = auto-detect gzip or zlib header; partial input yields partial output
            data = zlib.decompressobj(47).decompress(raw, MAX_DECODED)
        except zlib.error:
            try:
                data = zlib.decompressobj(-15).decompress(raw, MAX_DECODED)  # raw deflate
            except zlib.error:
                note = f"could not decode {enc}, shown as received"
    elif enc and enc != "identity":
        note = f"{enc}-encoded, shown as received"
    shown = data[:MAX_BODY]
    view = {"size": len(raw), "decoded_size": len(data), "content_type": ctype, "encoding": enc or None,
            "complete": complete, "truncated": len(data) > MAX_BODY, "note": note}
    is_text = not note and any(t in ctype for t in TEXTY)
    if not is_text and not note:
        try:
            shown.decode("utf-8")
            is_text = True
        except UnicodeDecodeError:
            pass
    if ctype.startswith("image/") and "svg" not in ctype and not note and not view["truncated"]:
        view["image_base64"] = base64.b64encode(shown).decode()
    elif is_text:
        text = shown.decode("utf-8", "replace")
        if "json" in ctype and not view["truncated"]:
            try:
                text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
            except ValueError:
                pass
        view["text"] = text
    else:
        view["hex"] = shown[:256].hex(" ")
    return view


def _template(path):
    return "/".join("{id}" if ID_SEGMENT.fullmatch(seg) else seg for seg in path.split("/")) or "/"


def _http_transactions(conn, client, server, streams):
    cstream, sstream = streams.get(client), streams.get(server)
    reqs = _parse_requests(cstream[0])
    resps = _parse_responses(sstream[0], [r["method"] for r in reqs]) if sstream else []
    out = []
    for i, req in enumerate(reqs):
        target, host = req["target"], _hget(req["headers"], "host") or _ep(server)
        if target.startswith(("http://", "https://")):
            url = target  # absolute-form, sent to a proxy
        elif req["method"] == "CONNECT":
            url = f"https://{target}"
        else:
            url = f"http://{host}{target}"
        parts = urlsplit(url)
        resp = resps[i] if i < len(resps) else None
        req_ts = _ts_at(cstream, req["offset"])
        tx = {
            "ts": req_ts, "client": _ep(client), "server": _ep(server),
            "method": req["method"], "url": url, "host": parts.netloc,
            "path": parts.path or "/", "template": _template(parts.path or "/"),
            "request": {"method": req["method"], "target": target, "version": req["version"],
                        "headers": req["headers"], "body": _body_view(req["raw"], req["headers"], req["complete"])},
            "response": None, "duration_ms": None,
        }
        if resp:
            resp_ts = _ts_at(sstream, resp["offset"])
            tx["duration_ms"] = round((resp_ts - req_ts) * 1000, 2)
            tx["response"] = {"status": resp["status"], "reason": resp["reason"], "version": resp["version"],
                              "headers": resp["headers"], "body": _body_view(resp["raw"], resp["headers"], resp["complete"])}
        out.append(tx)
    return out


# ---------------------------------------------------------------- TLS SNI

def _sni(data):
    """Server name from a TLS ClientHello at the start of a client stream (may span records/segments)."""
    hs, i = bytearray(), 0
    while i + 5 <= len(data) and data[i] == 22:  # handshake records
        n = int.from_bytes(data[i + 3:i + 5], "big")
        hs += data[i + 5:i + 5 + n]
        i += 5 + n
    if len(hs) < 4 or hs[0] != 1:  # 1 = ClientHello
        return None
    try:
        p = 4 + 2 + 32  # handshake header, version, random
        p += 1 + hs[p]  # session id
        p += 2 + int.from_bytes(hs[p:p + 2], "big")  # cipher suites
        p += 1 + hs[p]  # compression methods
        end = p + 2 + int.from_bytes(hs[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(hs)):
            etype, elen = int.from_bytes(hs[p:p + 2], "big"), int.from_bytes(hs[p + 2:p + 4], "big")
            p += 4
            if etype == 0:  # server_name: list len(2), name type(1), name len(2), name
                n = int.from_bytes(hs[p + 3:p + 5], "big")
                return hs[p + 5:p + 5 + n].decode("ascii", "replace") or None
            p += elen
    except IndexError:
        pass
    return None


# ---------------------------------------------------------------- UDP: DNS, QUIC

def _dns_name(buf, p, depth=0):
    labels = []
    while True:
        n = buf[p]
        if n & 0xC0 == 0xC0:  # compression pointer to an earlier name
            if depth > 8:
                raise ValueError("DNS name pointer loop")
            labels.append(_dns_name(buf, (n & 0x3F) << 8 | buf[p + 1], depth + 1)[0])
            return ".".join(labels), p + 2
        p += 1
        if n == 0:
            return ".".join(labels), p
        labels.append(buf[p:p + n].decode("ascii", "replace"))
        p += n


def _dns(buf):
    """DNS message -> (id, is_response, question names, A/AAAA answer IPs). Other record types are skipped
    (dpkt.dns rejects whole responses that carry e.g. the HTTPS records browsers ask for)."""
    qid, flags, qdcount, ancount = struct.unpack("!HHHH", buf[:8])
    p, names, ips = 12, [], []
    for _ in range(qdcount):
        name, p = _dns_name(buf, p)
        names.append(name)
        p += 4  # qtype, qclass
    for _ in range(ancount):
        _, p = _dns_name(buf, p)
        rtype, _, _, rdlen = struct.unpack("!HHIH", buf[p:p + 10])
        p += 10
        if (rtype, rdlen) in ((1, 4), (28, 16)):
            ips.append(_addr(buf[p:p + rdlen]))
        p += rdlen
    return qid, bool(flags & 0x8000), names, ips


def _add_udp(src, dst, udp, dns_seen, ip_names, quic_flows):
    if 53 in (udp.sport, udp.dport):
        qid, is_response, names, ips = _dns(bytes(udp.data))
        if not is_response:
            for name in names:  # keyed by query id so retransmits/duplicate copies count once
                dns_seen.add((src, udp.sport, qid, name))
        elif names:
            for ip in ips:
                ip_names[ip] = names[0]
    elif 443 in (udp.sport, udp.dport):
        a, b = (src, udp.sport), (dst, udp.dport)
        quic_flows.add((a, b) if udp.dport == 443 else (b, a))


# ---------------------------------------------------------------- aggregation

def _group(txs, fields):
    groups = {}
    for t in txs:
        g = groups.setdefault(tuple(t[f] for f in fields),
                              {**{f: t[f] for f in fields}, "count": 0, "statuses": Counter(), "tx": []})
        g["count"] += 1
        g["tx"].append(t["id"])
        g["statuses"][str(t["response"]["status"]) if t["response"] else "no response"] += 1
    return sorted(groups.values(), key=lambda g: (-g["count"], g.get("url") or g.get("path")))


def analyze(f, name="capture"):
    try:
        reader, fmt = _reader(f)
        dlt = reader.datalink()
    except (ValueError, dpkt.Error, IndexError) as e:
        raise ValueError(f"not a pcap/pcapng file ({e})") from None
    decode = _link_decoder(dlt)

    conns, dns_seen, ip_names, quic_flows = {}, set(), {}, set()
    stats, first_ts, last_ts = Counter(), None, None
    try:
        for ts, buf in reader:
            stats["packets"] += 1
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            try:
                ip = decode(buf)
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue
                src, dst, l4 = _addr(ip.src), _addr(ip.dst), ip.data
                if isinstance(l4, dpkt.tcp.TCP):
                    _add_tcp(conns, ts, src, dst, l4)
                elif isinstance(l4, dpkt.udp.UDP):
                    _add_udp(src, dst, l4, dns_seen, ip_names, quic_flows)
                elif isinstance(l4, bytes) and isinstance(ip, dpkt.ip.IP) and ip.off & (dpkt.ip.IP_MF | dpkt.ip.IP_OFFMASK):
                    stats["fragments"] += 1
            except Exception:  # one malformed/truncated packet must never fail the whole file
                stats["undecodable"] += 1
    except (dpkt.Error, ValueError, EOFError):  # file cut off mid-packet: keep what we have
        stats["truncated_file"] = 1

    txs, encrypted, gaps, tcp_count = [], Counter(), 0, 0
    for key, lst in conns.items():
        for conn in lst:
            tcp_count += 1
            streams = {ep: _stitch(h) for ep, h in conn["halves"].items()}
            gaps += sum(s[3] for s in streams.values())
            # client = SYN sender, else whoever speaks first in HTTP or TLS (capture began mid-connection)
            client = conn["client"] or next((ep for ep, s in streams.items() if s[0].startswith(METHODS)), None) \
                or next((ep for ep, s in streams.items() if s[0][:1] == b"\x16"), None)
            if client not in streams:
                continue
            server = key[1] if key[0] == client else key[0]
            data = streams[client][0]
            if data.startswith(METHODS):
                txs += _http_transactions(conn, client, server, streams)
            elif data[:1] == b"\x16":
                encrypted[(_sni(data) or ip_names.get(server[0]) or server[0], "TLS", server[1])] += 1
    for _, (ip, port) in quic_flows:
        encrypted[(ip_names.get(ip, ip), "QUIC", port)] += 1

    txs.sort(key=lambda t: t["ts"])
    for i, t in enumerate(txs):
        t["id"] = i
    urls = _group(txs, ("method", "url"))
    endpoints = _group(txs, ("method", "host", "template"))
    dns = Counter(n for *_, n in dns_seen)

    warnings = []
    if stats["undecodable"]:
        warnings.append(f"{stats['undecodable']} packets could not be decoded and were skipped")
    if stats["fragments"]:
        warnings.append(f"{stats['fragments']} IP fragments were not reassembled")
    if gaps:
        warnings.append(f"{gaps} TCP stream directions have missing segments; parsing stopped at the gap")
    if stats["truncated_file"]:
        warnings.append("the capture file ends mid-packet; analysed everything before that point")
    if not txs and encrypted:
        warnings.append("no plaintext HTTP found: HTTPS bodies are encrypted, see Encrypted hosts for what was contacted")

    return {
        "summary": {
            "file": name, "format": fmt, "link_type": dlt, "packets": stats["packets"],
            "start": first_ts, "end": last_ts,
            "duration_s": round(last_ts - first_ts, 3) if first_ts is not None else 0,
            "tcp_connections": tcp_count, "http_requests": len(txs),
            "http_responses": sum(1 for t in txs if t["response"]),
            "unique_urls": len(urls), "endpoints": len(endpoints),
            "encrypted_hosts": len(encrypted), "dns_names": len(dns),
        },
        "urls": urls,
        "endpoints": endpoints,
        "transactions": txs,
        "encrypted_hosts": [{"host": h, "protocol": p, "port": port, "connections": n}
                            for (h, p, port), n in encrypted.most_common()],
        "dns": [{"name": n, "count": c} for n, c in dns.most_common()],
        "warnings": warnings,
    }


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as fh:
        result = analyze(fh, sys.argv[1])
    print(json.dumps(result["summary"], indent=2))
    print(f"\n{'hits':>5}  {'status':<14} url")
    for u in result["urls"]:
        print(f"{u['count']:>5}  {','.join(u['statuses']):<14} {u['method']} {u['url']}")
    for h in result["encrypted_hosts"]:
        print(f"{h['connections']:>5}  {h['protocol']:<14} {h['host']}:{h['port']}")
    for w in result["warnings"]:
        print("warning:", w)
