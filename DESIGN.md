# PCAP Analyzer: requirements and system design

Akto internship take-home, option 3: "Given a pcap file, tell the URLs called, their
request/response headers/bodies and the frequency of each URL."

## 1. Assumptions (the brief says "assume the needful and mention it")

| # | Assumption | Why |
|---|------------|-----|
| A1 | Input is a classic `.pcap` (any endianness, µs or ns) or `.pcapng` file. | tcpdump writes pcap; Wireshark and Windows `pktmon` write pcapng. |
| A2 | "URLs called" means HTTP/1.x requests whose bytes are visible in the capture. | Request/response headers and bodies only exist on the wire for plaintext HTTP. |
| A3 | HTTPS traffic is encrypted, so its paths, headers and bodies cannot be recovered without the session keys. For it we report the **host** (TLS SNI) and connection count. | Honest output beats guessed output. Decryption with an `SSLKEYLOGFILE` is listed as future work (section 9). |
| A4 | HTTP/2 and HTTP/3 (QUIC) payloads are out of scope; QUIC flows are listed as encrypted hosts. | Browsers only speak h2/h3 over TLS, which A3 already covers. |
| A5 | One analysis per upload, no accounts, no persistence. | The task is "given a file, tell me X". Storage adds nothing to that. |
| A6 | Upload cap of 50 MB. | Fits the free hosting tier (512 MB RAM) with headroom; a 6-hour task does not need streaming multi-GB captures. |

## 2. Functional requirements

| ID | Requirement |
|----|-------------|
| F1 | Upload a `.pcap` / `.pcapng` through the web UI (drag-and-drop or picker) or `POST /api/analyze`. |
| F2 | List every HTTP request: time, client → server, method, full URL, status, sizes. |
| F3 | For each request show request headers + body and response headers + body. Bodies are de-chunked and decompressed (gzip/deflate); JSON is pretty-printed; images are previewed; other binary is summarised. |
| F4 | Frequency of each URL, sorted by hits, with its status-code mix. |
| F5 | Same view grouped by **API endpoint**: numeric / UUID / hex path segments collapse to `{id}`, so `/users/7` and `/users/9` count as `GET /users/{id}`. This is the API-inventory view Akto builds from traffic. |
| F6 | Encrypted traffic: hosts reached over TLS (from SNI) and QUIC, with connection counts. |
| F7 | DNS names queried, with counts. DNS answers also label encrypted flows that have no SNI. |
| F8 | Capture summary: packets, time span, TCP connections, request count, unique URLs, warnings. |
| F9 | A "Try the sample" button so a reviewer can see results without owning a pcap. |
| F10 | Download the full analysis as JSON; search/filter in the UI. |

## 3. Non-functional requirements

| Area | Target |
|------|--------|
| Correctness | TCP reassembly must survive retransmissions, duplicates, out-of-order segments, sequence wrap-around, HTTP keep-alive and pipelining, chunked bodies, `HEAD`/`204`/`304`, `100 Continue`, captures that start mid-connection or end mid-body. |
| Robustness | A malformed packet is skipped and counted, never fatal. A file that is not a capture gets HTTP 400, not 500. |
| Safety | Upload size cap (413), decompression capped at 1 MB per body (zip-bomb guard), bodies returned truncated at 64 KB, all rendering escaped (React), no file is written anywhere except the request's temp file. |
| Latency | A 10 MB capture analyses in a few seconds on a free-tier CPU. |
| Operability | Single container, health check at `/healthz`, one command to run locally. |

## 4. Architecture

```mermaid
flowchart LR
    U[Browser: React SPA] -- "POST /api/analyze (multipart)" --> A[FastAPI]
    U -- "GET /api/sample" --> A
    A -- "file object" --> P

    subgraph P[analyzer.py: pure function, file in, JSON out]
        direction LR
        R[Reader<br/>pcap / pcapng] --> L[Link layer<br/>Ethernet, VLAN, SLL,<br/>loopback, raw IP]
        L --> N[IPv4 / IPv6]
        N --> T[TCP reassembly<br/>per connection, per direction]
        N --> D[DNS parser<br/>UDP 53]
        N --> Q[QUIC flows<br/>UDP 443]
        T --> C{Classify stream}
        C -- "starts with method" --> H[HTTP/1.x parser<br/>headers, chunked,<br/>gzip, pipelining]
        C -- "TLS ClientHello" --> S[SNI extractor]
        H --> M[Pair requests ↔ responses]
        M --> G[Aggregate:<br/>URL frequency,<br/>endpoint templates]
    end

    G --> J[(JSON)]
    S --> J
    D --> J
    Q --> J
    J --> U
```

One process, one container: FastAPI serves both the API and the built SPA, so there is
one URL, no CORS, and one thing to deploy.

**Why a hand-written HTTP parser instead of tshark or dpkt.http?** `dpkt` is used for the
packet layers only. HTTP parsing is ~80 lines written here because the library parsers
throw away partial bodies on truncated captures and do not report how many bytes they
consumed in a pipelined stream. tshark would need a 100 MB system package on the host.

## 5. Processing pipeline (analyzer.py)

1. **Read.** Sniff the magic number: `0x0A0D0D0A` → pcapng reader, otherwise pcap reader
   (which rejects non-capture files with a clear error).
2. **Decode link layer** by the file's link type (Ethernet incl. 802.1Q, Linux SLL,
   BSD loopback/NULL, raw IP, 802.11). Undecodable packets are counted in `warnings`.
   Windows `pktmon` writes Wi-Fi driver frames as raw 802.11 while labelling the whole file
   Ethernet, so a frame that doesn't decode as Ethernet is retried as 802.11 + LLC/SNAP.
3. **Demultiplex.** UDP 53 → DNS (own small parser: `dpkt.dns` rejects whole responses that
   contain the HTTPS/SVCB records browsers now request). UDP 443 → QUIC flow counter. TCP → connection table keyed by
   the 4-tuple; a fresh SYN on a key that already carried data starts a new connection
   (port reuse).
4. **Reassemble each direction.** Segments are kept as `(seq, ts, payload)`. Sequence
   numbers are made relative with signed 32-bit arithmetic, so wrap-around and
   out-of-order arrival sort correctly. Stitching skips bytes already covered (retransmits,
   duplicate copies of a packet) and stops at a gap (lost packet), recording a warning.
   Each byte offset keeps the timestamp of the segment that carried it, so every HTTP
   message gets the time of its first byte.
5. **Classify by content, not port.** A stream starting with an HTTP method is a request
   stream; `HTTP/` is a response stream; a TLS handshake record is parsed for SNI. HTTP on
   port 8080 or 3000 is found the same way as on 80.
6. **Parse HTTP/1.x.** Loop: find `\r\n\r\n`, split start line and headers (order and
   duplicates kept), read the body by `Transfer-Encoding: chunked` → `Content-Length` →
   read-until-close (responses only). Responses to `HEAD`, and `1xx/204/304`, have no body.
   `100 Continue` is skipped. `101 Switching Protocols` and `CONNECT` end HTTP parsing on
   that stream.
7. **Pair** request *i* with response *i* on the same connection (HTTP/1.1 is FIFO).
8. **Decode bodies.** gzip/deflate via `zlib` with a 1 MB output cap. UTF-8 → text,
   JSON → pretty text, `image/*` → base64 preview, anything else → size + hex preview.
9. **Aggregate.** Exact URL frequency `(method, url)` and endpoint frequency
   `(method, host, templated path)`, each with status counts and the ids of its
   transactions.

## 6. API

| Method | Path | Response |
|--------|------|----------|
| `POST` | `/api/analyze` | multipart field `file`. 200 → analysis JSON. 400 not a capture. 413 too large. |
| `GET` | `/api/sample` | Analysis of the bundled sample capture. |
| `GET` | `/healthz` | `{"ok": true}` |
| `GET` | `/` | The React app. |

Analysis JSON (abridged):

```json
{
  "summary": {"file": "x.pcapng", "format": "pcapng", "packets": 5120, "duration_s": 41.2,
              "tcp_connections": 63, "http_requests": 37, "unique_urls": 21, "endpoints": 14,
              "encrypted_hosts": 18, "dns_names": 25},
  "urls":      [{"method": "GET", "url": "http://httpbin.org/get?a=1", "count": 3,
                 "statuses": {"200": 3}, "tx": [0, 4, 9]}],
  "endpoints": [{"method": "GET", "host": "api.example.com", "path": "/users/{id}", "count": 5, ...}],
  "transactions": [{"id": 0, "ts": 1733650000.12, "client": "10.0.0.2:51544", "server": "93.184.215.14:80",
                    "request":  {"method": "GET", "url": "...", "version": "HTTP/1.1", "headers": [["Host", "..."]], "body": {...}},
                    "response": {"status": 200, "reason": "OK", "headers": [...], "body": {...}}}],
  "encrypted_hosts": [{"host": "github.com", "protocol": "TLS", "connections": 4}],
  "dns": [{"name": "github.com", "count": 2}],
  "warnings": ["3 packets could not be decoded"]
}
```

## 7. UI

Single page: upload zone and "Try the sample" button; summary cards; tabs for
**URLs** (frequency bars, group by exact URL or endpoint, search), **Requests**
(chronological), **Encrypted hosts**, **DNS**. Clicking a row opens a side panel with
request and response headers and bodies. "Download JSON" exports the analysis.

## 8. Testing

`backend/make_sample.py` writes a synthetic capture that deliberately contains the hard
cases: a request split across segments, an out-of-order segment, a retransmission, two
pipelined requests on one keep-alive connection, a chunked + gzipped response, a `HEAD`,
a `404`, a JSON `POST`, a `100 Continue`, HTTP on port 8080, a ClientHello split across two
segments, DNS query/answer, a QUIC packet. `backend/test_analyzer.py` asserts the exact
expected output. The same file is the "Try the sample" capture.

A real 27-second `pktmon` capture from a Windows laptop (19,425 packets, see README) found
two bugs the synthetic sample didn't have: 802.11 frames under the Ethernet link type, and DNS
responses carrying HTTPS records. Both are now cases in the sample, and the test fails on the
code from before the fix. pktmon also logs each packet once per network-stack layer (about
16 copies here); TCP reassembly already drops byte ranges it has seen, so counts stay correct.

## 9. Scaling it the way Akto would (not built)

* **Ingest:** browser uploads straight to object storage with a pre-signed URL; the API
  enqueues `{object_key}`; stateless workers pull jobs. The API never holds the file.
* **Streaming:** process packets in one pass and evict a TCP connection's buffers when it
  closes (FIN/RST) or idles, so memory is bounded by concurrent connections, not file size.
* **Parallelism:** shard by `hash(4-tuple)` so every packet of a connection lands on the
  same worker; aggregates merge associatively (counts add), so a reduce step is trivial.
* **Storage:** transactions to a document store (Mongo, as Akto uses), endpoint aggregates
  as upserts keyed by `(host, method, template)`: that table *is* the API inventory.
* **HTTPS:** accept an `SSLKEYLOGFILE` alongside the capture and decrypt TLS 1.2/1.3
  (tshark `-o tls.keylog_file:` or a native decryptor), then parse HTTP/2 frames + HPACK.
* **Live traffic:** the same pipeline fed from a mirror port / eBPF instead of a file.

## 10. Known limitations

TLS/QUIC payloads not decrypted (A3), HTTP/2 and WebSocket frames not decoded, IPv4
fragments not reassembled, a lost segment ends parsing of that direction, pcapng files
mixing link types use the first interface's type, `br`/`zstd` bodies shown compressed.
