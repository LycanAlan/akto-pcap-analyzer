# PCAP Analyzer

Akto internship take-home, assignment 3. Give it a `.pcap` or `.pcapng` file and it tells you
which URLs were called, the request and response headers and bodies of each call, and how
often each URL was hit.

**Live demo:** https://akto-pcap-analyzer.onrender.com (free tier, so the first load after a quiet spell can take ~40 s while it wakes up)

Click **Try the sample capture** if you don't have a pcap handy.

![Demo: load a capture, group by endpoint, open a request](docs/demo.gif)

| URL frequency | API endpoints | Request detail |
|---|---|---|
| ![URL frequency](docs/urls.jpg) | ![API endpoints](docs/endpoints.jpg) | ![Request detail](docs/detail.jpg) |

### On a real capture

27 seconds of a Windows laptop's web traffic, recorded with `pktmon` while `curl` hit httpbin.org
(19,425 packets, since pktmon logs each one about 16 times). Every request is found with the right
counts, the three `/anything/users/N` calls collapse into one endpoint, and a plain-HTTP OCSP
check Windows made on its own shows up too. The last shot is a PNG rebuilt from the raw packets.

| URL frequency | API endpoints | Image response rebuilt from packets |
|---|---|---|
| ![Real capture, URLs](docs/real-urls.jpg) | ![Real capture, endpoints](docs/real-endpoints.jpg) | ![Real capture, image body](docs/real-image.jpg) |

This capture also exposed two parser bugs the synthetic sample didn't have; both are fixed and
now covered by tests (see [DESIGN.md](DESIGN.md#8-testing)).

## What it does

- **URLs and frequency.** Every plaintext HTTP/1.x request, grouped by exact URL and sorted by hits, with the status codes each URL returned.
- **API endpoint view.** The same traffic grouped by templated path, so `/users/42` and `/users/43` count as `GET /users/{id}`. This is the API-inventory angle Akto takes on traffic.
- **Headers and bodies.** Click any request to see request and response headers and bodies. Chunked bodies are reassembled, gzip/deflate is decoded, JSON is pretty-printed, images are previewed.
- **Encrypted traffic.** HTTPS bodies can't be read off the wire, so for TLS and QUIC it lists the hosts contacted (from the TLS SNI field or the DNS answer for the server IP).
- **DNS.** Every name looked up.
- **Download** the full analysis as JSON, or use the CLI.

## How it works

```
pcap/pcapng -> link layer -> IPv4/IPv6 -> TCP reassembly per direction -> classify by content
            -> HTTP/1.x parser -> pair requests with responses -> URL + endpoint aggregates -> JSON -> React UI
```

The reassembly handles retransmissions, duplicate packets, out-of-order segments, sequence
number wrap-around, keep-alive and pipelining, `100 Continue`, `HEAD`/`204`/`304`, captures that
start mid-connection and bodies cut off by the end of the capture. HTTP is detected by content,
so it works on port 8080 as well as 80.

Requirements, design decisions, API contract and a "how this scales" section are in **[DESIGN.md](DESIGN.md)**.

## Assumptions

The brief says to assume the needful and mention it, so:

1. "URLs called" means HTTP requests whose bytes are visible in the capture. HTTPS is encrypted, so for it you get the hostname and connection count, not paths or bodies. Decrypting with an `SSLKEYLOGFILE` is described as future work in DESIGN.md.
2. HTTP/2 and HTTP/3 are only used over TLS by browsers, so they fall under point 1.
3. One analysis per upload, nothing is stored. Upload limit 50 MB.

## Run it locally

Python 3.12 and Node 22.

```bash
python -m venv .venv && .venv/bin/pip install -r backend/requirements.txt   # Windows: .venv\Scripts\pip
uvicorn backend.app:app --port 8000          # API on :8000
cd frontend && npm install && npm run dev    # UI on :5173, proxies /api to :8000
```

Or the same container that is deployed:

```bash
docker build -t pcap-analyzer . && docker run -p 8000:8000 pcap-analyzer   # http://localhost:8000
```

CLI, no UI:

```bash
python -m backend.analyzer samples/sample.pcap
```

## Make your own capture

macOS / Linux:

```bash
sudo tcpdump -i any -s 0 -w capture.pcap
```

Windows has no tcpdump, but ships `pktmon`. In an admin terminal:

```powershell
pktmon start --capture --pkt-size 0 -f capture.etl
curl.exe http://neverssl.com/ ; curl.exe http://httpbin.org/get?demo=1 ; curl.exe --compressed http://httpbin.org/gzip
pktmon stop
pktmon etl2pcap capture.etl -o capture.pcapng
```

`--pkt-size 0` matters: without it pktmon keeps only the first 128 bytes of each packet.

## Tests

```bash
python -m pytest backend
```

`backend/make_sample.py` builds `samples/sample.pcap` from scratch with the awkward cases on
purpose (pipelining, out-of-order + retransmitted segments, chunked + gzip, `100 Continue`,
`HEAD`, a 404, seq wrap-around on port 8080, a ClientHello split across two segments, a capture
that starts mid-connection, duplicate DNS packets, QUIC). `backend/test_analyzer.py` checks the
exact output for each.

## Layout

```
backend/analyzer.py      capture -> JSON (all the parsing)
backend/app.py           FastAPI: /api/analyze, /api/sample, /healthz, serves the UI
backend/make_sample.py   synthetic test capture
backend/test_analyzer.py tests
frontend/src/App.jsx     React UI
Dockerfile, render.yaml  one container, deployed on Render
DESIGN.md                requirements and system design
```
