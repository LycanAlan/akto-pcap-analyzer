"""python -m pytest backend   (or: python -m backend.test_analyzer)"""
import io
import json

import pytest

from backend.analyzer import analyze
from backend.make_sample import OUT, write


def _result():
    with open(write(), "rb") as f:
        return analyze(f, OUT.name)


def test_sample_capture():
    r = _result()
    s = r["summary"]
    assert (s["format"], s["http_requests"], s["http_responses"], s["tcp_connections"]) == ("pcap", 11, 11, 9)
    assert r["warnings"] == []

    urls = {(u["method"], u["url"]): u for u in r["urls"]}
    assert urls[("GET", "http://example.com/")]["count"] == 2  # pipelined conn + mid-capture conn
    assert urls[("GET", "http://example.com/missing")]["statuses"] == {"404": 1}  # paired after HEAD
    assert urls[("GET", "http://localhost:8080/api/v1/items?page=2")]["statuses"] == {"200": 1}  # port 8080 + seq wrap
    assert r["urls"][0]["url"] == "http://example.com/"  # sorted by frequency
    assert urls[("GET", "http://neverssl.com/online")]["statuses"] == {"200": 1}  # 802.11 frames (pktmon)

    ep = {(e["method"], e["host"], e["template"]): e["count"] for e in r["endpoints"]}
    assert ep[("GET", "example.com", "/users/{id}")] == 2

    tx = {(t["method"], t["url"]): t for t in r["transactions"]}
    post = tx[("POST", "http://httpbin.org/post")]  # out-of-order + retransmitted, 100 Continue skipped
    assert post["response"]["status"] == 200
    assert json.loads(post["request"]["body"]["text"]) == {"pokemon": "pikachu", "level": 25}

    gz = tx[("GET", "http://httpbin.org/gzip")]["response"]["body"]  # chunked, then gzip
    assert json.loads(gz["text"]) == {"gzipped": True, "method": "GET"} and gz["complete"]

    assert tx[("HEAD", "http://example.com/")]["response"]["body"] is None
    assert "image_base64" in tx[("GET", "http://example.com/logo.png")]["response"]["body"]

    pipelined = [t for t in r["transactions"] if t["url"] == "http://example.com/users/42"][0]
    assert json.loads(pipelined["response"]["body"]["text"])["name"] == "Ash"

    cut = [t for t in r["transactions"] if t["client"].endswith(":50008")][0]
    assert cut["response"]["body"]["complete"] is False

    hosts = {(h["host"], h["protocol"]): h["connections"] for h in r["encrypted_hosts"]}
    assert hosts == {("github.com", "TLS"): 1, ("www.google.com", "QUIC"): 1}
    assert {d["name"]: d["count"] for d in r["dns"]} == {
        "example.com": 1, "httpbin.org": 1, "github.com": 1, "www.google.com": 1}


def test_rejects_non_capture():
    with pytest.raises(ValueError):
        analyze(io.BytesIO(b"definitely not a pcap file"), "x.txt")


if __name__ == "__main__":
    test_sample_capture()
    test_rejects_non_capture()
    print("ok")
