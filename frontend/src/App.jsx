import { Fragment, useEffect, useRef, useState } from "react";

const MAX_UPLOAD = 50 * 1024 * 1024;
const REPO = "https://github.com/LycanAlan/akto-pcap-analyzer";

const fmtBytes = (n) =>
  n == null ? "-" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const fmtRel = (ts, start) => `+${(ts - start).toFixed(3)}s`;
const statusClass = (s) => (s === "no response" || s == null ? "s-none" : `s-${String(s)[0]}xx`);
const respSize = (t) => t.response?.body?.size ?? (t.response ? 0 : null);

export default function App() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState("urls");
  const [groupBy, setGroupBy] = useState("url");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(null);

  async function run(request) {
    setLoading(true);
    setError(null);
    try {
      const res = await request;
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || `Server returned ${res.status}`);
      setData(body);
      setTab("urls");
      setQuery("");
      setSelected(null);
    } catch (e) {
      setError(e.message === "Failed to fetch" ? "Could not reach the server. Try again in a moment." : e.message);
    } finally {
      setLoading(false);
    }
  }

  function upload(file) {
    if (!file) return;
    if (file.size > MAX_UPLOAD) return setError("That file is over 50 MB. Trim it first, e.g. editcap -c 100000 in.pcap out.pcap");
    const form = new FormData();
    form.append("file", file);
    run(fetch("/api/analyze", { method: "POST", body: form }));
  }

  function download() {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(blob),
      download: `${data.summary.file.replace(/\.[^.]+$/, "")}-analysis.json`,
    });
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <span className="logo" aria-hidden="true" />
          <div>
            <strong>PCAP Analyzer</strong>
            <span className="tagline">URLs, headers, bodies and hit counts from a packet capture</span>
          </div>
        </div>
        <a className="ghost" href={REPO} target="_blank" rel="noreferrer">
          Source on GitHub
        </a>
      </header>

      <main className={data ? "with-data" : ""}>
        <Upload onFile={upload} onSample={() => run(fetch("/api/sample"))} loading={loading} compact={!!data} />
        {error && (
          <div className="banner error" role="alert">
            {error}
          </div>
        )}
        {data && (
          <Results
            data={data}
            tab={tab}
            setTab={setTab}
            groupBy={groupBy}
            setGroupBy={setGroupBy}
            query={query}
            setQuery={setQuery}
            onSelect={setSelected}
            onDownload={download}
          />
        )}
        {!data && !loading && <Intro />}
      </main>

      {data && selected != null && (
        <Detail tx={data.transactions[selected]} start={data.summary.start} onClose={() => setSelected(null)} />
      )}
    </>
  );
}

function Upload({ onFile, onSample, loading, compact }) {
  const input = useRef(null);
  const [over, setOver] = useState(false);
  return (
    <section
      className={`drop ${over ? "over" : ""} ${compact ? "compact" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        onFile(e.dataTransfer.files[0]);
      }}
    >
      <input
        ref={input}
        type="file"
        accept=".pcap,.pcapng,.cap,.dmp"
        hidden
        onChange={(e) => {
          onFile(e.target.files[0]);
          e.target.value = "";
        }}
      />
      {loading ? (
        <p className="drop-title">
          <span className="spinner" aria-hidden="true" /> Analysing capture...
        </p>
      ) : (
        <>
          {!compact && <p className="drop-title">Drop a .pcap or .pcapng file here</p>}
          <div className="drop-actions">
            <button className="primary" onClick={() => input.current.click()}>
              {compact ? "Analyse another file" : "Choose file"}
            </button>
            <button className="secondary" onClick={onSample}>
              Try the sample capture
            </button>
          </div>
          {!compact && <p className="muted small">Up to 50 MB. The file is parsed in memory and never stored.</p>}
        </>
      )}
    </section>
  );
}

function Intro() {
  return (
    <section className="intro">
      <div>
        <h2>What you get</h2>
        <ul>
          <li>Every HTTP request with full request and response headers and bodies (de-chunked, gunzipped, JSON pretty-printed)</li>
          <li>How often each URL was hit, and the same traffic grouped into API endpoints like <code>/users/{"{id}"}</code></li>
          <li>Hosts reached over HTTPS and QUIC (from TLS SNI and DNS), plus every DNS name looked up</li>
        </ul>
      </div>
      <div>
        <h2>Make a capture</h2>
        <p className="muted small">macOS / Linux</p>
        <pre className="code">sudo tcpdump -i any -s 0 -w capture.pcap</pre>
        <p className="muted small">Windows (admin terminal)</p>
        <pre className="code">{`pktmon start --capture --pkt-size 0 -f capture.etl
pktmon stop
pktmon etl2pcap capture.etl -o capture.pcapng`}</pre>
        <p className="muted small">Visit a few http:// sites in between. HTTPS bodies are encrypted on the wire, so those show up as hosts only.</p>
      </div>
    </section>
  );
}

function Results({ data, tab, setTab, groupBy, setGroupBy, query, setQuery, onSelect, onDownload }) {
  const s = data.summary;
  const q = query.trim().toLowerCase();
  const match = (...fields) => !q || fields.some((f) => String(f ?? "").toLowerCase().includes(q));
  const urlRows = (groupBy === "url" ? data.urls : data.endpoints).filter((r) =>
    match(r.method, r.url, r.host, r.template, ...Object.keys(r.statuses)),
  );
  const txRows = data.transactions.filter((t) => match(t.method, t.url, t.response?.status, t.client, t.server));
  const hostRows = data.encrypted_hosts.filter((h) => match(h.host, h.protocol, h.port));
  const dnsRows = data.dns.filter((d) => match(d.name));

  const tabs = [
    ["urls", "URLs", groupBy === "url" ? data.urls.length : data.endpoints.length],
    ["requests", "Requests", data.transactions.length],
    ["hosts", "Encrypted hosts", data.encrypted_hosts.length],
    ["dns", "DNS", data.dns.length],
  ];

  return (
    <>
      <section className="filebar">
        <div>
          <h1 className="mono">{s.file}</h1>
          <p className="muted small">
            {s.format} · {s.packets.toLocaleString()} packets · {s.duration_s}s
            {s.start ? ` · captured ${new Date(s.start * 1000).toLocaleString()}` : ""}
          </p>
        </div>
        <button className="secondary" onClick={onDownload}>
          Download JSON
        </button>
      </section>

      {data.warnings.map((w) => (
        <div key={w} className="banner warn">
          {w}
        </div>
      ))}

      <section className="stats">
        <Stat label="HTTP requests" value={s.http_requests} sub={`${s.http_responses} with responses`} />
        <Stat label="Unique URLs" value={s.unique_urls} />
        <Stat label="API endpoints" value={s.endpoints} />
        <Stat label="Encrypted hosts" value={s.encrypted_hosts} />
        <Stat label="DNS names" value={s.dns_names} />
        <Stat label="TCP connections" value={s.tcp_connections} />
      </section>

      <section className="panel">
        <div className="toolbar">
          <div className="tabs" role="tablist">
            {tabs.map(([id, label, n]) => (
              <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>
                {label} <span className="count">{n}</span>
              </button>
            ))}
          </div>
          <div className="tools">
            {tab === "urls" && (
              <div className="seg" role="group" aria-label="Group by">
                <button className={groupBy === "url" ? "active" : ""} onClick={() => setGroupBy("url")}>
                  Exact URL
                </button>
                <button className={groupBy === "endpoint" ? "active" : ""} onClick={() => setGroupBy("endpoint")}>
                  API endpoint
                </button>
              </div>
            )}
            <input
              className="search"
              type="search"
              placeholder="Filter"
              aria-label="Filter rows"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        {tab === "urls" && <UrlTable rows={urlRows} groupBy={groupBy} data={data} onSelect={onSelect} />}
        {tab === "requests" && <RequestTable rows={txRows} start={s.start} onSelect={onSelect} />}
        {tab === "hosts" && <HostTable rows={hostRows} />}
        {tab === "dns" && (
          <SimpleTable
            rows={dnsRows}
            empty="No DNS queries in this capture."
            cols={[
              ["Name", (d) => <span className="mono">{d.name}</span>],
              ["Queries", (d) => d.count, "num"],
            ]}
          />
        )}
      </section>
    </>
  );
}

function Stat({ label, value, sub }) {
  return (
    <div className="stat">
      <span className="stat-value">{value.toLocaleString()}</span>
      <span className="stat-label">{label}</span>
      {sub && <span className="muted small">{sub}</span>}
    </div>
  );
}

function Method({ m }) {
  return <span className={`method m-${m}`}>{m}</span>;
}

function Statuses({ statuses }) {
  return (
    <span className="chips">
      {Object.entries(statuses).map(([code, n]) => (
        <span key={code} className={`chip ${statusClass(code)}`}>
          {code}
          {n > 1 && <small> ×{n}</small>}
        </span>
      ))}
    </span>
  );
}

function UrlTable({ rows, groupBy, data, onSelect }) {
  const [open, setOpen] = useState(null);
  useEffect(() => setOpen(null), [groupBy, data]);
  if (!rows.length) return <Empty data={data} />;
  const max = Math.max(...rows.map((r) => r.count));
  return (
    <table>
      <thead>
        <tr>
          <th className="num">Hits</th>
          <th>Method</th>
          <th>{groupBy === "url" ? "URL" : "Endpoint"}</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => {
          const key = `${r.method} ${r.url ?? r.host + r.template}`;
          const isOpen = open === key;
          return (
            <Fragment key={key}>
              <tr className="clickable" tabIndex={0} aria-expanded={isOpen}
                onClick={() => setOpen(isOpen ? null : key)}
                onKeyDown={(e) => e.key === "Enter" && setOpen(isOpen ? null : key)}>
                <td className="num hits">
                  <span className="bar" style={{ width: `${(r.count / max) * 100}%` }} />
                  <span>{r.count}</span>
                </td>
                <td><Method m={r.method} /></td>
                <td className="mono url">
                  <span className="caret">{isOpen ? "▾" : "▸"}</span>
                  {r.url ?? (
                    <>
                      <span className="muted">{r.host}</span>
                      {highlightTemplate(r.template)}
                    </>
                  )}
                </td>
                <td><Statuses statuses={r.statuses} /></td>
              </tr>
              {isOpen && (
                <tr className="sub">
                  <td colSpan={4}>
                    {r.tx.map((id) => {
                      const t = data.transactions[id];
                      return (
                        <button key={id} className="txline" onClick={() => onSelect(id)}>
                          <span className="mono muted">{fmtRel(t.ts, data.summary.start)}</span>
                          <span className={`chip ${statusClass(t.response?.status)}`}>{t.response?.status ?? "no response"}</span>
                          <span className="mono url">{t.url}</span>
                          <span className="muted">{t.duration_ms != null ? `${t.duration_ms} ms` : ""}</span>
                          <span className="muted">{fmtBytes(respSize(t))}</span>
                          <span className="open">Details →</span>
                        </button>
                      );
                    })}
                  </td>
                </tr>
              )}
            </Fragment>
          );
        })}
      </tbody>
    </table>
  );
}


function highlightTemplate(path) {
  return path.split(/(\{id\})/).map((part, i) => (part === "{id}" ? <span key={i} className="param">{part}</span> : part));
}

function RequestTable({ rows, start, onSelect }) {
  if (!rows.length) return <p className="empty">No HTTP requests match.</p>;
  return (
    <table>
      <thead>
        <tr>
          <th className="num">#</th>
          <th>Time</th>
          <th>Method</th>
          <th>URL</th>
          <th>Status</th>
          <th className="num">Duration</th>
          <th className="num">Size</th>
          <th>Client</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((t) => (
          <tr key={t.id} className="clickable" tabIndex={0} onClick={() => onSelect(t.id)} onKeyDown={(e) => e.key === "Enter" && onSelect(t.id)}>
            <td className="num muted">{t.id + 1}</td>
            <td className="mono muted">{fmtRel(t.ts, start)}</td>
            <td><Method m={t.method} /></td>
            <td className="mono url">{t.url}</td>
            <td>
              <span className={`chip ${statusClass(t.response?.status)}`}>{t.response?.status ?? "no response"}</span>
            </td>
            <td className="num">{t.duration_ms != null ? `${t.duration_ms} ms` : "-"}</td>
            <td className="num">{fmtBytes(respSize(t))}</td>
            <td className="mono muted">{t.client}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function HostTable({ rows }) {
  return (
    <>
      <p className="explain">
        These connections were encrypted. The name comes from the TLS ClientHello (SNI) or from the DNS answer for the server IP. Paths, headers and
        bodies are not visible without the session keys.
      </p>
      <SimpleTable
        rows={rows}
        empty="No TLS or QUIC connections in this capture."
        cols={[
          ["Host", (h) => <span className="mono">{h.host}</span>],
          ["Protocol", (h) => <span className={`chip ${h.protocol === "TLS" ? "s-tls" : "s-quic"}`}>{h.protocol}</span>],
          ["Port", (h) => h.port, "num"],
          ["Connections", (h) => h.connections, "num"],
        ]}
      />
    </>
  );
}

function SimpleTable({ rows, cols, empty }) {
  if (!rows.length) return <p className="empty">{empty}</p>;
  return (
    <table>
      <thead>
        <tr>{cols.map(([h, , cls]) => <th key={h} className={cls}>{h}</th>)}</tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>{cols.map(([h, f, cls]) => <td key={h} className={cls}>{f(r)}</td>)}</tr>
        ))}
      </tbody>
    </table>
  );
}

function Empty({ data }) {
  return (
    <div className="empty">
      <p>No plaintext HTTP requests found.</p>
      {data.encrypted_hosts.length > 0 && (
        <p className="muted small">This capture is mostly HTTPS. Open the Encrypted hosts tab to see the {data.encrypted_hosts.length} hosts it reached.</p>
      )}
    </div>
  );
}

function Detail({ tx, start, onClose }) {
  const [side, setSide] = useState("request");
  const closeRef = useRef(null);
  useEffect(() => {
    setSide("request");
    closeRef.current?.focus();
  }, [tx.id]);
  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const msg = side === "request" ? tx.request : tx.response;
  const startLine = !msg ? null : side === "request" ? `${msg.method} ${msg.target} ${msg.version}` : `${msg.version} ${msg.status} ${msg.reason}`;
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label="Request details">
        <header>
          <Method m={tx.method} />
          <h2 className="mono">{tx.url}</h2>
          <button ref={closeRef} className="icon" aria-label="Close details" onClick={onClose}>
            ×
          </button>
        </header>
        <dl className="meta">
          <div><dt>Time</dt><dd>{new Date(tx.ts * 1000).toLocaleTimeString()} ({fmtRel(tx.ts, start)})</dd></div>
          <div><dt>Status</dt><dd><span className={`chip ${statusClass(tx.response?.status)}`}>{tx.response ? `${tx.response.status} ${tx.response.reason}` : "no response"}</span></dd></div>
          <div><dt>Client</dt><dd className="mono">{tx.client}</dd></div>
          <div><dt>Server</dt><dd className="mono">{tx.server}</dd></div>
          <div><dt>Duration</dt><dd>{tx.duration_ms != null ? `${tx.duration_ms} ms` : "-"}</dd></div>
          <div><dt>Endpoint</dt><dd className="mono">{tx.method} {highlightTemplate(tx.template)}</dd></div>
        </dl>
        <div className="seg wide" role="tablist">
          <button role="tab" aria-selected={side === "request"} className={side === "request" ? "active" : ""} onClick={() => setSide("request")}>
            Request
          </button>
          <button role="tab" aria-selected={side === "response"} className={side === "response" ? "active" : ""} onClick={() => setSide("response")}>
            Response
          </button>
        </div>
        {msg ? (
          <div className="message">
            <pre className="startline">{startLine}</pre>
            <h3>Headers <span className="count">{msg.headers.length}</span></h3>
            <table className="headers">
              <tbody>
                {msg.headers.map(([k, v], i) => (
                  <tr key={i}>
                    <th>{k}</th>
                    <td className="mono">{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Body body={msg.body} />
          </div>
        ) : (
          <p className="empty">No response was captured for this request.</p>
        )}
      </aside>
    </>
  );
}

function Body({ body }) {
  if (!body) return <><h3>Body</h3><p className="muted small">No body.</p></>;
  const meta = [
    body.content_type || "no content type",
    `${fmtBytes(body.size)} on the wire`,
    body.encoding && body.decoded_size !== body.size && `${body.encoding} → ${fmtBytes(body.decoded_size)}`,
    !body.complete && "incomplete in capture",
    body.truncated && "showing first 64 KB",
  ].filter(Boolean);
  return (
    <>
      <h3>Body</h3>
      <p className="muted small">{meta.join(" · ")}</p>
      {body.note && <p className="banner warn">{body.note}</p>}
      {body.image_base64 ? (
        <img className="preview" src={`data:${body.content_type};base64,${body.image_base64}`} alt="Image body" />
      ) : (
        <pre className="code body">{body.text ?? body.hex}</pre>
      )}
    </>
  );
}
