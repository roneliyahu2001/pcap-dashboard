"""
dashboard.py - the Streamlit user interface of PCAP Dashboard V1.

This module only DISPLAYS data: the parsing is done in pcap_analyzer.py and
the AI questions in ai_assistant.py. It is started from app.py (project root).

Streamlit re-runs main() from top to bottom after every user interaction,
so each render_* function simply draws its part of the page again.

Tabs:
  Overview        - packet count, times, endpoints, protocols, charts      (sections 23-26)
  HTTP            - automatic request/response matching + details          (sections 27-29)
  Follow Stream   - clear decoded HTTP / TLS / TCP stream conversation     (sections 16-18)
  HTTP vs HTTPS   - what is still visible in encrypted traffic             (sections 19-22 + creativity)
  Ask AI          - free-text questions with verified evidence             (sections 30-34)
  Packets         - interactive packet filter + full packet inspector
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pandas as pd
import plotly.express as px
import streamlit as st

from .ai_assistant import PROVIDERS, ask_ai, evidence_frame, list_models, local_answer, verify_evidence
from .pcap_analyzer import (
    SEQ_MODULO,
    CaptureAnalysis,
    HttpMessage,
    HttpTransaction,
    TcpStream,
    analyze_pcap,
    clean_ascii,
    decode_body,
    describe_tls_payload,
    fmt_time,
    format_hex_dump,
    is_probably_binary,
    transaction_row,
)

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
CAPTURE_EXTENSIONS = (".pcap", ".pcapng", ".cap")
NO_SAMPLE = "—"                          # "nothing selected" entry of the samples list

EXAMPLE_QUESTIONS = [
    "Which HTTP request was the slowest?",
    "Which status codes were returned?",
    "How many requests were sent to httpbin.org?",
    "What happened in the selected stream?",
    "What parameters were sent in the form submission (POST)?",
]

# Display limits - keep the page responsive on large captures.
TIME_BUCKETS = 60                        # bars in the "traffic over time" chart
MAX_ENDPOINTS = 15                       # rows in the "main endpoints" table
MAX_BODY_CHARS = 5000                    # characters of an HTTP body shown on screen
MAX_SEGMENT_CHARS = 4000                 # characters of one TCP segment shown in Follow Stream
MAX_FRAMES_SHOWN = 30                    # frame numbers listed under the computed answer

# Colors: client / server in Follow Stream, and status classes in the response-time chart.
COLOR_CLIENT, COLOR_SERVER = "#c0392b", "#1f5fa8"
STATUS_COLORS = {"2xx": "#2e9e5b", "3xx": "#3b82c4", "4xx": "#e0a100", "5xx": "#d64545"}

CONFIDENCE_BADGES = {"high": "🟢 high", "medium": "🟡 medium", "low": "🔴 low"}
EVIDENCE_STATUS_LABELS = {"ok": "✅ verified", "time-mismatch": "⚠️ time differs",
                          "missing-frame": "❌ frame not found"}


@dataclass
class AiSettings:
    """What the user chose in the "AI settings" part of the sidebar."""
    provider: str
    api_key: str | None              # None -> the SDK reads the key from the environment
    model: str | None                # None -> the provider's default model


# --------------------------------------------------------------------------
# Loading the capture
# --------------------------------------------------------------------------

@st.cache_resource(show_spinner="Parsing capture…", max_entries=5)
def load_capture(data_hash: str, _data: bytes, name: str) -> CaptureAnalysis:
    """
    Parse the capture bytes (cached, so a file is parsed only once).

    The cache key is the SHA-256 of the content; the leading underscore tells
    Streamlit not to hash the (large) bytes again. Scapy reads from a path,
    so the bytes are written to a temporary file that is deleted afterwards.
    """
    suffix = Path(name).suffix or ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(_data)
        path = tmp.name
    try:
        return analyze_pcap(path, file_name=name)
    finally:
        os.unlink(path)


def render_file_picker() -> tuple[bytes | None, str | None]:
    """Sidebar part 1: upload a capture or choose one from ./samples. Returns (bytes, file name)."""
    st.sidebar.header("1. Capture file")
    uploaded = st.sidebar.file_uploader("Choose a PCAP / PCAPNG file",
                                        type=[ext.lstrip(".") for ext in CAPTURE_EXTENSIONS])
    if uploaded is not None:
        return uploaded.getvalue(), uploaded.name

    samples = sorted(p.name for p in SAMPLES_DIR.glob("*") if p.suffix in CAPTURE_EXTENSIONS)
    if samples:
        choice = st.sidebar.selectbox("…or use a file from ./samples", [NO_SAMPLE] + samples)
        if choice != NO_SAMPLE:
            return (SAMPLES_DIR / choice).read_bytes(), choice
    return None, None


def render_ai_settings() -> AiSettings:
    """Sidebar part 2: AI provider, API key and model."""
    st.sidebar.header("2. AI settings")
    provider = st.sidebar.segmented_control("AI provider", list(PROVIDERS), default="Claude",
                                            required=True, key="provider")
    provider_info = PROVIDERS[provider]

    # One key / model widget per provider (see the key= names), so switching
    # providers keeps what was typed for the other ones.
    api_key = st.sidebar.text_input(f"{provider} API key", type="password", key=f"key_{provider}",
                                    help=f"Optional if {provider_info['env_var']} is set in the environment. "
                                         "The key is only kept in memory for this session.")
    st.sidebar.caption("No confirm button is needed - the key is used as soon as it is pasted.")

    # The model list is fetched from the provider with the user's key (names change over time).
    models_state = f"models_{provider}"
    if st.sidebar.button("Load available models", icon=":material/refresh:", width="stretch"):
        with st.sidebar, st.spinner("Fetching models…"):
            names, error = list_models(provider, api_key or None)
        if error:
            st.sidebar.error(error)
        elif not names:
            st.sidebar.warning("This key has no usable models.")
        else:
            st.session_state[models_state] = names

    names = st.session_state.get(models_state)
    if names:
        model = st.sidebar.selectbox("Model", names, key=f"model_select_{provider}",
                                     index=names.index(_preferred_model(names, provider_info["default_model"])))
    else:
        model = st.sidebar.text_input("Model", value=provider_info["default_model"], key=f"model_{provider}",
                                      help="If you get 'model not found', click 'Load available models'.")
    st.sidebar.caption("Only the extracted data (not the PCAP file) is sent to the model.")
    return AiSettings(provider=provider, api_key=api_key or None, model=(model or "").strip() or None)


def _preferred_model(names: list[str], default: str) -> str:
    """Pick the default model if the key has it; otherwise a fast, reliable non-lite model."""
    for preferred in (default, "gemini-2.5-flash", "gemini-2.0-flash", "gpt-4.1-mini", "gpt-4o-mini", "claude-sonnet-4-5"):
        if preferred in names:
            return preferred
    fast = (n for n in names if ("flash" in n or "mini" in n) and "preview" not in n and "lite" not in n)
    return next(fast, names[0])


# --------------------------------------------------------------------------
# Tab: Overview (Sections 23-26)
# --------------------------------------------------------------------------

def render_overview(analysis: CaptureAnalysis, packets_df: pd.DataFrame) -> None:
    """General capture summary: counts, times, endpoints, protocols and traffic volume."""
    st.subheader(f"File: {analysis.file_name}")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Packets", analysis.packet_count)
    c2.metric("Start", fmt_time(analysis.start_time).split(" ")[1])      # clock part only
    c3.metric("End", fmt_time(analysis.end_time).split(" ")[1])
    c4.metric("Duration", f"{analysis.duration:.3f} s")
    st.caption(f"Start: {fmt_time(analysis.start_time)}  ·  End: {fmt_time(analysis.end_time)}  ·  "
               f"TCP streams: {len(analysis.streams)}  ·  HTTP transactions: {len(analysis.transactions)}")

    left, right = st.columns(2)
    with left:
        st.markdown("**Main endpoints** (packets sent + received)")
        sent_count = Counter()
        recv_count = Counter()
        total_count = Counter()
        byte_count = Counter()
        for p in analysis.packets:
            if p["src"]:
                sent_count[p["src"]] += 1
                total_count[p["src"]] += 1
                byte_count[p["src"]] += p["length"]
            if p["dst"]:
                recv_count[p["dst"]] += 1
                total_count[p["dst"]] += 1
                byte_count[p["dst"]] += p["length"]
        endpoints_df = pd.DataFrame([
            {
                "address": address,
                "sent (pkts)": sent_count[address],
                "received (pkts)": recv_count[address],
                "total packets": count,
                "bytes": byte_count[address],
            }
            for address, count in total_count.most_common(MAX_ENDPOINTS)
        ])
        st.dataframe(endpoints_df, hide_index=True, width="stretch")
    with right:
        st.markdown("**Protocol distribution**")
        proto_df = packets_df.groupby("protocol").agg(packets=("frame", "count"),
                                                      bytes=("length", "sum")).reset_index()
        proto_df = proto_df.sort_values("packets", ascending=False)
        fig = px.pie(proto_df, names="protocol", values="packets", hole=0.45)
        fig.update_layout(height=260, margin=dict(t=10, b=10, l=10, r=10))
        st.plotly_chart(fig, width="stretch")
        st.dataframe(proto_df, hide_index=True, width="stretch")

    st.markdown("**Traffic volume over time** (bytes per time bucket, by protocol)")
    # Split the capture into equal time buckets and sum the bytes of each protocol per bucket.
    bucket = max(analysis.duration / TIME_BUCKETS, 0.01)
    volume = (packets_df.assign(bucket=(packets_df["rel_time"] // bucket) * bucket)
              .groupby(["bucket", "protocol"])["length"].sum().reset_index())
    fig = px.bar(volume, x="bucket", y="length", color="protocol",
                 labels={"bucket": "seconds since start", "length": "bytes"})
    fig.update_layout(height=320, margin=dict(t=10, b=10), bargap=0)
    st.plotly_chart(fig, width="stretch")


# --------------------------------------------------------------------------
# Tab: HTTP (Sections 27-29 & Manual Part Sections 7-15)
# --------------------------------------------------------------------------

def render_http(analysis: CaptureAnalysis, tx_df: pd.DataFrame) -> None:
    """Table of all HTTP transactions, a response-time chart and the details of one transaction."""
    if tx_df.empty:
        st.info("No HTTP (cleartext) traffic was found. HTTPS traffic is encrypted - see the 'HTTP vs HTTPS' tab.")
        return

    # ---- automatic problem detection ----------------------------------
    errors = tx_df[tx_df["status"].fillna(0) >= 400]
    missing = tx_df[tx_df["status"].isna()]
    if not errors.empty:
        st.warning(f"⚠️ {len(errors)} HTTP error response(s): " +
                   ", ".join(f"tx {r.tx} → {int(r.status)} {r.reason} ({r.uri})" for r in errors.itertuples()))
    if not missing.empty:
        st.warning(f"⚠️ {len(missing)} request(s) with no response in the capture: " +
                   ", ".join(f"tx {r.tx} (frame {r.request_frame})" for r in missing.itertuples()))

    st.markdown("**HTTP transactions** (request ↔ response, matched automatically per TCP stream)")
    show_cols = ["tx", "method", "host", "uri", "http_version", "src", "dst", "status",
                 "response_time_s", "request_frame", "response_frame", "response_segments", "stream"]
    st.dataframe(tx_df[show_cols], hide_index=True, width="stretch",
                 column_config={"response_time_s": st.column_config.NumberColumn("response time (s)", format="%.4f")})

    # ---- response time per transaction, colored by status class --------
    timed = tx_df.dropna(subset=["response_time_s", "status"])
    if not timed.empty:
        timed = timed.assign(label=timed["tx"].astype(str) + " " + timed["method"] + " " + timed["uri"].str[:40],
                             status_class=timed["status"].astype(int).astype(str).str[0] + "xx")
        fig = px.bar(timed, x="label", y="response_time_s", color="status_class",
                     labels={"label": "transaction", "response_time_s": "response time (s)"},
                     color_discrete_map=STATUS_COLORS)
        fig.update_layout(height=300, margin=dict(t=10, b=10))
        st.plotly_chart(fig, width="stretch")

    st.divider()
    labels = {_transaction_label(tx): tx for tx in analysis.transactions}
    chosen = st.selectbox("Select a transaction to see its full details (reproduces Manual Part sections 7–15)",
                          list(labels))
    tx = labels[chosen]
    st.caption(
        "💡 **How Request vs. Response is identified (Section 7):** "
        f"Frame **{tx.request.last_frame}** starts with the HTTP method and path (`{tx.request.start_line}`) sent from "
        f"client `{tx.client_ip}:{tx.client_port}` to server `{tx.server_ip}:{tx.server_port}`, whereas "
        + (f"frame **{tx.response.last_frame}** starts with the HTTP version and status code (`{tx.response.start_line}`) "
           f"sent back from server `{tx.server_ip}:{tx.server_port}`."
           if tx.response else "no matching response arrived from the server.")
    )
    request_col, response_col = st.columns(2)
    with request_col:
        _render_request(tx)
    with response_col:
        _render_response(tx)


def _transaction_label(tx: HttpTransaction) -> str:
    """One-line description of a transaction for the selection box (unique thanks to the tx id)."""
    status = tx.response.status_code if tx.response else "no response"
    return f"tx {tx.tx_id}: {tx.request.method} {tx.request.headers.get('host', '')}{tx.request.uri} → {status}"


def _format_body_for_display(body: bytes, content_type: str = "") -> tuple[str, bool]:
    """
    Format an HTTP body cleanly so it never prints gibberish.

    Returns (display_text, is_binary). Also collapses huge repetitive filler
    runs (such as 'x' * 1400 in synthetic tests) with a clear note while keeping
    the structure intact.
    """
    if not body:
        return "", False
    if is_probably_binary(body):
        summary = (f"[Binary payload — Content-Type: {content_type or 'unknown'}, {len(body)} bytes]\n\n"
                   f"Hex + ASCII preview:\n{format_hex_dump(body, max_bytes=512)}")
        return summary, True

    text = body.decode("utf-8", "replace")
    if "application/json" in content_type.lower():
        try:
            parsed = json.loads(text)
            text = json.dumps(parsed, indent=2, ensure_ascii=False)
        except Exception:
            pass
    # Collapse runs of >=100 identical padding characters so the surrounding HTML/text is easy to read
    text = re.sub(r"(.)\1{99,}", lambda m: f"{m.group(1) * 20}… [{len(m.group(0))} '{m.group(1)}' chars] …{m.group(1) * 10}", text)
    return text[:MAX_BODY_CHARS], False


def _render_request(tx: HttpTransaction) -> None:
    """Request details: start line fields, addresses, client details, parameters and raw headers."""
    req = tx.request
    st.markdown(f"#### 📤 Request — frame {req.last_frame}")
    client_headers = {k: req.headers[k] for k in ("user-agent", "accept", "accept-language",
                                                  "accept-encoding", "referer", "origin", "cookie")
                      if k in req.headers}
    st.write({
        "Method": req.method,
        "Requested Path (URI)": req.uri,
        "HTTP Version": req.version,
        "Host": req.headers.get("host", ""),
        "Source IP (Client)": tx.client_ip,
        "Source Port": tx.client_port,
        "Destination IP (Server)": tx.server_ip,
        "Destination Port": tx.server_port,
        "Request Frame(s)": req.frames if len(req.frames) > 1 else req.last_frame,
        "Timestamp": fmt_time(req.last_time),
        "Client Details (User-Agent)": req.headers.get("user-agent", "(not present)"),
        "Other Client Headers": client_headers or "(none)",
    })

    # Parameters can travel in two places: the query string (after "?") and the request body.
    query_params = parse_qsl(urlsplit(req.uri).query)
    if query_params:
        st.markdown("**Parameters sent in URI Query String** (after `?` in the URL — Section 13)")
        st.table(pd.DataFrame(query_params, columns=["parameter", "value"]))
    if req.body:
        ctype = req.headers.get("content-type", "")
        if not is_probably_binary(req.body):
            body_text = req.body.decode("utf-8", "replace")
            if "application/x-www-form-urlencoded" in ctype.lower():
                st.markdown("**Form parameters sent in Request Body** (`application/x-www-form-urlencoded` — Section 13)")
                st.table(pd.DataFrame(parse_qsl(body_text), columns=["parameter", "value"]))
                st.caption("Server-side execution (Section 14): The form parameters were sent over the network in an "
                           f"HTTP `{req.method}` request to `{tx.server_ip}:{tx.server_port}`, which processed them and "
                           "returned an HTTP response.")
            else:
                st.markdown("**Request Body**")
                display_text, _ = _format_body_for_display(req.body, ctype)
                st.code(display_text)
        else:
            st.markdown(f"**Request Body** (binary, {len(req.body)} bytes)")
            st.code(format_hex_dump(req.body, max_bytes=512))
    with st.expander("Raw request headers"):
        st.code(req.raw_headers)


def _render_response(tx: HttpTransaction) -> None:
    """Response details: status, server headers, response time, TCP segments and body."""
    req, resp = tx.request, tx.response
    if resp is None:
        st.markdown("#### 📥 Response")
        st.error("No response found in the capture for this request.")
        return

    st.markdown(f"#### 📥 Response — frame {resp.last_frame}")
    decoded = decode_body(resp)
    multi_seg = len(resp.frames) > 1
    st.write({
        "Status Code": f"{resp.status_code} {resp.reason}",
        "HTTP Version": resp.version,
        "Server IP": tx.server_ip,
        "Server Port": tx.server_port,
        "Server Header": resp.headers.get("server", "(not present)"),
        "Content-Type": resp.headers.get("content-type", "(not present)"),
        "Content-Length Header": resp.headers.get("content-length", "(not present — Transfer-Encoding: "
                                                  + resp.headers.get("transfer-encoding", "none") + ")"),
        "Decoded Body Size": f"{len(decoded)} bytes",
        "Response Frame": f"frame {resp.last_frame}",
        "Response Time (Section 9)": f"{tx.response_time:.6f} s ({tx.response_time * 1000:.2f} ms) "
                                     f"[frame {req.last_frame} → frame {resp.last_frame}]",
        "Multiple TCP Segments? (Section 11)": (
            f"Yes — assembled from {len(resp.frames)} TCP segments in frames {resp.frames}"
            if multi_seg else f"No — arrived in a single TCP segment (frame {resp.last_frame})"
        ),
    })
    with st.expander("Raw response headers"):
        st.code(resp.raw_headers)
    if decoded:
        ctype = resp.headers.get("content-type", "")
        display_text, is_bin = _format_body_for_display(decoded, ctype)
        label = f"Response body ({len(decoded)} bytes" + (", binary)" if is_bin else ", decoded text)")
        with st.expander(label, expanded=True):
            st.code(display_text)


# --------------------------------------------------------------------------
# Tab: Follow Stream (Sections 16-18)
# --------------------------------------------------------------------------

def _stream_dropdown_label(stream: TcpStream, analysis: CaptureAnalysis) -> str:
    """Build a clear, informative label for a TCP stream in the Follow Stream selector."""
    txs = [tx for tx in analysis.transactions if tx.stream_id == stream.stream_id]
    snis = [h["sni"] for h in analysis.tls_hellos if h["stream"] == stream.stream_id]
    is_tls = bool(snis) or 443 in (stream.client[1], stream.server[1]) or any(
        p["protocol"] == "TLS" and p["stream"] == stream.stream_id for p in analysis.packets
    )

    if txs:
        hosts = sorted({tx.request.headers.get("host", "") for tx in txs if tx.request.headers.get("host")})
        host_note = f" · {', '.join(hosts)}" if hosts else ""
        tag = f"HTTP · {len(txs)} transaction{'s' if len(txs) != 1 else ''}{host_note}"
    elif is_tls:
        sni_note = f" · SNI: {', '.join(snis)}" if snis else " · Encrypted"
        tag = f"TLS/HTTPS{sni_note}"
    else:
        tag = "TCP"

    return (f"Stream {stream.stream_id} [{tag}]: "
            f"{stream.client[0]}:{stream.client[1]} ↔ {stream.server[0]}:{stream.server[1]} "
            f"({len(stream.frames)} pkts, {stream.total_bytes} B)")


def render_follow_stream(analysis: CaptureAnalysis) -> int | None:
    """
    Show the conversation of one TCP stream clearly without gibberish, like
    Wireshark's Follow HTTP Stream / Follow TCP Stream.

    Returns the id of the chosen stream (None if the capture has no TCP),
    because the Ask AI tab uses it as "the selected stream".
    """
    if not analysis.streams:
        st.info("No TCP streams in this capture.")
        return None

    labels = {_stream_dropdown_label(s, analysis): s.stream_id for s in analysis.streams.values()}
    # Start on the first stream that contains HTTP - that is the most readable one.
    http_streams = {tx.stream_id for tx in analysis.transactions}
    default = next((i for i, stream_id in enumerate(labels.values()) if stream_id in http_streams), 0)
    label = st.selectbox("Select a TCP stream (this is also 'the selected stream' for the Ask AI tab)",
                         list(labels), index=default)
    stream = analysis.streams[labels[label]]

    stream_txs = [tx for tx in analysis.transactions if tx.stream_id == stream.stream_id]
    stream_snis = [h["sni"] for h in analysis.tls_hellos if h["stream"] == stream.stream_id]
    is_tls = bool(stream_snis) or 443 in (stream.client[1], stream.server[1]) or any(
        p["protocol"] == "TLS" and p["stream"] == stream.stream_id for p in analysis.packets
    )

    c2s_bytes = sum(len(seg.payload) for seg in stream.segments["c2s"])
    s2c_bytes = sum(len(seg.payload) for seg in stream.segments["s2c"])
    stream_type = "HTTP (Cleartext)" if stream_txs else ("TLS / HTTPS (Encrypted)" if is_tls else "TCP")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Stream Protocol", stream_type)
    m2.metric("Packets (Frames)", f"{len(stream.frames)} ({stream.frames[0]}–{stream.frames[-1]})")
    m3.metric("Client → Server Payload", f"{c2s_bytes} B")
    m4.metric("Server → Client Payload", f"{s2c_bytes} B")
    st.caption(f"Client: `{stream.client[0]}:{stream.client[1]}`  ↔  "
               f"Server: `{stream.server[0]}:{stream.server[1]}`  ·  "
               f"Total wire bytes: {stream.total_bytes} B  ·  "
               f"Duration: {stream.end_time - stream.start_time:.3f} s")

    view_mode = st.segmented_control(
        "Stream view mode",
        ["Decoded Stream (Clear View)", "TCP Segments (Packet-by-Packet)", "Hex + ASCII Dump"],
        default="Decoded Stream (Clear View)",
        required=True,
        key="follow_stream_view_mode",
    )

    st.markdown(f"<span style='color:{COLOR_CLIENT};font-weight:bold'>■ Client → Server "
                f"({stream.client[0]}:{stream.client[1]})</span> &nbsp;&nbsp; "
                f"<span style='color:{COLOR_SERVER};font-weight:bold'>■ Server → Client "
                f"({stream.server[0]}:{stream.server[1]})</span>", unsafe_allow_html=True)

    if view_mode == "Decoded Stream (Clear View)":
        if stream_txs:
            _render_decoded_http_stream(stream, stream_txs)
        elif is_tls:
            _render_decoded_tls_stream(stream, analysis, stream_snis)
        else:
            _render_decoded_tcp_stream(stream, analysis)
    elif view_mode == "TCP Segments (Packet-by-Packet)":
        _render_tcp_segments_view(stream, analysis)
    else:
        _render_hex_stream_view(stream)

    return stream.stream_id


def _render_stream_box(title: str, body_text: str, color: str, badges: list[str] | None = None) -> None:
    """Render one colored client or server message block inside Follow Stream."""
    badge_html = ""
    if badges:
        pills = " ".join(
            f"<span style='background:#f0f2f6;color:#333;padding:2px 8px;border-radius:10px;"
            f"font-size:11px;margin-right:6px'>{html.escape(b)}</span>"
            for b in badges
        )
        badge_html = f"<div style='margin:4px 0 6px 0'>{pills}</div>"
    st.markdown(
        f"<div style='border-left:4px solid {color};background:rgba(128,128,128,0.04);"
        f"padding:10px 14px;margin:8px 0;border-radius:4px'>"
        f"<div style='color:{color};font-weight:bold;font-size:13px'>{html.escape(title)}</div>"
        f"{badge_html}"
        f"<pre style='color:{color};white-space:pre-wrap;word-break:break-word;font-family:monospace;"
        f"font-size:12.5px;margin:4px 0 0 0;background:transparent;border:none;padding:0'>"
        f"{html.escape(body_text)}</pre></div>",
        unsafe_allow_html=True,
    )


def _render_decoded_http_stream(stream: TcpStream, stream_txs: list[HttpTransaction]) -> None:
    """
    Render an HTTP stream like Wireshark's 'Follow HTTP Stream':
    reassembled TCP segments, chunked transfer decoded, and gzip/deflate decompressed.
    """
    st.info(
        "📖 **Follow HTTP Stream (Sections 16–18):** TCP segments have been reassembled in sequence order, "
        "duplicate retransmissions ignored, and HTTP bodies de-chunked and decompressed so the full "
        "client ↔ server conversation is readable in one continuous view."
    )
    for tx in stream_txs:
        req = tx.request
        req_badges = [f"Frame {req.last_frame}" if len(req.frames) == 1 else f"Frames {req.frames}",
                      fmt_time(req.last_time)]
        req_display = req.raw_headers
        if req.body:
            body_str, _ = _format_body_for_display(req.body, req.headers.get("content-type", ""))
            req_display += "\r\n\r\n" + body_str
        _render_stream_box(
            f"📤 Client → Server  |  Transaction #{tx.tx_id} Request ({req.method} {req.uri})",
            req_display,
            COLOR_CLIENT,
            req_badges,
        )

        resp = tx.response
        if resp is None:
            _render_stream_box(
                f"📥 Server → Client  |  Transaction #{tx.tx_id} Response",
                "[No HTTP response found in the capture for this request]",
                COLOR_SERVER,
            )
            continue

        resp_badges = [
            f"Frame {resp.last_frame}" if len(resp.frames) == 1 else f"Reassembled from {len(resp.frames)} TCP segments: frames {resp.frames}",
            fmt_time(resp.last_time),
            f"Response time: {tx.response_time * 1000:.2f} ms",
        ]
        if "chunked" in resp.headers.get("transfer-encoding", "").lower():
            resp_badges.append("Transfer-Encoding: chunked (decoded)")
        if resp.headers.get("content-encoding"):
            resp_badges.append(f"Content-Encoding: {resp.headers['content-encoding']} (decompressed)")

        decoded = decode_body(resp)
        resp_display = resp.raw_headers
        if decoded:
            body_str, _ = _format_body_for_display(decoded, resp.headers.get("content-type", ""))
            resp_display += "\r\n\r\n" + body_str
        _render_stream_box(
            f"📥 Server → Client  |  Transaction #{tx.tx_id} Response ({resp.status_code} {resp.reason})",
            resp_display,
            COLOR_SERVER,
            resp_badges,
        )


def _render_decoded_tls_stream(stream: TcpStream, analysis: CaptureAnalysis, snis: list[str]) -> None:
    """
    Render an encrypted TLS / HTTPS stream clearly: explain why application data
    is not plaintext, and decode the TCP handshake + TLS records (ClientHello SNI, etc.).
    """
    sni_text = f" (Server Name Indication / SNI: **{', '.join(snis)}**)" if snis else ""
    st.warning(
        f"🔒 **Encrypted TLS / HTTPS Stream{sni_text}:** Unlike HTTP, the application payload in HTTPS "
        "is encrypted with TLS, so raw payload bytes are binary ciphertext rather than plain text. "
        "Below is the decoded packet and TLS record timeline showing everything visible on the wire."
    )
    for frame_no in stream.frames:
        pkt_rec = analysis.frame(frame_no)
        detail = analysis.frame_details(frame_no)
        if not pkt_rec or not detail:
            continue
        is_c2s = (pkt_rec["src"], pkt_rec["sport"]) == stream.client
        color = COLOR_CLIENT if is_c2s else COLOR_SERVER
        direction_title = "📤 Client → Server" if is_c2s else "📥 Server → Client"
        payload = detail["payload_bytes"]

        if payload and _looks_like_tls_or_stream_payload(payload):
            tls_recs = describe_tls_payload(payload)
            if tls_recs:
                lines = [f"• {r['summary']}" for r in tls_recs]
                if len(snis) and any("ClientHello" in r["summary"] for r in tls_recs):
                    lines.append("  ↳ Cleartext domain leaked in TLS ClientHello SNI extension!")
                if any("Application Data" in r["content_type"] for r in tls_recs):
                    lines.append("  ↳ Payload is TLS-encrypted ciphertext (HTTP URL, headers & body are hidden).")
                text = "\n".join(lines)
            else:
                text = f"TLS Encrypted Continuation Segment ({len(payload)} bytes of ciphertext)"
        else:
            text = f"TCP Control Packet: {pkt_rec['info']}"

        _render_stream_box(
            f"{direction_title}  |  Frame {frame_no} ({fmt_time(pkt_rec['time'])}, {pkt_rec['length']} bytes on wire)",
            text,
            color,
        )


def _looks_like_tls_or_stream_payload(payload: bytes) -> bool:
    return bool(payload)


def _render_decoded_tcp_stream(stream: TcpStream, analysis: CaptureAnalysis) -> None:
    """Render a non-HTTP, non-TLS TCP stream cleanly without gibberish."""
    all_segments = sorted(
        [("c2s", seg) for seg in stream.segments["c2s"]] +
        [("s2c", seg) for seg in stream.segments["s2c"]],
        key=lambda item: item[1].frame,
    )
    if not all_segments:
        st.info("This TCP stream contains only handshake / control packets (SYN / ACK / FIN) with 0 payload bytes.")
        _render_tcp_segments_view(stream, analysis)
        return

    for direction, seg in all_segments:
        color = COLOR_CLIENT if direction == "c2s" else COLOR_SERVER
        title = ("📤 Client → Server" if direction == "c2s" else "📥 Server → Client") + f"  |  Frame {seg.frame}"
        if is_probably_binary(seg.payload):
            text = (f"[Binary TCP Payload — {len(seg.payload)} bytes]\n"
                    f"{format_hex_dump(seg.payload, max_bytes=512)}")
        else:
            text = seg.payload.decode("utf-8", "replace")[:MAX_SEGMENT_CHARS]
        _render_stream_box(title, text, color, [fmt_time(seg.time), f"{len(seg.payload)} payload bytes"])


def _render_tcp_segments_view(stream: TcpStream, analysis: CaptureAnalysis) -> None:
    """
    Show every packet in the stream in arrival order, highlighting TCP flags,
    relative sequence numbers, retransmissions and out-of-order segments.
    """
    st.caption("Every packet in this TCP stream in arrival order (including handshake, ACKs, retransmissions, and out-of-order segments):")
    rows = []
    for frame_no in stream.frames:
        pkt_rec = analysis.frame(frame_no)
        detail = analysis.frame_details(frame_no)
        if not pkt_rec or not detail:
            continue
        is_c2s = (pkt_rec["src"], pkt_rec["sport"]) == stream.client
        direction = "Client → Server" if is_c2s else "Server → Client"
        tcp_layer = next((ly for ly in detail["layers"] if ly["name"].startswith("Transmission Control Protocol")), None)
        tcp_fields = tcp_layer["fields"] if tcp_layer else {}
        payload = detail["payload_bytes"]
        if not payload:
            preview = "(no payload — TCP control/ACK)"
        elif is_probably_binary(payload):
            tls_recs = describe_tls_payload(payload)
            if tls_recs:
                preview = "; ".join(r["summary"] for r in tls_recs)
            else:
                preview = f"[Binary: {len(payload)} B] {clean_ascii(payload, max_chars=80)}"
        else:
            preview = clean_ascii(payload, max_chars=120).replace("\r\n", " ↵ ")
        rows.append({
            "frame": frame_no,
            "direction": direction,
            "protocol": pkt_rec["protocol"],
            "flags": tcp_fields.get("Flags", ""),
            "seq (rel)": tcp_fields.get("Sequence Number (relative)", tcp_fields.get("Sequence Number (raw)", "")),
            "payload (B)": len(payload),
            "tcp status": tcp_fields.get("TCP Analysis Flag", "OK"),
            "decoded preview": preview,
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def _render_hex_stream_view(stream: TcpStream) -> None:
    """Render each payload segment in the stream as a Wireshark-style Hex + ASCII dump."""
    segments = sorted(
        [("c2s", seg) for seg in stream.segments["c2s"]] +
        [("s2c", seg) for seg in stream.segments["s2c"]],
        key=lambda item: item[1].frame,
    )
    if not segments:
        st.info("No payload bytes in this stream (only TCP handshake/ACKs).")
        return
    for direction, seg in segments:
        color = COLOR_CLIENT if direction == "c2s" else COLOR_SERVER
        title = ("📤 Client → Server" if direction == "c2s" else "📥 Server → Client") + (
            f"  |  Frame {seg.frame} ({len(seg.payload)} bytes, seq={seg.seq})"
        )
        _render_stream_box(title, format_hex_dump(seg.payload, max_bytes=1024), color, [fmt_time(seg.time)])


# --------------------------------------------------------------------------
# Tab: HTTP vs HTTPS (Sections 19-22 & Creative Feature)
# --------------------------------------------------------------------------

def render_http_vs_https(analysis: CaptureAnalysis, packets_df: pd.DataFrame) -> None:
    """Creative feature: what an observer can still see when the traffic is encrypted."""
    st.markdown("What can an observer on the network still see? This compares cleartext HTTP with TLS (HTTPS).")
    # A stream counts as TLS if it uses port 443 or a ClientHello was seen in it.
    sni_streams = {hello["stream"] for hello in analysis.tls_hellos}
    tls_streams = {stream_id for stream_id, s in analysis.streams.items()
                   if 443 in (s.server[1], s.client[1]) or stream_id in sni_streams}
    http_streams = {tx.stream_id for tx in analysis.transactions}   # a set: a keep-alive stream counts once
    http_bytes = sum(analysis.streams[stream_id].total_bytes for stream_id in http_streams)
    tls_bytes = sum(analysis.streams[stream_id].total_bytes for stream_id in tls_streams)

    c1, c2, c3 = st.columns(3)
    c1.metric("HTTP transactions (readable)", len(analysis.transactions))
    c2.metric("TLS / HTTPS streams", len(tls_streams))
    c3.metric("QUIC packets (UDP 443)", int((packets_df["protocol"] == "QUIC").sum()))
    st.table(pd.DataFrame([
        {"Information": "IP addresses & ports", "HTTP": "✅ visible", "HTTPS": "✅ visible"},
        {"Information": "Packet sizes & timing", "HTTP": "✅ visible", "HTTPS": "✅ visible"},
        {"Information": "Server name", "HTTP": "✅ Host header", "HTTPS": "⚠️ visible in SNI (ClientHello) and DNS"},
        {"Information": "URL path & parameters", "HTTP": "✅ visible", "HTTPS": "❌ encrypted"},
        {"Information": "Headers, cookies, User-Agent", "HTTP": "✅ visible", "HTTPS": "❌ encrypted"},
        {"Information": "Page content / form data", "HTTP": "✅ visible", "HTTPS": "❌ encrypted"},
    ]))

    if analysis.tls_hellos:
        st.markdown("**Server names leaked by TLS SNI in this capture**")
        st.dataframe(pd.DataFrame([{"frame": h["frame"], "time": fmt_time(h["time"]), "SNI": h["sni"],
                                    "server": f'{h["server"]}:{h["server_port"]}',
                                    "stream bytes": analysis.streams[h["stream"]].total_bytes}
                                   for h in analysis.tls_hellos]), hide_index=True, width="stretch")
    dns_queries = [d for d in analysis.dns_queries if not d["is_response"]]
    if dns_queries:
        st.markdown("**DNS queries (cleartext - reveal which sites were visited)**")
        st.dataframe(pd.DataFrame([{"frame": d["frame"], "time": fmt_time(d["time"]), "name": d["name"]}
                                   for d in dns_queries]), hide_index=True, width="stretch")
    if tls_bytes or http_bytes:
        fig = px.bar(pd.DataFrame([{"type": "HTTP streams", "bytes": http_bytes},
                                   {"type": "TLS streams", "bytes": tls_bytes}]), x="type", y="bytes")
        fig.update_layout(height=260, margin=dict(t=10, b=10))
        st.plotly_chart(fig, width="stretch")


# --------------------------------------------------------------------------
# Tab: Ask AI (Sections 30-34)
# --------------------------------------------------------------------------

def render_ask_ai(analysis: CaptureAnalysis, selected_stream: int | None, settings: AiSettings) -> None:
    """Free-text questions: ask the AI, verify its evidence and compare with the computed answer."""
    st.markdown("Ask a question in free text (English or Hebrew). The AI receives **only** the structured data "
                "extracted by Python (never the raw PCAP file). Every cited frame is checked against the capture, "
                "and where possible the answer is compared with a ground-truth value computed directly in Python.")
    if selected_stream is not None:
        st.caption(f"Selected stream (from the Follow Stream tab): **Stream {selected_stream}**")

    # The Q&A history belongs to one capture: start a new one when another file is loaded.
    if st.session_state.get("history_file") != analysis.file_name:
        st.session_state.history_file = analysis.file_name
        st.session_state.history = []

    # Clicking an example copies it into the question box (they share the "question" state key).
    st.caption("Click a sample question (or type your own below):")
    for column, example in zip(st.columns(len(EXAMPLE_QUESTIONS)), EXAMPLE_QUESTIONS):
        if column.button(example, width="stretch"):
            st.session_state.question = example
    question = st.text_area("Your question", key="question", height=80)

    if st.button("Ask", type="primary") and question.strip():
        with st.spinner(f"Asking {settings.provider}…"):
            result = ask_ai(question, analysis, selected_stream, provider=settings.provider,
                            api_key=settings.api_key, model=settings.model)
        local = local_answer(question, analysis, selected_stream)
        st.session_state.history.insert(0, {"question": question, "result": result, "local": local})   # newest first

    for item in st.session_state.history:
        _render_answer(item, analysis)

    if st.session_state.history:
        # export for the submission document (sections 33-34)
        st.download_button("⬇️ Download Q&A log (Markdown)", _qa_log_markdown(analysis, st.session_state.history),
                           file_name="ai_qa_log.md")

    st.divider()
    with st.expander("📊 Section 33: Ground-Truth Verification of the 5 Manual-Part Questions"):
        st.markdown("Below are the 5 benchmark questions from the manual part computed directly from the capture "
                    "(with exact frame evidence), so you can compare them directly against the AI's answers:")
        bench_rows = []
        for q_text in EXAMPLE_QUESTIONS:
            ans = local_answer(q_text, analysis, selected_stream)
            bench_rows.append({
                "Question": q_text,
                "Deterministic Answer (Python Ground Truth)": ans["answer"] if ans else "-",
                "Evidence Frames": str(ans["frames"]) if ans else "-",
            })
        st.table(pd.DataFrame(bench_rows))

    with st.expander("🛠️ Section 34: Documented Case of AI Inaccuracy & System/Prompt Fix"):
        st.markdown(
            "**1. What went wrong initially:**\n"
            "- When an HTTP response was split across multiple TCP segments (e.g., `GET /forms/post` in frames 7, 8, 10 "
            "with a retransmission in frame 9, or `POST /post` with out-of-order chunked segments in frames 22 and 23), "
            "an earlier version of the AI context did not explicitly distinguish between the *first* payload segment and "
            "the *completing* response frame.\n"
            "- As a result, when asked *'Which request was the slowest?'* or *'In which frame is the response?'*, the AI "
            "cited the first segment (frame 7) instead of the final reassembled frame (frame 10, which is how Wireshark "
            "numbers HTTP responses and computes `http.time`), and occasionally cited relative seconds (`0.178`) instead "
            "of the full timestamp, failing verification.\n\n"
            "**2. How we fixed the system and the prompt:**\n"
            "- **Parser & Context (`pcap_analyzer.py`, `ai_assistant.py`):** We pre-computed `request_frame` (`req.last_frame`), "
            "`response_frame` (`resp.last_frame` = the segment that completed the HTTP response, matching Wireshark), "
            "`response_time_s` (`resp.last_time - req.last_time`), and explicit formatted timestamps `request_time` and "
            "`response_time` in the JSON sent to the model.\n"
            "- **System Prompt (`SYSTEM_PROMPT`):** Added explicit rules requiring the model to compare `response_time_s` "
            "across *all* transactions, cite exact 1-based Wireshark frame numbers from the JSON without inventing frames, "
            "and copy the exact `time` strings as evidence timestamps.\n"
            "- **Structured Output & Verification (`ANSWER_SCHEMA`, `verify_evidence`, `local_answer`):** Enforced a strict "
            "JSON schema for `evidence` (`frame`, `timestamp`, `field`, `explanation`), verified every cited frame and "
            "timestamp against the capture, and cross-checked cited frames against Python ground truth (`local_answer`)."
        )


def _render_answer(item: dict, analysis: CaptureAnalysis) -> None:
    """One question with the AI answer, its verified evidence and the computed answer."""
    result, local = item["result"], item["local"]
    with st.container(border=True):
        st.markdown(f"**Q:** {item['question']}")
        st.caption(f"Answered by: {result.get('provider', '-')} in {result.get('seconds', '-')} s")
        if result.get("model_note"):
            st.info(result["model_note"])

        if "error" in result:
            st.error(result["error"])
        else:
            confidence = result.get("confidence", "low")
            st.markdown(f"**AI answer** (confidence: {CONFIDENCE_BADGES.get(confidence, confidence)})")
            st.write(result.get("answer", ""))
            if result.get("uncertainty_note"):
                st.caption(f"Uncertainty: {result['uncertainty_note']}")

            checked = verify_evidence(result.get("evidence") or [], analysis)
            if checked:
                evidence_df = pd.DataFrame(checked)
                evidence_df["status"] = evidence_df["status"].map(EVIDENCE_STATUS_LABELS)
                columns = ["frame", "timestamp", "real_time", "field", "explanation", "real_info", "status"]
                st.markdown("**Evidence** (checked against the capture)")
                # reindex: a column the model left out is shown empty instead of crashing
                st.dataframe(evidence_df.reindex(columns=columns), hide_index=True, width="stretch")
                unverified = [c for c in checked if c["status"] != "ok"]
                if unverified:
                    st.warning(f"{len(unverified)} evidence item(s) could not be verified - "
                               "treat this answer with care.")
            else:
                st.warning("The AI gave no evidence for this answer.")

        if local:
            st.markdown("**Computed directly from the capture (no AI):**")
            st.code(local["answer"] + (f"\nframes: {local['frames'][:MAX_FRAMES_SHOWN]}" if local["frames"] else ""))
            if "error" not in result:
                # Cross-check: did the AI point at any of the frames the direct computation found?
                ai_frames = {evidence_frame(e) for e in result.get("evidence") or []}
                overlap = ai_frames & set(local["frames"])
                if overlap:
                    st.success("The AI cited at least one of the frames found by the direct computation.")
                elif local["frames"]:
                    st.error("❗ The AI's evidence frames do not overlap the computed answer - possible mistake.")


def _qa_log_markdown(analysis: CaptureAnalysis, history: list[dict]) -> str:
    """Build the downloadable Q&A log (oldest question first)."""
    lines = ["# AI Q&A log", f"Capture: {analysis.file_name}", ""]
    for item in reversed(history):
        result, local = item["result"], item["local"]
        evidence = ", ".join(f"frame {evidence_frame(e)} ({e.get('field', '')})"
                             for e in result.get("evidence") or [] if isinstance(e, dict))
        lines += [f"## Q: {item['question']}",
                  f"Model: {result.get('provider', '-')}",
                  f"**AI:** {result.get('answer', result.get('error'))}",
                  f"Confidence: {result.get('confidence', '-')}",
                  f"Evidence: {evidence}",
                  f"**Computed:** {local['answer'] if local else 'n/a'}", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Tab: Packets (Interactive Filter + Full Wireshark-Style Packet Inspector)
# --------------------------------------------------------------------------

def render_packets(analysis: CaptureAnalysis, packets_df: pd.DataFrame) -> None:
    """Packet table with interactive filters and full Wireshark-style packet detail inspection."""
    f1, f2, f3, f4 = st.columns(4)
    protocols = f1.multiselect("Protocol", sorted(packets_df["protocol"].unique()))
    ip_filter = f2.text_input("IP address (src or dst)").strip()
    port_filter = f3.text_input("Port (src or dst)").strip()
    search_filter = f4.text_input("Search in Info / summary").strip()

    view = packets_df
    if protocols:
        view = view[view["protocol"].isin(protocols)]
    if ip_filter:
        view = view[view["src"].fillna("").str.contains(ip_filter, case=False, regex=False) |
                    view["dst"].fillna("").str.contains(ip_filter, case=False, regex=False)]
    if port_filter.isdigit():
        port = int(port_filter)
        view = view[(view["sport"] == port) | (view["dport"] == port)]
    elif port_filter:
        f3.caption("Port must be a number.")
    if search_filter:
        view = view[view["info"].fillna("").str.contains(search_filter, case=False, regex=False) |
                    view["protocol"].fillna("").str.contains(search_filter, case=False, regex=False)]

    st.caption(f"Showing {len(view)} of {len(packets_df)} packets — "
               "💡 **Click any row in the table below** (or use the packet selector) to inspect all details of that packet.")

    table_cols = ["frame", "rel_time", "src", "sport", "dst", "dport", "protocol", "length", "info", "stream"]
    selection_event = st.dataframe(
        view[table_cols],
        hide_index=True,
        width="stretch",
        on_select="rerun",
        selection_mode="single-row",
        key="packets_table_selection",
        column_config={"rel_time": st.column_config.NumberColumn("time (s)", format="%.6f")},
    )

    st.divider()
    st.subheader("🔍 Packet Details Inspector (All Layers, Fields & Bytes)")

    # Build packet options from the current filtered view (or all packets if the filter matched 0)
    source_df = view if not view.empty else packets_df
    packet_options = {
        int(row.frame): (f"Frame {int(row.frame)} [{row.protocol}] "
                         f"{row.src or '-'}{':' + str(int(row.sport)) if pd.notna(row.sport) else ''} → "
                         f"{row.dst or '-'}{':' + str(int(row.dport)) if pd.notna(row.dport) else ''} "
                         f"({int(row.length)} B) — {row.info}")
        for row in source_df.itertuples()
    }
    frame_list = list(packet_options.keys())

    # If the user clicked a row in the dataframe, sync the dropdown to that frame
    selected_rows = []
    if selection_event is not None and hasattr(selection_event, "selection"):
        selected_rows = selection_event.selection.get("rows", [])
    default_index = 0
    if selected_rows and 0 <= selected_rows[0] < len(frame_list):
        default_index = selected_rows[0]

    chosen_frame = st.selectbox(
        "Select a packet (Frame #) to view all its protocol layers, fields, decoded payload, and hex dump",
        options=frame_list,
        index=default_index,
        format_func=lambda fno: packet_options[fno],
    )

    _render_packet_details(analysis, chosen_frame)


def _render_packet_details(analysis: CaptureAnalysis, frame_no: int) -> None:
    """Render all protocol layers, header fields, decoded payload, and hex dump for `frame_no`."""
    detail = analysis.frame_details(frame_no)
    pkt_rec = analysis.frame(frame_no)
    if detail is None or pkt_rec is None:
        st.warning(f"No details available for frame {frame_no}.")
        return

    st.markdown(
        f"**Frame {frame_no}** · Protocol: `{pkt_rec['protocol']}` · "
        f"`{pkt_rec['src'] or '-'}` → `{pkt_rec['dst'] or '-'}` · "
        f"Length: `{pkt_rec['length']} bytes` · Time: `{fmt_time(pkt_rec['time'])}`"
    )

    left_col, right_col = st.columns([1.15, 1.0])

    with left_col:
        st.markdown("##### 📚 Protocol Layers & Fields (Wireshark Tree View)")
        with st.expander(f"▶ Frame {frame_no}: {pkt_rec['length']} bytes on wire", expanded=True):
            st.table(pd.DataFrame(
                [{"Field": k, "Value": str(v)} for k, v in detail["frame_info"].items()]
            ))

        for layer in detail["layers"]:
            with st.expander(f"▶ {layer['name']}", expanded=True):
                fields_df = pd.DataFrame(
                    [{"Field": k, "Value": str(v)} for k, v in layer["fields"].items()]
                )
                st.table(fields_df)

    with right_col:
        st.markdown("##### 📦 Decoded Payload & Raw Packet Bytes")
        http_info = detail.get("http_info")
        if http_info:
            with st.expander(
                f"🌐 Reassembled HTTP {http_info['role']} (tx {http_info['tx_id']}: {http_info['start_line']})",
                expanded=True,
            ):
                if len(http_info["frames"]) > 1:
                    st.caption(f"Assembled across {len(http_info['frames'])} TCP segments: "
                               f"frames {http_info['frames']} (completed in frame {http_info['last_frame']})")
                st.markdown("**HTTP Headers:**")
                st.code(http_info["raw_headers"])
                if http_info["decoded_body"]:
                    st.markdown(f"**Decoded HTTP Body ({len(http_info['decoded_body'])} bytes):**")
                    body_text, _ = _format_body_for_display(http_info["decoded_body"])
                    st.code(body_text)

        payload: bytes = detail["payload_bytes"]
        if payload:
            with st.expander(f"📄 This Packet's Application Payload ({len(payload)} bytes)", expanded=not bool(http_info)):
                if is_probably_binary(payload):
                    tls_recs = describe_tls_payload(payload)
                    if tls_recs:
                        st.caption("Decoded TLS Record(s) in this segment:")
                        for rec in tls_recs:
                            st.markdown(f"- `{rec['summary']}`")
                    else:
                        st.caption("Payload contains binary/compressed/encrypted bytes (shown in Hex + ASCII below):")
                    st.code(format_hex_dump(payload, max_bytes=1024))
                else:
                    st.markdown("**Readable ASCII / UTF-8 Text:**")
                    st.code(payload.decode("utf-8", "replace")[:MAX_SEGMENT_CHARS])
                    st.markdown("**Payload Hex + ASCII Dump:**")
                    st.code(format_hex_dump(payload, max_bytes=1024))
        else:
            st.info("This packet has no application payload (0 payload bytes — header/control packet only).")

        raw_bytes: bytes = detail["raw_bytes"]
        with st.expander(f"🔢 Full Packet Bytes — Hex + ASCII Dump ({len(raw_bytes)} bytes)", expanded=True):
            st.code(format_hex_dump(raw_bytes, max_bytes=2048))


# --------------------------------------------------------------------------
# Page entry point
# --------------------------------------------------------------------------

def main() -> None:
    """Draw the whole page. Called by app.py on every Streamlit run."""
    st.set_page_config(page_title="PCAP Dashboard V1", page_icon="📡", layout="wide")

    data, name = render_file_picker()
    settings = render_ai_settings()

    st.title("📡 PCAP Dashboard V1")
    if data is None:
        st.info("Upload a PCAP / PCAPNG file in the sidebar to begin.")
        return

    try:
        analysis = load_capture(hashlib.sha256(data).hexdigest(), data, name)
    except Exception as exc:  # Scapy raises many different errors for corrupt / unsupported files
        st.error(f"Could not read this file as PCAP/PCAPNG: {exc}")
        return
    if analysis.packet_count == 0:
        st.warning("The file contains no packets.")
        return

    # Tables shared by several tabs.
    packets_df = pd.DataFrame(analysis.packets)
    packets_df["rel_time"] = packets_df["time"] - analysis.start_time     # seconds since the first frame
    tx_df = pd.DataFrame([transaction_row(tx, analysis.start_time) for tx in analysis.transactions])

    overview, http, follow, https, ask, packets = st.tabs(
        ["Overview", "HTTP", "Follow Stream", "HTTP vs HTTPS", "Ask AI", "Packets"])
    with overview:
        render_overview(analysis, packets_df)
    with http:
        render_http(analysis, tx_df)
    with follow:
        selected_stream = render_follow_stream(analysis)
    with https:
        render_http_vs_https(analysis, packets_df)
    with ask:
        render_ask_ai(analysis, selected_stream, settings)
    with packets:
        render_packets(analysis, packets_df)
