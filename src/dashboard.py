"""
dashboard.py - the Streamlit user interface of PCAP Dashboard V1.

This module only DISPLAYS data: the parsing is done in pcap_analyzer.py and
the AI questions in ai_assistant.py. It is started from app.py (project root).

Streamlit re-runs main() from top to bottom after every user interaction,
so each render_* function simply draws its part of the page again.

Tabs:
  Overview        - packet count, times, endpoints, protocols, charts      (sections 23-26)
  HTTP            - automatic request/response matching + details          (sections 27-29)
  Follow Stream   - the whole TCP conversation as text
  HTTP vs HTTPS   - what is still visible in encrypted traffic             (creative feature)
  Ask AI          - free-text questions with verified evidence             (sections 30-34)
  Packets         - interactive packet filter
"""

from __future__ import annotations

import hashlib
import html
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pandas as pd
import plotly.express as px
import streamlit as st

from .ai_assistant import PROVIDERS, ask_ai, evidence_frame, list_models, local_answer, verify_evidence
from .pcap_analyzer import CaptureAnalysis, HttpTransaction, analyze_pcap, decode_body, fmt_time, transaction_row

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
    """Pick the default model if the key has it; otherwise the newest fast ("flash"/"mini") stable model."""
    if default in names:
        return default
    fast = (n for n in names if ("flash" in n or "mini" in n) and "preview" not in n and "lite" not in n)
    return next(fast, names[0])


# --------------------------------------------------------------------------
# Tab: Overview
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
        packet_count = Counter()
        byte_count = Counter()
        for p in analysis.packets:
            for address in (p["src"], p["dst"]):
                if address:
                    packet_count[address] += 1
                    byte_count[address] += p["length"]
        endpoints_df = pd.DataFrame([{"address": address, "packets": count, "bytes": byte_count[address]}
                                     for address, count in packet_count.most_common(MAX_ENDPOINTS)])
        st.dataframe(endpoints_df, hide_index=True, width="stretch")
    with right:
        st.markdown("**Protocol distribution**")
        proto_df = packets_df.groupby("protocol").agg(packets=("frame", "count"),
                                                      bytes=("length", "sum")).reset_index()
        fig = px.pie(proto_df, names="protocol", values="packets", hole=0.45)
        fig.update_layout(height=320, margin=dict(t=10, b=10, l=10, r=10))
        st.plotly_chart(fig, width="stretch")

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
# Tab: HTTP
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
    show_cols = ["tx", "method", "host", "uri", "src", "dst", "status", "response_time_s",
                 "request_frame", "response_frame", "response_segments", "stream"]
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
    chosen = st.selectbox("Select a transaction to see its details", list(labels))
    tx = labels[chosen]
    request_col, response_col = st.columns(2)
    with request_col:
        _render_request(tx)
    with response_col:
        _render_response(tx)


def _transaction_label(tx: HttpTransaction) -> str:
    """One-line description of a transaction for the selection box (unique thanks to the tx id)."""
    status = tx.response.status_code if tx.response else "no response"
    return f"tx {tx.tx_id}: {tx.request.method} {tx.request.headers.get('host', '')}{tx.request.uri} → {status}"


def _render_request(tx: HttpTransaction) -> None:
    """Request details: start line fields, addresses, parameters and raw headers."""
    req = tx.request
    st.markdown(f"#### Request — frame {req.last_frame}")
    st.write({"Method": req.method, "URI": req.uri, "HTTP version": req.version,
              "Host": req.headers.get("host", ""), "Source": f"{tx.client_ip}:{tx.client_port}",
              "Destination": f"{tx.server_ip}:{tx.server_port}", "Time": fmt_time(req.last_time),
              "User-Agent": req.headers.get("user-agent", "")})

    # Parameters can travel in two places: the query string (after "?") and the request body.
    query_params = parse_qsl(urlsplit(req.uri).query)
    if query_params:
        st.markdown("**Query-string parameters** (inside the URI)")
        st.table(pd.DataFrame(query_params, columns=["name", "value"]))
    if req.body:
        body_text = req.body.decode("utf-8", "replace")
        if "application/x-www-form-urlencoded" in req.headers.get("content-type", ""):
            st.markdown("**Form parameters** (in the request body)")
            st.table(pd.DataFrame(parse_qsl(body_text), columns=["name", "value"]))
        else:
            st.code(body_text[:MAX_BODY_CHARS])
    with st.expander("Raw request headers"):
        st.code(req.raw_headers)


def _render_response(tx: HttpTransaction) -> None:
    """Response details: status, server headers, response time, TCP segments and body."""
    req, resp = tx.request, tx.response
    if resp is None:
        st.markdown("#### Response")
        st.error("No response found in the capture for this request.")
        return

    st.markdown(f"#### Response — frame {resp.last_frame}")
    st.write({"Status": f"{resp.status_code} {resp.reason}", "Server IP": tx.server_ip,
              "Server header": resp.headers.get("server", "(not present)"),
              "Content-Type": resp.headers.get("content-type", "(not present)"),
              "Content-Length": resp.headers.get("content-length", "(not present)"),
              "Response time": f"{tx.response_time * 1000:.2f} ms (frame {req.last_frame} → {resp.last_frame})",
              "TCP segments": f"{len(resp.frames)} → frames {resp.frames}"})
    with st.expander("Raw response headers"):
        st.code(resp.raw_headers)
    body = decode_body(resp)
    if body:
        with st.expander(f"Response body ({len(body)} bytes)"):
            st.code(body.decode("utf-8", "replace")[:MAX_BODY_CHARS])


# --------------------------------------------------------------------------
# Tab: Follow Stream
# --------------------------------------------------------------------------

def render_follow_stream(analysis: CaptureAnalysis) -> int | None:
    """
    Show the conversation of one TCP stream, like Wireshark's Follow Stream.

    Returns the id of the chosen stream (None if the capture has no TCP),
    because the Ask AI tab uses it as "the selected stream".
    """
    labels = {f"Stream {s.stream_id}: {s.client[0]}:{s.client[1]} ↔ {s.server[0]}:{s.server[1]} "
              f"({len(s.frames)} pkts)": s.stream_id for s in analysis.streams.values()}
    if not labels:
        st.info("No TCP streams in this capture.")
        return None

    # Start on the first stream that contains HTTP - that is the interesting one.
    http_streams = {tx.stream_id for tx in analysis.transactions}
    default = next((i for i, stream_id in enumerate(labels.values()) if stream_id in http_streams), 0)
    label = st.selectbox("TCP stream (this is also 'the selected stream' for the AI tab)", list(labels), index=default)
    stream = analysis.streams[labels[label]]
    st.caption(f"Frames {stream.frames[0]}–{stream.frames[-1]} · {stream.total_bytes} bytes · "
               f"{stream.end_time - stream.start_time:.3f} s")

    # Show the segments of both directions in arrival (frame) order.
    segments = sorted([("c2s", seg) for seg in stream.segments["c2s"]] +
                      [("s2c", seg) for seg in stream.segments["s2c"]], key=lambda item: item[1].frame)
    seen_seq = {"c2s": set(), "s2c": set()}
    blocks = []
    for direction, seg in segments:
        if seg.seq in seen_seq[direction]:
            continue                                # same sequence number again = retransmission
        seen_seq[direction].add(seg.seq)
        text = seg.payload.decode("utf-8", "replace")
        # replace non-printable bytes with "." and escape HTML so the payload cannot inject markup
        printable = "".join(ch if ch.isprintable() or ch in "\r\n\t" else "." for ch in text)[:MAX_SEGMENT_CHARS]
        color = COLOR_CLIENT if direction == "c2s" else COLOR_SERVER
        blocks.append(f'<div style="color:{color};white-space:pre-wrap;font-family:monospace;'
                      f'font-size:12px;border-left:3px solid {color};padding-left:8px;margin:4px 0">'
                      f'<b>[frame {seg.frame}]</b>\n{html.escape(printable)}</div>')

    st.markdown(f"<span style='color:{COLOR_CLIENT}'>■ client → server</span> &nbsp; "
                f"<span style='color:{COLOR_SERVER}'>■ server → client</span>", unsafe_allow_html=True)
    st.markdown("".join(blocks) or "_No payload in this stream (only handshake/ACKs)._", unsafe_allow_html=True)
    return stream.stream_id


# --------------------------------------------------------------------------
# Tab: HTTP vs HTTPS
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
# Tab: Ask AI
# --------------------------------------------------------------------------

def render_ask_ai(analysis: CaptureAnalysis, selected_stream: int | None, settings: AiSettings) -> None:
    """Free-text questions: ask the AI, verify its evidence and compare with the computed answer."""
    st.markdown("Ask a question in free text (English or Hebrew). The AI receives only the data extracted above. "
                "Every cited frame is checked against the capture, and where possible the answer is compared "
                "with a value computed directly in Python.")
    if selected_stream is not None:
        st.caption(f"Selected stream (from the Follow Stream tab): {selected_stream}")

    # The Q&A history belongs to one capture: start a new one when another file is loaded.
    if st.session_state.get("history_file") != analysis.file_name:
        st.session_state.history_file = analysis.file_name
        st.session_state.history = []

    # Clicking an example copies it into the question box (they share the "question" state key).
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
# Tab: Packets
# --------------------------------------------------------------------------

def render_packets(packets_df: pd.DataFrame) -> None:
    """Packet table with interactive filters (protocol, IP address, port)."""
    f1, f2, f3 = st.columns(3)
    protocols = f1.multiselect("Protocol", sorted(packets_df["protocol"].unique()))
    ip_filter = f2.text_input("IP address (src or dst)").strip()
    port_filter = f3.text_input("Port (src or dst)").strip()

    view = packets_df
    if protocols:
        view = view[view["protocol"].isin(protocols)]
    if ip_filter:
        view = view[(view["src"] == ip_filter) | (view["dst"] == ip_filter)]
    if port_filter.isdigit():
        port = int(port_filter)
        view = view[(view["sport"] == port) | (view["dport"] == port)]
    elif port_filter:
        f3.caption("Port must be a number.")

    st.caption(f"{len(view)} of {len(packets_df)} packets")
    st.dataframe(view[["frame", "rel_time", "src", "sport", "dst", "dport", "protocol", "length", "info", "stream"]],
                 hide_index=True, width="stretch",
                 column_config={"rel_time": st.column_config.NumberColumn("time (s)", format="%.6f")})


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
        render_packets(packets_df)
