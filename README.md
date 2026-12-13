# PCAP Dashboard V1

An automated network traffic analysis dashboard built in Python (with Scapy, Streamlit, Pandas, and Plotly) for **Assignment 1 (Wireshark, HTTP & AI)**.

Unlike a thin wrapper over Wireshark, **PCAP Dashboard V1** reads `.pcap` and `.pcapng` files directly, reassembles TCP streams (handling out-of-order segments and retransmissions), parses and decompresses HTTP/1.x requests and responses, extracts TLS `ClientHello` SNI and DNS records, lets you inspect every layer and byte of any packet, and answers free-text questions using AI with **verified frame and timestamp evidence**.

---

## 1. Installation

Requires **Python 3.10 or newer**.

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 2. Running the Dashboard

From the project root directory (`pcap-dashboard/`):

```bash
streamlit run app.py
```

The dashboard opens automatically in your browser at `http://localhost:8501`.

1. **Load a capture file:** In the left sidebar under **1. Capture file**, either upload any `.pcap` / `.pcapng` recording from Wireshark, or choose a capture from the `./samples/` dropdown (e.g., `synthetic_test.pcap`).
2. **Explore the tabs:** Navigate across **Overview**, **HTTP**, **Follow Stream**, **HTTP vs HTTPS**, **Ask AI**, and **Packets**.

### Configuring an AI API Key (for the *Ask AI* tab)

The dashboard supports three AI providers. Select your provider in the sidebar under **2. AI settings** and paste your API key (or set its environment variable before launching):

| Provider | Where to get an API key | Environment Variable | Default Model | Automatic Fallback Models |
|---|---|---|---|---|
| **Google Gemini** | `aistudio.google.com` | `GEMINI_API_KEY` | `gemini-2.5-flash` | `gemini-2.5-flash-lite`, `gemini-2.0-flash`, `gemini-3-flash-preview`, `gemini-2.5-pro` |
| **OpenAI** | `platform.openai.com` | `OPENAI_API_KEY` | `gpt-4.1-mini` | `gpt-4o-mini`, `gpt-4.1`, `gpt-4o`, `gpt-5-mini` |
| **Claude** | `console.anthropic.com` | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` | `claude-3-7-sonnet-latest`, `claude-3-5-sonnet-latest`, `claude-3-5-haiku-latest` |

- **Security:** API keys are stored only in session memory (`st.session_state`) and are never written to disk or committed to Git.
- **Automatic Model Fallback:** If a selected model is temporarily overloaded (`HTTP 503`), rate-limited (`429`), or unavailable on your account tier (`404`), the system automatically falls back to the next available model from that provider so your question is still answered immediately.
- **Works Without an API Key:** All tabs (**Overview**, **HTTP**, **Follow Stream**, **HTTP vs HTTPS**, **Packets**) work completely offline without any API key. In the **Ask AI** tab, the deterministic Python ground-truth engine (`local_answer`) still computes and displays the exact answers and frame evidence directly from the capture.

---

## 3. Project Structure & Architecture

```text
pcap-dashboard/
├── app.py                      # Entry point — run with `streamlit run app.py`
├── requirements.txt            # Python package dependencies
├── README.md                   # Installation, architecture, and requirement mapping
├── samples/
│   └── synthetic_test.pcap     # Synthetic test capture with known ground-truth answers
├── src/
│   ├── __init__.py
│   ├── pcap_analyzer.py        # Core packet parser, TCP reassembler, HTTP/TLS/DNS extractor
│   ├── ai_assistant.py         # AI context builder, multi-provider client & evidence verifier
│   └── dashboard.py            # Streamlit UI (one render_* function per tab)
└── tests/
    ├── __init__.py
    ├── make_test_pcap.py       # Script that builds samples/synthetic_test.pcap
    ├── test_pcap_analyzer.py   # Unit tests for packet parsing, TCP reassembly & HTTP matching
    └── test_ai_assistant.py    # Unit tests for AI context, evidence verification & fallback
```

### Data Flow Architecture

```mermaid
flowchart LR
    A["PCAP / PCAPNG File"] --> B["src/pcap_analyzer.py\nanalyze_pcap()"]
    B --> C["CaptureAnalysis\n• packets & packet_details\n• TcpStream reassembly\n• HttpTransaction matching\n• TLS SNI & DNS records"]
    C --> D["src/dashboard.py\n6 Interactive Tabs"]
    C --> E["src/ai_assistant.py\nbuild_context() -> JSON"]
    E --> F["LLM Provider\n(Gemini / OpenAI / Claude)"]
    F --> G["verify_evidence() &\nlocal_answer() Cross-Check"]
    G --> D
```

### Module & Code Breakdown

| File | Key Classes & Functions | Responsibility |
|---|---|---|
| `app.py` | `main()` | Minimal entry point that launches the Streamlit UI in `src/dashboard.py`. |
| `src/pcap_analyzer.py` | `CaptureAnalysis`, `TcpStream`, `HttpTransaction`, `HttpMessage`, `Segment`, `analyze_pcap()`, `_reassemble()`, `_parse_http_messages()`, `decode_body()`, `_extract_packet_detail()`, `format_hex_dump()` | **Pass 1:** Reads every packet with Scapy's `PcapReader`, classifies its top-level protocol, extracts full Wireshark-style layer-by-layer fields (`Ethernet II`, `ARP`, `IPv4`/`IPv6`, `TCP`, `UDP`, `ICMP`, `DNS`, `TLS`), tracks TCP streams, and parses TLS `ClientHello` SNI extensions and DNS queries/answers.<br>**Pass 2:** Reassembles each direction of every TCP stream in sequence-number order (dropping retransmissions and reordering out-of-order segments), parses HTTP/1.x headers, decodes `Transfer-Encoding: chunked`, decompresses `Content-Encoding: gzip / deflate / br`, pairs requests with responses, and attaches HTTP transaction metadata to every participating packet. |
| `src/ai_assistant.py` | `build_context()`, `ask_ai()`, `verify_evidence()`, `local_answer()`, `list_models()`, `SYSTEM_PROMPT`, `ANSWER_SCHEMA` | Converts the extracted `CaptureAnalysis` into a compact JSON dictionary (**never** sending the raw binary PCAP to the model). Queries Claude, OpenAI, or Gemini using structured JSON output (`answer`, `evidence`, `confidence`, `uncertainty_note`). Automatically verifies every cited frame and timestamp against the real capture (`verify_evidence`) and compares the AI's answer against a deterministic Python calculation (`local_answer`). |
| `src/dashboard.py` | `main()`, `render_overview()`, `render_http()`, `render_follow_stream()`, `render_http_vs_https()`, `render_ask_ai()`, `render_packets()` | Renders the Streamlit sidebar and the 6 interactive tabs. Strictly separates presentation from parsing/AI logic. |
| `tests/make_test_pcap.py` | `CaptureBuilder`, `build_packets()` | Generates a deterministic 23-packet capture (`samples/synthetic_test.pcap`) containing DNS, a 3-segment HTTP GET response with a TCP retransmission, a 404 response, a TLS `ClientHello` with SNI, and a keep-alive HTTP POST form submission with an out-of-order chunked response. |

---

## 4. Mapping to Assignment Requirements (Part C & Manual Part)

| Assignment Section | Requirement | Where It Is Implemented in the Dashboard |
|---|---|---|
| **23** | Choose a `PCAP` or `PCAPNG` file | Sidebar file uploader (`.pcap`, `.pcapng`, `.cap`) + `./samples/` selector (`render_file_picker` in `src/dashboard.py`). |
| **24** | Display packet count, start time, end time, and capture duration | **Overview** tab top metrics bar (`render_overview` in `src/dashboard.py`). |
| **25** | Display main endpoints and main protocols found | **Overview** tab: *Main endpoints* table (packets sent, received, total packets, total bytes) and *Protocol distribution* table. |
| **26** | Add at least one visual chart (traffic volume over time or protocol distribution) | **Overview** tab includes **both** a Protocol Distribution donut chart and a Traffic Volume Over Time stacked bar chart (plus a Response Time chart in the **HTTP** tab). |
| **27** | Automatically detect HTTP requests and matching responses | `_build_transactions()` in `src/pcap_analyzer.py` reassembles TCP streams and pairs each HTTP request with its corresponding final response (`status >= 200`), including across keep-alive connections. |
| **28** | For each transaction show Method, Host, URI, source/destination IPs & ports, Status Code, response time, and request/response frame numbers | **HTTP** tab transactions dataframe (`render_http` in `src/dashboard.py` & `transaction_row` in `src/pcap_analyzer.py`). |
| **29** | Select a transaction and view all its details (reproducing Manual Part sections 7–15) | **HTTP** tab transaction selector (`_render_request` & `_render_response`): shows how Request vs. Response is identified (Sec. 7), Method/Version/Host/URI/IPs/Ports/Client `User-Agent` headers (Sec. 8), Response frame & response time (Sec. 9), Status/Server/`Content-Type`/`Content-Length` (Sec. 10), TCP segment count & frame list (Sec. 11), and parsed URI Query String / POST Form parameters with their location (Sec. 12–14). |
| **16–18** | Follow HTTP / TCP Stream without binary gibberish | **Follow Stream** tab (`render_follow_stream`):<br>• **Decoded Stream (Clear View):** Displays reassembled, de-chunked, and decompressed HTTP conversations (Client → Server and Server → Client) or a decoded TLS record & TCP handshake timeline for encrypted HTTPS streams.<br>• **TCP Segments (Packet-by-Packet):** Shows every packet in arrival order with TCP flags, relative sequence numbers, and `Retransmission` / `Out-of-Order` badges.<br>• **Hex + ASCII Dump:** Classic 16-byte-per-line Wireshark hex dump. |
| **30–32** | Free-text AI questions supported by extracted data and verified evidence (`frames` & `timestamps`) | **Ask AI** tab (`render_ask_ai` & `src/ai_assistant.py`): accepts any question in Hebrew or English, sends only the extracted JSON context to the LLM, enforces `ANSWER_SCHEMA`, and verifies every cited frame and timestamp against the capture (`✅ verified`, `⚠️ time differs`, `❌ frame not found`). |
| **33** | Check at least 5 questions with known answers from the manual part and compare results | **Ask AI** tab includes 5 one-click benchmark questions, cross-checks every AI answer against `local_answer()`, displays an expandable **Section 33 Ground-Truth Verification Table**, and lets you export the full Q&A log as Markdown (`ai_qa_log.md`). |
| **34** | Document a case where the AI erred or was inaccurate and how the system/prompt was fixed | Documented both inside the **Ask AI** tab (*Section 34 expander*) and in Section 6 below. |
| **Creativity & Packet Inspection** | Add capabilities that genuinely help understand the capture | 1. **Full Wireshark-Style Packet Details Inspector (Packets tab):** Click any packet row or select any frame number to inspect every protocol layer (`Ethernet II`, `ARP`, `IPv4`/`IPv6`, `TCP`, `UDP`, `ICMP`, `DNS`, `TLS`, `HTTP`), all header fields, decoded payload, and a full Hex + ASCII dump.<br>2. **HTTP vs HTTPS Comparison Tab (Sections 19–22):** Side-by-side comparison table, extracted TLS `ClientHello` SNI server names, cleartext DNS queries, and HTTP vs. TLS byte volume chart.<br>3. **Automatic HTTP Error & Missing-Response Detection** and **AI Evidence Hallucination Guard**. |

---

## 5. Running the Unit Tests

The test suite runs offline (no API key or internet connection needed) and verifies packet parsing, TCP reassembly (out-of-order segments and retransmissions), chunked/compressed HTTP decoding, per-packet layer inspection, AI context serialization, evidence verification, deterministic answers, and automatic model fallback:

```bash
python -m unittest -v
```

To regenerate the synthetic test capture (`samples/synthetic_test.pcap`):

```bash
python -m tests.make_test_pcap samples/synthetic_test.pcap
```

---

## 6. AI Usage Documentation, Prompts & Section 34 Case Study

### System Prompt Sent to the AI Model (`src/ai_assistant.py`)

```text
You are a network traffic analyst helping a student understand a Wireshark capture.
You receive JSON data that a Python parser ALREADY extracted from a PCAP file. You never see raw packets.

Rules:
- Answer ONLY from the provided JSON. If the data does not contain the answer, say so plainly and set confidence to "low".
- Frame numbers are Wireshark frame numbers (1-based). Cite them exactly as they appear in the data; never invent frames.
- "response_time_s" is the time between the request frame and the response frame (like Wireshark's http.time).
- When the question is about the slowest/fastest request, compare response_time_s across ALL transactions, not just the first ones.
- Every claim should be backed by evidence: the frame(s), their timestamps (copy the "time" value given in the data) and the field you used.
- If "truncated" is true, mention that only part of the transactions were provided.
- Write the answer in the same language as the question (Hebrew question -> Hebrew answer). Keep it short and concrete.
```

### Section 34: Documented Case of AI Inaccuracy & How We Fixed It

- **The Problem Observed:**
  When an HTTP response was split across multiple TCP segments (such as `GET /forms/post` in `synthetic_test.pcap`, whose response spans frames `7`, `8`, and `10` with a retransmission in frame `9`, or `POST /post` whose chunked response segments arrive out of order in frames `22` and `23`), an initial version of the prompt and context caused two inaccuracies:
  1. When asked *"Which HTTP request was the slowest?"* or *"In which frame is the response?"*, the model cited the *first* payload segment (`frame 7`) instead of the segment that *completed* the HTTP response (`frame 10`, which is how Wireshark assigns the HTTP frame number and calculates `http.time`).
  2. The model sometimes cited relative seconds since the start of the capture (e.g. `0.178s`) instead of the frame's timestamp string, causing timestamp verification mismatches.
- **How We Fixed the System and Prompt:**
  1. **Parser & JSON Context (`src/pcap_analyzer.py`, `src/ai_assistant.py`):** We recorded both `frames` (all segments carrying the message) and `last_frame` (`max(covering)`, the final arriving segment that completes the HTTP message, matching Wireshark), pre-calculated `response_time_s = response.last_time - request.last_time`, and added explicit formatted timestamp fields (`request_time` and `response_time`) to each transaction in `build_context()`.
  2. **System Prompt (`SYSTEM_PROMPT`):** Added explicit rules instructing the model to use `response_time_s` across all transactions, cite exact 1-based Wireshark frame numbers from the JSON, and copy the exact timestamp strings provided in the JSON.
  3. **Evidence Verifier (`verify_evidence` & `local_answer`):** Built `verify_evidence()` to check every cited frame number and timestamp against the actual capture (accepting full timestamps, clock times `HH:MM:SS.mmm`, or relative seconds within `2 ms`), and built `local_answer()` to cross-check that the AI's cited frames overlap the ground-truth frames computed directly in Python.
