"""
ai_assistant.py - answers free-text questions about the capture.

Important design rule (from the assignment): the PCAP file itself is NEVER
sent to the model. Only the data that pcap_analyzer.py already extracted is
sent (summary, HTTP transactions, streams, DNS, TLS SNI), as JSON.

Three providers are supported (Claude, OpenAI, Google Gemini). All of them
get the same system prompt, the same context and the same answer schema, so
the rest of the dashboard does not care which one answered.

Every answer is then double-checked:
  1. verify_evidence() - every frame the AI cites must exist in the capture,
     and its timestamp must match the real frame time.
  2. local_answer()    - for the common question types (slowest request,
     status codes, requests per host, selected stream) the answer is also
     computed directly in Python, so it can be compared with the AI answer.

Public API:
    PROVIDERS, ask_ai(), list_models(), verify_evidence(), local_answer()
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter

import anthropic
import httpx2  # HTTP library used by the google-genai SDK (needed for its timeout errors)
import openai
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

from urllib.parse import parse_qsl, urlsplit

from .pcap_analyzer import CaptureAnalysis, HttpTransaction, decode_body, fmt_time, is_probably_binary, transaction_row

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

# Supported AI providers: default model + the environment variable each SDK reads its key from.
# The model can be changed in the dashboard sidebar.
PROVIDERS = {
    "Claude": {"default_model": "claude-sonnet-4-5", "env_var": "ANTHROPIC_API_KEY"},
    "OpenAI": {"default_model": "gpt-4.1-mini", "env_var": "OPENAI_API_KEY"},
    "Google Gemini": {"default_model": "gemini-2.5-flash", "env_var": "GEMINI_API_KEY"},
}

# Fallback chains used automatically when a chosen model is overloaded (503/529),
# rate-limited (429), or not available on the user's tier (404).
GEMINI_FALLBACK_MODELS = (
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
    "gemini-3-flash-preview",
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-2.5-pro",
    "gemini-flash-latest",
)
OPENAI_FALLBACK_MODELS = (
    "gpt-4.1-mini",
    "gpt-4o-mini",
    "gpt-4.1",
    "gpt-4o",
    "gpt-5-mini",
    "gpt-5",
)
CLAUDE_FALLBACK_MODELS = (
    "claude-sonnet-4-5",
    "claude-3-7-sonnet-latest",
    "claude-3-5-sonnet-latest",
    "claude-3-5-haiku-latest",
    "claude-opus-4-1",
)
TIMEOUT_S = 90                         # give up on a provider after this many seconds
MAX_RETRIES = 1                        # automatic SDK retries on network errors
MAX_OUTPUT_TOKENS = 16000              # upper bound for the length of an answer
MAX_TRANSACTIONS_IN_CONTEXT = 300      # keep the prompt a reasonable size
MAX_ROWS_PER_SECTION = 200             # max streams / DNS / TLS entries in the context
MAX_BODY_PREVIEW = 400                 # characters of request/response body per transaction
TIME_TOLERANCE_S = 0.002               # how far a cited relative time may be from the real one

# Sub-strings of OpenAI model ids that are not chat models (filtered out of the model list).
OPENAI_NON_CHAT = ("audio", "realtime", "tts", "transcribe", "image", "search")

SYSTEM_PROMPT = """You are a network traffic analyst helping a student understand a Wireshark capture.
You receive JSON data that a Python parser ALREADY extracted from a PCAP file. You never see raw packets.

Rules:
- Answer ONLY from the provided JSON. If the data does not contain the answer, say so plainly and set confidence to "low".
- Frame numbers are Wireshark frame numbers (1-based). Cite them exactly as they appear in the data; never invent frames.
- "response_time_s" is the time between the request frame and the response frame (like Wireshark's http.time).
- When the question is about the slowest/fastest request, compare response_time_s across ALL transactions, not just the first ones.
- Every claim should be backed by evidence: the frame(s), their timestamps (copy the "time" value given in the data) and the field you used.
- If "truncated" is true, mention that only part of the transactions were provided.
- Write the answer in the same language as the question (Hebrew question -> Hebrew answer). Keep it short and concrete."""

# JSON schema every provider must follow (structured output), so the answer
# always has the parts the assignment asks for: answer, evidence, confidence.
ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "evidence": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "frame": {"type": "integer"},
                    "timestamp": {"type": "string"},
                    "field": {"type": "string"},
                    "explanation": {"type": "string"},
                },
                "required": ["frame", "timestamp", "field", "explanation"],
                "additionalProperties": False,
            },
        },
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "uncertainty_note": {"type": "string"},
    },
    "required": ["answer", "evidence", "confidence", "uncertainty_note"],
    "additionalProperties": False,
}


# --------------------------------------------------------------------------
# Context building
# --------------------------------------------------------------------------

def _preview(data: bytes) -> str:
    """Short text preview of an HTTP body (bodies can be huge; binary bodies are summarized cleanly)."""
    if not data:
        return ""
    if is_probably_binary(data):
        return f"[binary body, {len(data)} bytes]"
    text = data.decode("utf-8", "replace")
    return text[:MAX_BODY_PREVIEW] + ("…" if len(text) > MAX_BODY_PREVIEW else "")


def build_context(analysis: CaptureAnalysis, selected_stream: int | None = None) -> dict:
    """Collect the extracted data into one JSON-serialisable dict for the model."""
    start = analysis.start_time or 0.0
    protocols = Counter(p["protocol"] for p in analysis.packets)
    endpoints = Counter()                           # packets sent + received per address
    for p in analysis.packets:
        for address in (p["src"], p["dst"]):
            if address:
                endpoints[address] += 1

    transactions = []
    for tx in analysis.transactions[:MAX_TRANSACTIONS_IN_CONTEXT]:
        row = transaction_row(tx, start)
        # absolute times, so the model can copy them as evidence timestamps
        row["request_time"] = fmt_time(tx.request.last_time)
        row["response_time"] = fmt_time(tx.response.last_time) if tx.response else None
        if tx.request.body:
            row["request_body"] = _preview(tx.request.body)
        if tx.response and tx.response.body:
            row["response_body_preview"] = _preview(decode_body(tx.response))
        transactions.append(row)

    streams = [{
        "stream": s.stream_id,
        "client": f"{s.client[0]}:{s.client[1]}",
        "server": f"{s.server[0]}:{s.server[1]}",
        "packets": len(s.frames),
        "bytes": s.total_bytes,
        "first_frame": s.frames[0],
        "last_frame": s.frames[-1],
        "duration_s": round(s.end_time - s.start_time, 6),
        "http_transactions": [tx.tx_id for tx in analysis.transactions if tx.stream_id == s.stream_id],
    } for s in analysis.streams.values()]

    packet_rows = [{
        "frame": p["frame"],
        "time": fmt_time(p["time"]),
        "protocol": p["protocol"],
        "src": f"{p['src']}:{p['sport']}" if p["sport"] is not None else p["src"],
        "dst": f"{p['dst']}:{p['dport']}" if p["dport"] is not None else p["dst"],
        "length": p["length"],
        "stream": p["stream"],
        "info": p["info"],
    } for p in analysis.packets[:MAX_ROWS_PER_SECTION]]

    context = {
        "file": analysis.file_name,
        "summary": {
            "packets": analysis.packet_count,
            "start_time": fmt_time(analysis.start_time),
            "end_time": fmt_time(analysis.end_time),
            "duration_s": round(analysis.duration, 6),
            "protocols": dict(protocols.most_common()),
            "top_endpoints": dict(endpoints.most_common(10)),
        },
        "http_transactions": transactions,
        "truncated": len(analysis.transactions) > MAX_TRANSACTIONS_IN_CONTEXT,
        "tcp_streams": streams[:MAX_ROWS_PER_SECTION],
        "packets": packet_rows,
        "dns": [{"frame": d["frame"], "time": fmt_time(d["time"]), "name": d["name"],
                 "response": d["is_response"], "answers": d["answers"]}
                for d in analysis.dns_queries[:MAX_ROWS_PER_SECTION]],
        "tls_client_hellos": [{"frame": h["frame"], "time": fmt_time(h["time"]), "sni": h["sni"],
                               "server": h["server"], "stream": h["stream"]}
                              for h in analysis.tls_hellos[:MAX_ROWS_PER_SECTION]],
    }
    if selected_stream is not None:
        context["selected_stream"] = selected_stream
    return context


# --------------------------------------------------------------------------
# Talking to the AI providers
# --------------------------------------------------------------------------

def ask_ai(question: str, analysis: CaptureAnalysis, selected_stream: int | None = None,
           provider: str = "Claude", api_key: str | None = None, model: str | None = None) -> dict:
    """
    Send the question + extracted context to the chosen provider.

    Returns {answer, evidence[], confidence, uncertainty_note} on success or
    {error: "..."} on failure - this function never raises for API problems.
    "provider" and "seconds" are always added (who answered and how long it took).
    With api_key=None the SDK reads the key from the provider's environment variable.
    """
    if provider not in PROVIDERS:
        return {"error": f"Unknown AI provider '{provider}'.", "provider": provider, "seconds": 0.0}

    context = build_context(analysis, selected_stream)
    stream_hint = (f"\nThe user currently selected TCP stream {selected_stream} in the dashboard; "
                   f"'the selected stream' means that one.") if selected_stream is not None else ""
    user_message = (f"Extracted capture data (JSON):\n```json\n{json.dumps(context, ensure_ascii=False)}\n```\n"
                    f"{stream_hint}\nQuestion: {question}")
    model = model or PROVIDERS[provider]["default_model"]
    ask = {"Claude": _ask_claude, "OpenAI": _ask_openai, "Google Gemini": _ask_gemini}[provider]

    started = time.monotonic()
    result = ask(user_message, api_key, model)
    if "error" not in result:
        result["prompt_chars"] = len(user_message)
    used_model = result.pop("actual_model", model)
    result["provider"] = f"{provider} ({used_model})"
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def list_models(provider: str, api_key: str | None) -> tuple[list[str], str | None]:
    """
    Ask the provider which models this API key can use.

    Returns (model names, error message or None). Model names change over
    time, so this is more reliable than a hard-coded default.
    """
    try:
        if provider == "OpenAI":
            client = openai.OpenAI(api_key=api_key, timeout=TIMEOUT_S)
            names = [m.id for m in client.models.list()
                     if m.id.startswith(("gpt-", "o")) and not any(word in m.id for word in OPENAI_NON_CHAT)]
        elif provider == "Google Gemini":
            client = genai.Client(api_key=api_key,
                                  http_options=genai_types.HttpOptions(timeout=TIMEOUT_S * 1000))
            # keep only text models that support generateContent
            names = [m.name.removeprefix("models/") for m in client.models.list()
                     if "generateContent" in (m.supported_actions or [])
                     and m.name.startswith("models/gemini") and "image" not in m.name and "tts" not in m.name]
        else:
            client = anthropic.Anthropic(api_key=api_key, timeout=TIMEOUT_S)
            names = [m.id for m in client.models.list()]
    except (anthropic.AuthenticationError, openai.AuthenticationError):
        return [], "The API key was rejected."
    except openai.APIStatusError as e:
        return [], f"API error {e.status_code}: {e.message}"
    except anthropic.APIError as e:
        return [], f"API error: {e}"
    except genai_errors.APIError as e:
        return [], f"API error {e.code}: {e.message}"
    except httpx2.HTTPError:
        return [], "Could not reach the API (check the internet connection)."
    except (TypeError, ValueError, openai.OpenAIError):
        # raised by the SDKs when no key was given and none is in the environment
        return [], "No API key - paste one first."
    return sorted(set(names), reverse=True), None   # newest version numbers first


def _parse_json_answer(text: str | None) -> dict:
    """All providers return the answer as JSON text that matches ANSWER_SCHEMA."""
    if not text:
        return {"error": "The model returned an empty answer."}
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL).strip()
    try:
        answer = json.loads(cleaned)
    except (json.JSONDecodeError, TypeError):
        return {"error": "The model returned an unreadable answer.", "raw": text}
    if not isinstance(answer, dict):
        return {"error": "The model returned an unreadable answer.", "raw": text}
    return answer


def _ask_claude(user_message: str, api_key: str | None, model: str) -> dict:
    """Ask Claude (Anthropic Messages API) with automatic fallback across Claude models."""
    try:
        client = anthropic.Anthropic(api_key=api_key, timeout=30, max_retries=0)
    except TypeError:
        return {"error": "No API key found - set ANTHROPIC_API_KEY or paste a key in the sidebar."}

    candidates = [model] + [m for m in CLAUDE_FALLBACK_MODELS if m != model]
    last_error = f"Claude model '{model}' was not available."
    schema_instruction = (
        f"{SYSTEM_PROMPT}\n\nRespond ONLY with a valid JSON object matching this schema:\n"
        f"{json.dumps(ANSWER_SCHEMA)}"
    )

    for candidate in candidates:
        try:
            response = client.messages.create(
                model=candidate,
                max_tokens=MAX_OUTPUT_TOKENS,
                system=schema_instruction,
                messages=[{"role": "user", "content": user_message}],
            )
            if response.stop_reason == "refusal":
                return {"error": "The model declined to answer this question."}
            text = next((block.text for block in response.content if block.type == "text"), "")
            parsed = _parse_json_answer(text)
            if "error" not in parsed:
                parsed["actual_model"] = candidate
                if candidate != model:
                    parsed["model_note"] = f"'{model}' was unavailable — answered with '{candidate}' instead."
                return parsed
            last_error = parsed["error"]
        except anthropic.AuthenticationError:
            return {"error": "Invalid API key (set ANTHROPIC_API_KEY or paste it in the sidebar)."}
        except TypeError:
            return {"error": "No API key found - set ANTHROPIC_API_KEY or paste a key in the sidebar."}
        except anthropic.APIConnectionError:
            return {"error": "Could not reach the Anthropic API (check the internet connection)."}
        except anthropic.APITimeoutError:
            last_error = f"Claude model '{candidate}' timed out."
        except anthropic.APIStatusError as e:
            last_error = f"API error {e.status_code} on '{candidate}': {e.message}"
            if e.status_code in (401, 403):
                return {"error": "Invalid or unauthorized Anthropic API key."}
            continue
    return {"error": last_error}


def _ask_openai(user_message: str, api_key: str | None, model: str) -> dict:
    """Ask an OpenAI chat model with automatic fallback across OpenAI models."""
    try:
        client = openai.OpenAI(api_key=api_key, timeout=30, max_retries=0)
    except openai.OpenAIError:
        return {"error": "No OpenAI API key found - set OPENAI_API_KEY or paste a key in the sidebar."}

    candidates = [model] + [m for m in OPENAI_FALLBACK_MODELS if m != model]
    last_error = f"OpenAI model '{model}' was not available."

    for candidate in candidates:
        try:
            extra = {"reasoning_effort": "low"} if candidate.startswith(("gpt-5", "o")) else {}
            response = client.chat.completions.create(
                model=candidate,
                **extra,
                messages=[{"role": "system", "content": SYSTEM_PROMPT},
                          {"role": "user", "content": user_message}],
                response_format={"type": "json_schema",
                                 "json_schema": {"name": "pcap_answer", "schema": ANSWER_SCHEMA, "strict": True}},
            )
            message = response.choices[0].message
            if getattr(message, "refusal", None):
                return {"error": f"The model declined to answer: {message.refusal}"}
            parsed = _parse_json_answer(message.content)
            if "error" not in parsed:
                parsed["actual_model"] = candidate
                if candidate != model:
                    parsed["model_note"] = f"'{model}' was unavailable — answered with '{candidate}' instead."
                return parsed
            last_error = parsed["error"]
        except openai.AuthenticationError:
            return {"error": "Invalid OpenAI API key."}
        except openai.APIConnectionError:
            return {"error": "Could not reach the OpenAI API (check the internet connection)."}
        except openai.APITimeoutError:
            last_error = f"OpenAI model '{candidate}' timed out."
        except openai.APIStatusError as e:
            last_error = f"OpenAI API error {e.status_code} on '{candidate}': {e.message}"
            if e.status_code in (401,):
                return {"error": "Invalid OpenAI API key."}
            continue
        except openai.OpenAIError as e:
            last_error = f"OpenAI error: {e}"
            break
    return {"error": last_error}


def _gemini_config(candidate: str, use_thinking: bool = True) -> genai_types.GenerateContentConfig:
    """Build GenerateContentConfig tailored to the specific Gemini model version."""
    kwargs: dict = {
        "system_instruction": SYSTEM_PROMPT,
        "response_mime_type": "application/json",
        "response_json_schema": ANSWER_SCHEMA,
    }
    if use_thinking:
        if candidate.startswith("gemini-3"):
            kwargs["thinking_config"] = genai_types.ThinkingConfig(thinking_level="low")
        elif candidate.startswith("gemini-2.5") and "pro" not in candidate:
            kwargs["thinking_config"] = genai_types.ThinkingConfig(thinking_budget=0)
    return genai_types.GenerateContentConfig(**kwargs)


def _ask_gemini(user_message: str, api_key: str | None, model: str) -> dict:
    """
    Ask a Google Gemini model and return the parsed answer or {error}.

    If the selected model is overloaded (503/504), rate-limited (429), or retired (404),
    automatically falls back across GEMINI_FALLBACK_MODELS without wasting time retrying
    the same overloaded model.
    """
    try:
        # attempts=1 stops the SDK from sleeping 7s on an overloaded 503 model before we switch models
        http_options = genai_types.HttpOptions(
            timeout=25_000,
            retry_options=genai_types.HttpRetryOptions(attempts=1),
        )
        client = genai.Client(api_key=api_key, http_options=http_options)
    except ValueError:
        return {"error": "No Google API key found - set GEMINI_API_KEY or paste a key in the sidebar."}

    candidates = [model] + [m for m in GEMINI_FALLBACK_MODELS if m != model]
    last_error = f"Gemini model '{model}' was not available."

    for candidate in candidates:
        for use_thinking in (True, False):
            try:
                response = client.models.generate_content(
                    model=candidate,
                    contents=user_message,
                    config=_gemini_config(candidate, use_thinking=use_thinking),
                )
                if not response.text:
                    last_error = f"Gemini model '{candidate}' returned an empty answer."
                    break
                parsed = _parse_json_answer(response.text)
                if "error" not in parsed:
                    parsed["actual_model"] = candidate
                    if candidate != model:
                        parsed["model_note"] = (
                            f"'{model}' was overloaded or unavailable — automatically answered with '{candidate}'."
                        )
                    return parsed
                last_error = parsed["error"]
                break
            except ValueError:
                return {"error": "No Google API key found - set GEMINI_API_KEY or paste a key in the sidebar."}
            except genai_errors.ClientError as e:
                msg_lower = str(e.message).lower()
                if "api_key_invalid" in msg_lower or "api key not valid" in msg_lower or e.code in (401, 403):
                    return {"error": "Invalid Google API key — please check the key pasted in the sidebar."}
                if e.code == 400 and use_thinking:
                    # This model does not accept thinking_config -> retry same model once without it
                    continue
                if e.code == 404:
                    suggested = re.search(r"use models/([\w.\-]+)", str(e.message))
                    if suggested and suggested.group(1) not in candidates:
                        candidates.append(suggested.group(1))
                last_error = f"Gemini API error {e.code} on '{candidate}': {e.message}"
                break
            except genai_errors.APIError as e:
                last_error = f"Gemini model '{candidate}' error {e.code}: {e.message}"
                break
            except httpx2.TimeoutException:
                last_error = f"Gemini model '{candidate}' timed out."
                break
            except httpx2.HTTPError:
                return {"error": "Could not reach the Gemini API (check the internet connection)."}

    return {"error": last_error}


# --------------------------------------------------------------------------
# Verification of the AI answer
# --------------------------------------------------------------------------

def evidence_frame(evidence_item: dict) -> int:
    """Frame number of one evidence item, or 0 (= no such frame) if it is missing / not a number."""
    try:
        return int(evidence_item.get("frame", 0))
    except (TypeError, ValueError, AttributeError):
        return 0


def verify_evidence(evidence: list[dict], analysis: CaptureAnalysis) -> list[dict]:
    """
    Check each frame the AI cited against the real capture.

    Returns a copy of every evidence item with three fields added:
      status    - "ok", "time-mismatch" or "missing-frame"
      real_time - the real capture time of that frame
      real_info - what the frame really contains
    """
    checked = []
    for ev in evidence:
        if not isinstance(ev, dict):
            continue                                    # malformed item - nothing to verify
        item = dict(ev)
        frame = analysis.frame(evidence_frame(ev))
        if frame is None:
            item["status"] = "missing-frame"
            item["real_time"] = "-"
            item["real_info"] = "frame does not exist in this capture"
        else:
            real = fmt_time(frame["time"])
            item["real_time"] = real
            item["real_info"] = f'{frame["protocol"]}: {frame["info"]}'
            # Accept the full time, only the clock part ("11:53:22.670"), or seconds since
            # the capture start. The length check stops a short string like "0" from matching.
            cited = str(ev.get("timestamp", "")).strip()
            text_match = len(cited) >= 8 and real.endswith(cited)
            item["status"] = "ok" if text_match or _same_time(cited, frame["time"], analysis) else "time-mismatch"
        checked.append(item)
    return checked


def _same_time(cited: str, real_epoch: float, analysis: CaptureAnalysis) -> bool:
    """True if `cited` is the frame's time given as seconds since the capture start."""
    try:
        value = float(re.sub(r"[^\d.]", "", cited))     # drop units such as "s"
    except ValueError:
        return False
    return abs(value - (real_epoch - (analysis.start_time or 0))) < TIME_TOLERANCE_S


# --------------------------------------------------------------------------
# Deterministic answers (ground truth for comparing with the AI)
# --------------------------------------------------------------------------

def _host(tx: HttpTransaction) -> str:
    """Lower-cased Host header of a transaction's request."""
    return tx.request.headers.get("host", "").lower()


def _has_any(text: str, keywords: tuple[str, ...]) -> bool:
    """True if at least one keyword appears in the text."""
    return any(word in text for word in keywords)


def _slowest_answer(txs: list[HttpTransaction]) -> dict:
    """The transaction with the largest response time."""
    answered = [t for t in txs if t.response]
    if not answered:
        return {"answer": "No HTTP transaction with a response was found.", "frames": []}
    t = max(answered, key=lambda tx: tx.response_time)
    return {"answer": f"Slowest: tx {t.tx_id} {t.request.method} {_host(t)}{t.request.uri} "
                      f"- {t.response_time * 1000:.1f} ms (status {t.response.status_code})",
            "frames": [t.request.last_frame, t.response.last_frame]}


def _fastest_answer(txs: list[HttpTransaction]) -> dict:
    """The transaction with the smallest response time."""
    answered = [t for t in txs if t.response]
    if not answered:
        return {"answer": "No HTTP transaction with a response was found.", "frames": []}
    t = min(answered, key=lambda tx: tx.response_time)
    return {"answer": f"Fastest: tx {t.tx_id} {t.request.method} {_host(t)}{t.request.uri} "
                      f"- {t.response_time * 1000:.1f} ms (status {t.response.status_code})",
            "frames": [t.request.last_frame, t.response.last_frame]}


def _status_codes_answer(txs: list[HttpTransaction]) -> dict:
    """How many times each status code was returned."""
    codes = Counter(t.response.status_code for t in txs if t.response and t.response.status_code)
    text = ", ".join(f"{code} ×{count}" for code, count in sorted(codes.items())) or "no responses"
    return {"answer": f"Status codes returned: {text}",
            "frames": [t.response.last_frame for t in txs if t.response]}


def _parameters_answer(txs: list[HttpTransaction]) -> dict:
    """Parameters sent in HTTP requests (query string or form/POST body)."""
    lines = []
    frames = []
    for t in txs:
        req = t.request
        query_params = parse_qsl(urlsplit(req.uri).query)
        body_params = []
        if req.body and not is_probably_binary(req.body):
            body_text = req.body.decode("utf-8", "replace")
            if "application/x-www-form-urlencoded" in req.headers.get("content-type", "") or "=" in body_text:
                body_params = parse_qsl(body_text)
        if query_params or body_params:
            frames.append(req.last_frame)
            if query_params:
                formatted = ", ".join(f"{k}={v}" for k, v in query_params)
                lines.append(f"tx {t.tx_id} ({req.method} {req.uri}, frame {req.last_frame}) query params: {formatted}")
            if body_params:
                formatted = ", ".join(f"{k}={v}" for k, v in body_params)
                lines.append(f"tx {t.tx_id} ({req.method} {req.uri}, frame {req.last_frame}) body/form params: {formatted}")
    if not lines:
        return {"answer": "No query or form parameters were found in the HTTP requests.", "frames": []}
    return {"answer": "\n".join(lines), "frames": frames}


def _segments_answer(txs: list[HttpTransaction]) -> dict:
    """Which HTTP responses were assembled from multiple TCP segments."""
    multi = [t for t in txs if t.response and len(t.response.frames) > 1]
    if not multi:
        return {"answer": "All HTTP responses arrived in a single TCP segment.",
                "frames": [t.response.last_frame for t in txs if t.response]}
    lines = [f"tx {t.tx_id} ({t.request.method} {t.request.uri} → {t.response.status_code}): "
             f"{len(t.response.frames)} TCP segments in frames {t.response.frames}"
             for t in multi]
    frames = [f for t in multi for f in t.response.frames]
    return {"answer": "Multi-segment HTTP responses:\n" + "\n".join(lines), "frames": frames}


def _stream_answer(analysis: CaptureAnalysis, stream_id: int) -> dict:
    """A short description of one TCP stream and the HTTP transactions inside it."""
    s = analysis.streams[stream_id]
    lines = [f"Stream {s.stream_id}: {s.client[0]}:{s.client[1]} ↔ {s.server[0]}:{s.server[1]}, "
             f"{len(s.frames)} packets, {s.total_bytes} bytes, frames {s.frames[0]}-{s.frames[-1]}, "
             f"{s.end_time - s.start_time:.3f}s"]
    in_stream = [t for t in analysis.transactions if t.stream_id == stream_id]
    for t in in_stream:
        status = t.response.status_code if t.response else "no response"
        lines.append(f"  tx {t.tx_id}: {t.request.method} {t.request.uri} → {status} "
                     f"(frames {t.request.last_frame}→{t.response.last_frame if t.response else '-'})")
    if not in_stream:
        sni_in_stream = [h["sni"] for h in analysis.tls_hellos if h["stream"] == stream_id]
        if sni_in_stream:
            lines.append(f"  TLS / HTTPS encrypted stream (ClientHello SNI: {', '.join(sni_in_stream)})")
        else:
            lines.append("  no HTTP in this stream (probably TLS/encrypted or other TCP)")
    return {"answer": "\n".join(lines), "frames": [s.frames[0], s.frames[-1]]}


def local_answer(question: str, analysis: CaptureAnalysis, selected_stream: int | None = None) -> dict | None:
    """
    Compute the answer in plain Python for the question types the assignment lists.

    The question type is recognised by keywords (English and Hebrew).
    Returns {answer, frames} or None if the question is not one of those types.
    """
    q = question.lower()
    txs = analysis.transactions

    if _has_any(q, ("slow", "איטי", "longest", "הכי ארוך")):
        return _slowest_answer(txs)

    if _has_any(q, ("fast", "מהיר", "shortest", "הכי קצר")):
        return _fastest_answer(txs)

    if _has_any(q, ("status", "סטטוס", "קוד")):
        return _status_codes_answer(txs)

    if _has_any(q, ("param", "form", "post", "פרמטר", "טופס")):
        return _parameters_answer(txs)

    if _has_any(q, ("segment", "מקטע")):
        return _segments_answer(txs)

    # "How many requests were sent to <host>?" - look for a known host name inside the question.
    # Longer names are tried first so "api.example.com" wins over "example.com".
    hosts = sorted({_host(t) for t in txs}, key=len, reverse=True)
    host_in_question = next((h for h in hosts if h and h in q), None)
    if host_in_question and _has_any(q, ("how many", "כמה", "count", "number")):
        matching = [t for t in txs if _host(t) == host_in_question]
        return {"answer": f"{len(matching)} HTTP requests were sent to {host_in_question}",
                "frames": [t.request.last_frame for t in matching]}

    if _has_any(q, ("stream", "סטרים", "זרם")) and not _has_any(q, ("how many", "כמה")) and selected_stream in analysis.streams:
        return _stream_answer(analysis, selected_stream)

    if _has_any(q, ("how many", "כמה", "count", "number")):
        if "tcp" in q:
            tcp_pkts = [p["frame"] for p in analysis.packets if p["stream"] is not None]
            syn_pkts = [p["frame"] for p in analysis.packets if p["stream"] is not None and "[S]" in p["info"]]
            return {
                "answer": (f"{len(analysis.streams)} TCP streams (connections, SYN frames {syn_pkts}), "
                           f"{len(tcp_pkts)} TCP packets in total, and {len(txs)} HTTP requests over TCP"),
                "frames": syn_pkts or tcp_pkts,
            }
        if _has_any(q, ("stream", "סטרים", "זרם", "connection", "חיבור")):
            first_frames = [s.frames[0] for s in analysis.streams.values() if s.frames]
            return {"answer": f"{len(analysis.streams)} TCP streams in total", "frames": first_frames}
        if _has_any(q, ("req", "בקש")):
            return {"answer": f"{len(txs)} HTTP requests in total",
                    "frames": [t.request.last_frame for t in txs]}
        if _has_any(q, ("packet", "pkt", "frame", "חבילו", "פריימ")):
            return {"answer": f"{analysis.packet_count} packets in total",
                    "frames": [1, analysis.packet_count] if analysis.packet_count else []}
    return None
