from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit

import requests

ALLOWED_SCHEMES = {"vmess", "vless", "trojan", "ss", "socks", "socks5"}
MAX_SOURCE_BYTES = 5 * 1024 * 1024
TIMEOUT_SECONDS = 15


def load_source_urls(path="sources/sources.txt"):
    urls = []
    with open(path, "r", encoding="utf-8") as handle:
        for raw in handle:
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            parsed = urlsplit(value)
            if parsed.scheme != "https" or not parsed.netloc:
                print(f"Skipping non-HTTPS or invalid source: {value}")
                continue
            urls.append(value)
    return list(dict.fromkeys(urls))


def decode_subscription(text):
    text = text.strip()
    if not text:
        return []
    # Subscription bodies are sometimes Base64-encoded. Decode only when
    # the complete body looks like Base64 and the result is readable text.
    compact = re.sub(r"\s+", "", text)
    if compact and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
            if "://" in decoded:
                text = decoded
        except (ValueError, UnicodeDecodeError):
            pass
    return [line.strip() for line in text.splitlines() if line.strip()]


def fetch_candidates():
    session = requests.Session()
    session.headers.update({"User-Agent": "authorized-config-auditor/1.0"})
    candidates = []
    for source in load_source_urls():
        try:
            response = session.get(source, timeout=TIMEOUT_SECONDS, stream=True)
            response.raise_for_status()
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_SOURCE_BYTES:
                    raise ValueError("source exceeds 5 MiB limit")
                chunks.append(chunk)
            body = b"".join(chunks).decode("utf-8-sig", errors="replace")
            candidates.extend(decode_subscription(body))
            print(f"Read source: {source}")
        except Exception as exc:
            print(f"Source skipped ({source}): {exc}")
    return list(dict.fromkeys(candidates))


def is_well_formed_config(value):
    value = value.strip()
    if len(value) > 16_384 or any(ch.isspace() for ch in value):
        return False
    if "://" not in value:
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False
    # vmess links carry a Base64-encoded JSON payload rather than a host
    # in the URI authority component.
    if scheme == "vmess":
        payload = value.split("://", 1)[1]
        try:
            decoded = base64.urlsafe_b64decode(
                payload + "=" * (-len(payload) % 4)
            ).decode("utf-8")
            import json
            data = json.loads(decoded)
            return isinstance(data, dict) and bool(data.get("add")) and bool(data.get("port"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return False
    if not parsed.netloc or not parsed.hostname:
        return False
    return True


def write_output(
    path,
    values,
    header="# Structurally validated entries only; no live connectivity test was performed.",
):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(header.rstrip() + "\n")
        for value in values:
            handle.write(value.strip() + "\n")
