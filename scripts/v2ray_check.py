from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit


DEFAULT_TEST_URL = "https://vitrinbot.ir/vpn/sub.php"
XRAY_START_TIMEOUT = 5
HTTP_TIMEOUT = 10


def _query_value(query, key, default=""):
    return query.get(key, [default])[0]


def _decode_b64(value):
    value += "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value).decode("utf-8")


def _server(value):
    parsed = urlsplit(value)
    if not parsed.hostname or parsed.port is None:
        raise ValueError("missing server host or port")
    return parsed.hostname, parsed.port


def _stream_settings(network, security, options, host, default_path=""):
    stream = {"network": network or "tcp", "security": security}
    server_name = _query_value(options, "sni") or _query_value(options, "servername")
    fingerprint = _query_value(options, "fp")
    if security == "tls":
        tls = {"allowInsecure": _query_value(options, "allowInsecure") == "1"}
        if server_name:
            tls["serverName"] = server_name
        if fingerprint:
            tls["fingerprint"] = fingerprint
        alpn = _query_value(options, "alpn")
        if alpn:
            tls["alpn"] = [part for part in alpn.split(",") if part]
        stream["tlsSettings"] = tls
    elif security == "reality":
        reality = {
            "serverName": server_name,
            "fingerprint": fingerprint or "chrome",
            "publicKey": _query_value(options, "pbk"),
            "shortId": _query_value(options, "sid"),
        }
        spider_x = _query_value(options, "spx")
        if spider_x:
            reality["spiderX"] = spider_x
        if not reality["serverName"] or not reality["publicKey"]:
            raise ValueError("reality link is missing SNI or public key")
        stream["realitySettings"] = reality

    path = _query_value(options, "path", default_path)
    transport_host = _query_value(options, "host", host)
    if stream["network"] == "ws":
        ws = {"path": path or "/"}
        if transport_host:
            ws["headers"] = {"Host": transport_host}
        stream["wsSettings"] = ws
    elif stream["network"] == "grpc":
        grpc = {"serviceName": _query_value(options, "serviceName", path)}
        authority = _query_value(options, "authority")
        if authority:
            grpc["authority"] = authority
        stream["grpcSettings"] = grpc
    elif stream["network"] in {"http", "h2"}:
        http = {"path": path or "/"}
        if transport_host:
            http["host"] = [part for part in transport_host.split(",") if part]
        stream["httpSettings"] = http
    elif stream["network"] in {"httpupgrade", "xhttp", "splithttp"}:
        key = "splithttpSettings" if stream["network"] in {"xhttp", "splithttp"} else "httpupgradeSettings"
        settings = {"path": path or "/"}
        if transport_host:
            settings["host"] = transport_host
        stream[key] = settings
    elif stream["network"] == "tcp":
        header_type = _query_value(options, "headerType")
        if header_type and header_type != "none":
            stream["tcpSettings"] = {"header": {"type": header_type}}
    return stream


def _parse_vmess(value):
    payload = value.split("://", 1)[1].split("#", 1)[0]
    profile = json.loads(_decode_b64(payload))
    host = str(profile["add"])
    port = int(profile["port"])
    user = {
        "id": profile["id"],
        "alterId": int(profile.get("aid", 0) or 0),
        "security": profile.get("scy") or "auto",
    }
    outbound = {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": _stream_settings(
            profile.get("net", "tcp"),
            "tls" if str(profile.get("tls", "")).lower() in {"tls", "true", "1"} else "none",
            {
                "sni": [profile.get("sni") or profile.get("host") or ""],
                "fp": [profile.get("fp") or ""],
                "alpn": [profile.get("alpn") or ""],
                "host": [profile.get("host") or ""],
                "path": [profile.get("path") or ""],
                "headerType": [profile.get("type") or ""],
            },
            host,
            profile.get("path") or "",
        ),
    }
    return outbound


def _parse_uri(value):
    scheme = value.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _parse_vmess(value)

    parsed = urlsplit(value)
    query = parse_qs(parsed.query, keep_blank_values=True)
    host, port = _server(value)
    security = _query_value(query, "security", "tls" if scheme == "trojan" else "none")
    network = _query_value(query, "type", _query_value(query, "network", "tcp"))
    stream = _stream_settings(network, security, query, host)

    if scheme == "vless":
        user = {"id": unquote(parsed.username or ""), "encryption": _query_value(query, "encryption", "none")}
        flow = _query_value(query, "flow")
        if flow:
            user["flow"] = flow
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": stream,
        }
    elif scheme == "trojan":
        outbound = {
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": unquote(parsed.username or "")}]},
            "streamSettings": stream,
        }
    elif scheme == "ss":
        if parsed.username:
            credentials = _decode_b64(unquote(parsed.username))
            method, password = credentials.split(":", 1)
        else:
            decoded = _decode_b64(parsed.netloc.split("#", 1)[0])
            legacy = urlsplit("//" + decoded)
            host, port = _server("//" + decoded)
            method, password = unquote(legacy.username or "").split(":", 1)
        if _query_value(query, "plugin"):
            raise ValueError("Shadowsocks plugins are not supported")
        outbound = {
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]},
        }
    elif scheme in {"socks", "socks5"}:
        server = {"address": host, "port": port}
        if parsed.username is not None:
            server["users"] = [{"user": unquote(parsed.username), "pass": unquote(parsed.password or "")}]
        outbound = {"protocol": "socks", "settings": {"servers": [server]}}
    else:
        raise ValueError("unsupported scheme")
    return outbound


def build_xray_config(value, local_port):
    outbound = _parse_uri(value)
    return {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": local_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [outbound],
    }


def _available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for_xray(process, port):
    deadline = time.monotonic() + XRAY_START_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def test_config(value, xray_path="xray", test_url=None):
    test_url = test_url or os.environ.get("V2RAY_TEST_URL", DEFAULT_TEST_URL)
    port = _available_port()
    try:
        config = build_xray_config(value, port)
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return None, f"invalid profile: {exc}"

    with tempfile.TemporaryDirectory(prefix="xray-check-") as directory:
        config_path = os.path.join(directory, "config.json")
        with open(config_path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        try:
            process = subprocess.Popen(
                [xray_path, "run", "-c", config_path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            return None, f"could not start Xray: {exc}"
        try:
            if not _wait_for_xray(process, port):
                return None, "Xray did not start"
            command = [
                "curl",
                "--silent",
                "--show-error",
                "--range",
                "0-0",
                "--max-filesize",
                "1",
                "--connect-timeout",
                "5",
                "--max-time",
                str(HTTP_TIMEOUT),
                "--output",
                os.devnull,
                "--write-out",
                "%{http_code} %{time_starttransfer}",
                "--proxy",
                f"socks5h://127.0.0.1:{port}",
                test_url,
            ]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=HTTP_TIMEOUT + 2,
                check=False,
            )
            status, elapsed = result.stdout.strip().split(maxsplit=1)
            if result.returncode not in {0, 63}:
                return None, "tunnel or health-check request failed"
            if not status.startswith("2"):
                return None, f"health-check returned HTTP {status}"
            return float(elapsed) * 1000, ""
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None, "tunnel or health-check request failed"
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
