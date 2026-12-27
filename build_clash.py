
import base64
import json
import yaml
import re

from pathlib import Path
from urllib.parse import (
    urlsplit,
    parse_qs,
    unquote,
    unquote_plus
)

SOURCE = Path("clash-source.txt")
OUTPUT = Path("clash.yaml")

MAX_PROXIES = 2000
CHANNEL = "@vpnclientpro3"


def decode_base64(text):
    text = text.strip()
    text += "=" * (-len(text) % 4)

    try:
        raw = base64.urlsafe_b64decode(text)
        return raw.decode("utf-8")
    except Exception:
        try:
            raw = base64.b64decode(text)
            return raw.decode("utf-8")
        except Exception:
            return None


def get_name(link):
    if link.lower().startswith("vmess://"):
        data = json.loads(decode_base64(link[8:]))
        return data.get("ps") or CHANNEL

    return unquote(urlsplit(link).fragment) or CHANNEL


def decode_vmess(link):
    data = decode_base64(link[8:])

    if not data:
        raise ValueError("Invalid VMess base64")

    data = json.loads(data)

    result = {
        "name": data.get("ps") or CHANNEL,
        "type": "vmess",
        "server": data["add"],
        "port": int(data["port"]),
        "uuid": data["id"],
        "alterId": int(data.get("aid", 0)),
        "cipher": data.get("scy") or "auto",
        "network": data.get("net") or "tcp",
    }

    if data.get("tls") == "tls":
        result["tls"] = True

    if data.get("sni"):
        result["servername"] = data["sni"]

    if data.get("fp"):
        result["client-fingerprint"] = data["fp"]

    if result["network"] == "ws":
        result["ws-opts"] = {
            "path": data.get("path") or "/",
            "headers": {
                "Host": data.get("host") or data["add"]
            }
        }

    if result["network"] == "grpc":
        result["grpc-opts"] = {
            "grpc-service-name": data.get("path") or ""
        }

    return result


def get_query_value(query, *keys, default=""):
    for key in keys:
        if key in query and query[key]:
            return query[key][0]

    return default


def get_tls_options(query, result, servername_key="servername"):
    security = get_query_value(
        query,
        "security",
        default=""
    )

    sni = get_query_value(
        query,
        "sni",
        "servername",
        default=""
    )

    if security in ("tls", "reality"):
        result["tls"] = True

    if sni:
        result[servername_key] = sni

    if get_query_value(query, "alpn"):
        result["alpn"] = get_query_value(
            query, "alpn"
        ).split(",")

    if get_query_value(query, "fp"):
        result["client-fingerprint"] = get_query_value(
            query, "fp"
        )

    if get_query_value(query, "insecure") == "1":
        result["skip-cert-verify"] = True

    return security


def convert_vless(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    if not u.hostname or not u.port:
        raise ValueError("Invalid VLESS address")

    result = {
        "name": get_name(link),
        "type": "vless",
        "server": u.hostname,
        "port": u.port,
        "uuid": unquote(u.username or ""),
        "network": get_query_value(
            q, "type", default="tcp"
        ),
    }

    security = get_tls_options(q, result)

    if security == "reality":
        public_key = get_query_value(
            q, "pbk", "publicKey"
        )

        short_id = get_query_value(
            q, "sid", "shortId"
        )

        reality = {}

        if public_key:
            reality["public-key"] = public_key

        if short_id:
            reality["short-id"] = short_id

        result["reality-opts"] = reality

    network = result["network"]

    if network == "ws":
        result["ws-opts"] = {
            "path": get_query_value(
                q, "path", default="/"
            ),
            "headers": {
                "Host": get_query_value(q, "host")
                or u.hostname
            }
        }

    elif network == "grpc":
        result["grpc-opts"] = {
            "grpc-service-name": get_query_value(
                q, "serviceName", "service_name"
            )
        }

    elif network == "http":
        result["http-opts"] = {
            "path": [
                get_query_value(q, "path", default="/")
            ],
            "headers": {
                "Host": [
                    get_query_value(q, "host") or u.hostname
                ]
            }
        }

    # Flow عمداً اضافه نمی‌شود.
    return result


def convert_trojan(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    if not u.hostname or not u.port:
        raise ValueError("Invalid Trojan address")

    result = {
        "name": get_name(link),
        "type": "trojan",
        "server": u.hostname,
        "port": u.port,
        "password": unquote(u.username or ""),
        "udp": True,
    }

    get_tls_options(q, result, "sni")

    network = get_query_value(
        q, "type", default="tcp"
    )

    if network == "ws":
        result["network"] = "ws"
        result["ws-opts"] = {
            "path": get_query_value(
                q, "path", default="/"
            ),
            "headers": {
                "Host": get_query_value(q, "host")
                or u.hostname
            }
        }

    elif network == "grpc":
        result["network"] = "grpc"
        result["grpc-opts"] = {
            "grpc-service-name": get_query_value(
                q, "serviceName"
            )
        }

    return result


def convert_ss(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    raw = link[5:].split("#")[0].split("?")[0]

    if "@" not in raw:
        decoded = decode_base64(raw)

        if not decoded or "@" not in decoded:
            raise ValueError("Invalid Shadowsocks link")

        raw = decoded

    method_pass, address = raw.rsplit("@", 1)

    if ":" not in method_pass:
        decoded = decode_base64(method_pass)

        if decoded:
            method_pass = decoded

    if ":" not in method_pass:
        raise ValueError("Invalid Shadowsocks credentials")

    method, password = method_pass.split(":", 1)

    address = address.strip()

    if address.startswith("["):
        host, port = address.rsplit("]:", 1)
        host = host.lstrip("[")
    else:
        host, port = address.rsplit(":", 1)

    result = {
        "name": get_name(link),
        "type": "ss",
        "server": host,
        "port": int(port),
        "cipher": method,
        "password": password,
        "udp": True,
    }

    plugin = get_query_value(q, "plugin")

    if plugin:
        result["plugin"] = plugin.split(";")[0]
        result["plugin-opts"] = {}

    return result


def convert_hysteria2(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    if not u.hostname or not u.port:
        raise ValueError("Invalid Hysteria2 address")

    result = {
        "name": get_name(link),
        "type": "hysteria2",
        "server": u.hostname,
        "port": u.port,
        "password": unquote(
            u.username or ""
        ),
    }

    sni = get_query_value(
        q, "sni", "servername"
    )

    if sni:
        result["sni"] = sni

    if get_query_value(q, "insecure") == "1":
        result["skip-cert-verify"] = True

    obfs = get_query_value(q, "obfs")

    if obfs:
        result["obfs"] = obfs

    obfs_password = get_query_value(
        q, "obfs-password", "obfsPassword"
    )

    if obfs_password:
        result["obfs-password"] = obfs_password

    if get_query_value(q, "alpn"):
        result["alpn"] = get_query_value(
            q, "alpn"
        ).split(",")

    return result


def convert_tuic(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    if not u.hostname or not u.port:
        raise ValueError("Invalid TUIC address")

    result = {
        "name": get_name(link),
        "type": "tuic",
        "server": u.hostname,
        "port": u.port,
        "uuid": unquote(u.username or ""),
        "password": unquote(u.password or ""),
        "udp": True,
    }

    sni = get_query_value(
        q, "sni", "servername"
    )

    if sni:
        result["sni"] = sni

    if get_query_value(q, "insecure") == "1":
        result["skip-cert-verify"] = True

    congestion = get_query_value(
        q, "congestion_control",
        "congestion-controller"
    )

    if congestion:
        result["congestion-controller"] = congestion

    udp_mode = get_query_value(
        q, "udp_relay_mode"
    )

    if udp_mode:
        result["udp-relay-mode"] = udp_mode

    if get_query_value(q, "alpn"):
        result["alpn"] = get_query_value(
            q, "alpn"
        ).split(",")

    return result


def convert_anytls(link):
    u = urlsplit(link)
    q = parse_qs(u.query)

    if not u.hostname or not u.port:
        raise ValueError("Invalid AnyTLS address")

    result = {
        "name": get_name(link),
        "type": "anytls",
        "server": u.hostname,
        "port": u.port,
        "password": unquote(u.username or ""),
    }

    sni = get_query_value(
        q, "sni", "servername"
    )

    if sni:
        result["sni"] = sni

    if get_query_value(q, "insecure") == "1":
        result["skip-cert-verify"] = True

    if get_query_value(q, "alpn"):
        result["alpn"] = get_query_value(
            q, "alpn"
        ).split(",")

    if get_query_value(q, "fp"):
        result["client-fingerprint"] = get_query_value(
            q, "fp"
        )

    return result


def convert(link):
    link = link.strip()
    lower = link.lower()

    if lower.startswith("vmess://"):
        return decode_vmess(link)

    if lower.startswith("vless://"):
        return convert_vless(link)

    if lower.startswith("trojan://"):
        return convert_trojan(link)

    if lower.startswith("ss://"):
        return convert_ss(link)

    if lower.startswith(("hysteria2://", "hy2://")):
        return convert_hysteria2(link)

    if lower.startswith("tuic://"):
        return convert_tuic(link)

    if lower.startswith("anytls://"):
        return convert_anytls(link)

    return None


def main():
    if not SOURCE.exists():
        raise SystemExit(
            "ERROR: clash-source.txt not found"
        )

    content = SOURCE.read_text(
        encoding="utf-8-sig"
    )

    proxies = []
    errors = 0

    for line in content.splitlines():
        line = line.strip()

        if not line:
            continue

        try:
            result = convert(line)

            if (
                result
                and result.get("server")
                and result.get("port")
            ):
                proxies.append(result)
            else:
                errors += 1

        except Exception as error:
            errors += 1

            if errors <= 10:
                print(
                    "Convert error:",
                    str(error)
                )

    # حذف کانفیگ‌های تکراری
    unique = {}

    for proxy in proxies:
        key = json.dumps(
            proxy,
            sort_keys=True,
            ensure_ascii=False
        )

        unique[key] = proxy

    proxies = list(unique.values())

    # محدودیت تعداد
    proxies = proxies[:MAX_PROXIES]

    if not proxies:
        raise SystemExit(
            "ERROR: No valid Clash proxies found. "
            "Existing clash.yaml was preserved."
        )

    # حفظ نام اصلی شامل پرچم و کشور
    # نام‌گذاری مجدد اجباری انجام نمی‌شود.
    used_names = {}
    names = []

    for index, proxy in enumerate(proxies, 1):
        original_name = (
            proxy.get("name") or CHANNEL
        ).strip()

        if CHANNEL.lower() not in original_name.lower():
            original_name = f"{original_name} | {CHANNEL}"

        count = used_names.get(original_name, 0) + 1
        used_names[original_name] = count

        if count > 1:
            proxy["name"] = (
                f"{original_name} {count}"
            )
        else:
            proxy["name"] = original_name

        names.append(proxy["name"])

    # ساخت تنظیمات Clash
    config = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": True,

        "proxies": proxies,

        "proxy-groups": [
            {
                "name": "VPNCLIENTPRO3",
                "type": "select",
                "proxies": ["DIRECT"] + names
            },
            {
                "name": "AUTO",
                "type": "url-test",
                "proxies": names,
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 100
            }
        ],

        "rules": [
            "MATCH,VPNCLIENTPRO3"
        ]
    }

    output_text = yaml.safe_dump(
        config,
        allow_unicode=True,
        sort_keys=False
    )

    # فقط بعد از موفقیت کامل فایل نوشته می‌شود.
    temporary = OUTPUT.with_suffix(".tmp")

    temporary.write_text(
        output_text,
        encoding="utf-8"
    )

    temporary.replace(OUTPUT)

    print("--------------------------------")
    print("VPNCLIENTPRO3 CLASH BUILDER")
    print("Valid proxies:", len(proxies))
    print("Conversion errors:", errors)
    print("Maximum:", MAX_PROXIES)
    print("Brand:", CHANNEL)
    print("Protocols:", "VLESS, VMess, Trojan, SS, Hysteria2, TUIC, AnyTLS")
    print("Output:", OUTPUT)
    print("--------------------------------")


if __name__ == "__main__":
    main()
