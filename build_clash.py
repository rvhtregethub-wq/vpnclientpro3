import json
import yaml
import base64

from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote


SOURCE = Path("clash-source.txt")
OUTPUT = Path("clash.yaml")

MAX_PROXIES = 2000


def decode_base64(text):
    text = text.strip()
    text += "=" * (-len(text) % 4)

    try:
        return base64.urlsafe_b64decode(text).decode("utf-8")
    except Exception:
        return base64.b64decode(text).decode("utf-8")


def decode_vmess(link):
    raw = link[8:].strip()
    data = json.loads(decode_base64(raw))

    result = {
        "name": data.get("ps") or "VMess",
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

    if result["network"] == "ws":
        result["ws-opts"] = {
            "path": data.get("path") or "/",
            "headers": {
                "Host": data.get("host") or data["add"]
            }
        }

    return result


def convert(link):
    link = link.strip()

    if link.startswith("vmess://"):
        return decode_vmess(link)

    u = urlparse(link)
    q = parse_qs(u.query)

    name = unquote(u.fragment) or u.hostname or "VPN"

    if link.startswith("vless://"):

        if not u.hostname or not u.port:
            return None

        p = {
            "name": name,
            "type": "vless",
            "server": u.hostname,
            "port": u.port,
            "uuid": unquote(u.username or ""),
            "network": q.get("type", ["tcp"])[0],
        }

        security = q.get("security", [""])[0]

        if security in ("tls", "reality"):
            p["tls"] = True

        sni = q.get("sni", q.get("servername", [""]))[0]

        if sni:
            p["servername"] = sni

        if security == "reality":
            public_key = q.get("pbk", q.get("publicKey", [""]))[0]
            short_id = q.get("sid", q.get("shortId", [""]))[0]

            p["reality-opts"] = {
                "public-key": public_key,
                "short-id": short_id,
            }

        if q.get("fp"):
            p["client-fingerprint"] = q["fp"][0]

        # Flow عمداً اضافه نمی‌شود
        # تا خطای ناسازگاری Flow در sing-box ایجاد نشود.

        if p["network"] == "ws":
            p["ws-opts"] = {
                "path": q.get("path", ["/"])[0],
                "headers": {
                    "Host": q.get("host", [""])[0]
                }
            }

        if p["network"] == "grpc":
            p["grpc-opts"] = {
                "grpc-service-name": q.get("serviceName", [""])[0]
            }

        return p

    if link.startswith("trojan://"):

        if not u.hostname or not u.port:
            return None

        p = {
            "name": name,
            "type": "trojan",
            "server": u.hostname,
            "port": u.port,
            "password": unquote(u.username or ""),
            "udp": True,
        }

        sni = q.get("sni", [""])[0]

        if sni:
            p["sni"] = sni

        return p

    if link.startswith("ss://"):

        raw = link[5:].split("#")[0].split("?")[0]

        if "@" not in raw:
            raw = decode_base64(raw)

        method_pass, address = raw.rsplit("@", 1)
        method_pass = decode_base64(method_pass) if ":" not in method_pass else method_pass

        method, password = method_pass.split(":", 1)
        host, port = address.rsplit(":", 1)

        return {
            "name": name,
            "type": "ss",
            "server": host.strip("[]"),
            "port": int(port),
            "cipher": method,
            "password": password,
        }

    return None


def main():
    if not SOURCE.exists():
        raise SystemExit("clash-source.txt not found")

    proxies = []
    errors = 0

    for line in SOURCE.read_text(
        encoding="utf-8-sig"
    ).splitlines():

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

        except Exception as e:
            errors += 1

    # حذف کانفیگ‌های تکراری
    unique = {}

    for p in proxies:
        key = json.dumps(p, sort_keys=True)
        unique[key] = p

    proxies = list(unique.values())

    # محدودیت ۸۰۰ سرور
    proxies = proxies[:MAX_PROXIES]

    print("Final proxies:", len(proxies))

    # نام‌گذاری سرورها
    for index, p in enumerate(proxies, 1):
        p["name"] = f"VPNCLIENTPRO3 {index:03d}"

    names = [p["name"] for p in proxies]

    # ساخت فایل Clash
    config = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",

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
                "proxies": names or ["DIRECT"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 100
            }
        ],

        "rules": [
            "MATCH,VPNCLIENTPRO3"
        ]
    }

    OUTPUT.write_text(
        yaml.safe_dump(
            config,
            allow_unicode=True,
            sort_keys=False
        ),
        encoding="utf-8"
    )

    print("Converted:", len(proxies))
    print("Errors:", errors)
    print("Output:", OUTPUT)


if __name__ == "__main__":
    main()
