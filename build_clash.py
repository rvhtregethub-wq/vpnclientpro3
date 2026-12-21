import json
import yaml
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
import base64

SOURCE = Path("clash-source.txt")
OUTPUT = Path("clash.yaml")


def decode_vmess(link):
    raw = link[8:].strip()
    raw += "=" * (-len(raw) % 4)
    data = json.loads(base64.urlsafe_b64decode(raw))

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

    if data.get("net") == "ws":
        result["ws-opts"] = {
            "path": data.get("path") or "/",
            "headers": {"Host": data.get("host") or data["add"]}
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

        if q.get("sni"):
            p["servername"] = q["sni"][0]

        if security == "reality":
            p["reality-opts"] = {
                "public-key": q.get("pbk", [""])[0],
                "short-id": q.get("sid", [""])[0],
            }

        if q.get("fp"):
            p["client-fingerprint"] = q["fp"][0]

        if q.get("flow"):
            p["flow"] = q["flow"][0]

        if p["network"] == "ws":
            p["ws-opts"] = {
                "path": q.get("path", ["/"])[0],
                "headers": {"Host": q.get("host", [""])[0]}
            }

        return p

    if link.startswith("trojan://"):
        return {
            "name": name,
            "type": "trojan",
            "server": u.hostname,
            "port": u.port,
            "password": unquote(u.username or ""),
            "sni": q.get("sni", [""])[0],
            "udp": True,
        }

    if link.startswith("ss://"):
        raw = link[5:].split("#")[0].split("?")[0]

        if "@" not in raw:
            raw += "=" * (-len(raw) % 4)
            raw = base64.urlsafe_b64decode(raw).decode()

        method_pass, address = raw.rsplit("@", 1)
        method, password = method_pass.split(":", 1)
        host, port = address.rsplit(":", 1)

        return {
            "name": name,
            "type": "ss",
            "server": host,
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

            if result and result.get("server") and result.get("port"):
                proxies.append(result)
            else:
                errors += 1

        except Exception as e:
            errors += 1
            print("Error:", str(e))

    unique = {}
    for p in proxies:
        key = json.dumps(p, sort_keys=True)
        unique[key] = p

    proxies = list(unique.values())

    for index, p in enumerate(proxies, 1):
        p["name"] = f"VPNCLIENTPRO3 {index:03d}"

    names = [p["name"] for p in proxies]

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
        "rules": ["MATCH,VPNCLIENTPRO3"]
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
