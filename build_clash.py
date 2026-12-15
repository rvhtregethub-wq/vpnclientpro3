
import base64
import json
import yaml
from urllib.parse import urlparse, parse_qs, unquote
from pathlib import Path

SOURCE = Path("clash-source.txt")
OUTPUT = Path("clash.yaml")


def decode_vmess(link):
    raw = link[8:]
    raw += "=" * (-len(raw) % 4)
    data = json.loads(base64.b64decode(raw))
    return {
        "name": data.get("ps", "VMess"),
        "type": "vmess",
        "server": data["add"],
        "port": int(data["port"]),
        "uuid": data["id"],
        "alterId": int(data.get("aid", 0)),
        "cipher": data.get("scy", "auto"),
        "tls": data.get("tls") == "tls",
        "network": data.get("net", "tcp"),
    }


def convert(link):
    link = link.strip()

    if link.startswith("vmess://"):
        return decode_vmess(link)

    u = urlparse(link)
    q = parse_qs(u.query)
    name = unquote(u.fragment) or u.hostname

    if link.startswith("vless://"):
        p = {
            "name": name, "type": "vless",
            "server": u.hostname, "port": u.port,
            "uuid": u.username, "network": q.get("type", ["tcp"])[0],
        }
        if q.get("security", [""])[0] == "tls":
            p["tls"] = True
        if "sni" in q:
            p["servername"] = q["sni"][0]
        if "flow" in q:
            p["flow"] = q["flow"][0]
        return p

    if link.startswith("trojan://"):
        return {
            "name": name, "type": "trojan",
            "server": u.hostname, "port": u.port,
            "password": unquote(u.username),
            "sni": q.get("sni", [""])[0],
            "udp": True,
        }

    if link.startswith("ss://"):
        raw = link[5:].split("#")[0]
        raw = raw.split("?")[0]
        if "@" not in raw:
            raw += "=" * (-len(raw) % 4)
            raw = base64.urlsafe_b64decode(raw).decode()
        method_pass, address = raw.rsplit("@", 1)
        method, password = method_pass.split(":", 1)
        host, port = address.rsplit(":", 1)
        return {
            "name": name, "type": "ss",
            "server": host, "port": int(port),
            "cipher": method, "password": password,
        }

    return None


proxies = []
errors = []

for line in SOURCE.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    try:
        result = convert(line)
        if result:
            proxies.append(result)
    except Exception as e:
        errors.append(str(e))

config = {
    "port": 7890,
    "socks-port": 7891,
    "allow-lan": True,
    "mode": "rule",
    "log-level": "info",
    "proxies": proxies,
    "proxy-groups": [{
        "name": "VPNCLIENTPRO3",
        "type": "select",
        "proxies": ["DIRECT"] + [p["name"] for p in proxies]
    }],
    "rules": ["MATCH,VPNCLIENTPRO3"]
}

OUTPUT.write_text(
    yaml.safe_dump(config, allow_unicode=True, sort_keys=False),
    encoding="utf-8"
)

print(f"Converted: {len(proxies)}")
print(f"Errors: {len(errors)}")

