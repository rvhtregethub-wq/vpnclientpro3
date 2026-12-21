import json
import random
import subprocess
import threading
import time
import itertools
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

from build_clash import convert

SOURCE = Path("clash-source.txt")
TESTED = Path("clash-tested.txt")

MAX_TEST = 3000
MAX_WORKERS = 30
MAX_GOOD = 800

XRAY = "./xray"

PORTS = itertools.count(20000)
PORT_LOCK = threading.Lock()


def next_port():
    with PORT_LOCK:
        return next(PORTS)


def make_config(proxy, socks_port):
    protocol = proxy["type"]

    outbound = {
        "tag": "proxy",
        "protocol": protocol,
        "settings": {},
        "streamSettings": {
            "network": proxy.get("network", "tcp"),
            "security": "none"
        }
    }

    settings = outbound["settings"]
    stream = outbound["streamSettings"]

    if protocol == "vless":
        settings["vnext"] = [{
            "address": proxy["server"],
            "port": int(proxy["port"]),
            "users": [{
                "id": proxy["uuid"],
                "encryption": "none"
            }]
        }]

        if proxy.get("tls"):
            if proxy.get("reality-opts"):
                stream["security"] = "reality"
                stream["realitySettings"] = {
                    "serverName": proxy.get("servername", ""),
                    "fingerprint": proxy.get(
                        "client-fingerprint", "chrome"
                    ),
                    "publicKey": proxy["reality-opts"].get(
                        "public-key", ""
                    ),
                    "shortId": proxy["reality-opts"].get(
                        "short-id", ""
                    )
                }
            else:
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "serverName": proxy.get("servername", ""),
                    "fingerprint": proxy.get(
                        "client-fingerprint", "chrome"
                    )
                }

    elif protocol == "vmess":
        settings["vnext"] = [{
            "address": proxy["server"],
            "port": int(proxy["port"]),
            "users": [{
                "id": proxy["uuid"],
                "alterId": int(proxy.get("alterId", 0)),
                "security": proxy.get("cipher", "auto")
            }]
        }]

        if proxy.get("tls"):
            stream["security"] = "tls"
            stream["tlsSettings"] = {
                "serverName": proxy.get("servername", "")
            }

    elif protocol == "trojan":
        settings["servers"] = [{
            "address": proxy["server"],
            "port": int(proxy["port"]),
            "password": proxy["password"]
        }]

        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": proxy.get("sni") or proxy["server"]
        }

    elif protocol == "ss":
        settings["servers"] = [{
            "address": proxy["server"],
            "port": int(proxy["port"]),
            "method": proxy["cipher"],
            "password": proxy["password"]
        }]

    else:
        return None

    network = proxy.get("network", "tcp")

    if network == "ws":
        ws = proxy.get("ws-opts", {})
        headers = ws.get("headers", {})

        stream["wsSettings"] = {
            "path": ws.get("path", "/"),
            "headers": headers
        }

    elif network == "grpc":
        grpc = proxy.get("grpc-opts", {})
        stream["grpcSettings"] = {
            "serviceName": grpc.get(
                "grpc-service-name", ""
            )
        }

    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": False
            }
        }],
        "outbounds": [
            outbound,
            {
                "tag": "direct",
                "protocol": "freedom"
            }
        ],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["inbound"],
                "outboundTag": "proxy"
            }]
        }
    }


def test_one(line):
    port = next_port()
    process = None

    try:
        proxy = convert(line)

        if not proxy:
            return None

        config = make_config(proxy, port)

        if not config:
            return None

        config["inbounds"][0]["tag"] = "inbound"

        process = subprocess.Popen(
            [XRAY, "run", "-c", "/dev/stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        # اجرای Xray با فایل موقت اختصاصی
        config_path = Path(f"/tmp/xray-{port}.json")
        config_path.write_text(
            json.dumps(config),
            encoding="utf-8"
        )

        process.terminate()
        process.wait(timeout=2)

        process = subprocess.Popen(
            [XRAY, "run", "-c", str(config_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        time.sleep(0.7)

        if process.poll() is not None:
            return None

        result = subprocess.run(
            [
                "curl",
                "-sS",
                "-o", "/dev/null",
                "-w", "%{http_code}",
                "--max-time", "8",
                "--socks5-hostname",
                f"127.0.0.1:{port}",
                "https://www.gstatic.com/generate_204"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode == 0 and result.stdout.strip() in (
            "200", "204"
        ):
            return line

        return None

    except Exception:
        return None

    finally:
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()

        try:
            Path(f"/tmp/xray-{port}.json").unlink(
                missing_ok=True
            )
        except Exception:
            pass


def main():
    if not SOURCE.exists():
        raise SystemExit("clash-source.txt not found")

    lines = list(dict.fromkeys(
        line.strip()
        for line in SOURCE.read_text(
            encoding="utf-8-sig"
        ).splitlines()
        if line.strip()
    ))

    random.Random(2026).shuffle(lines)

    candidates = lines[:MAX_TEST]

    print("Total available:", len(lines))
    print("Selected for testing:", len(candidates))

    healthy = []

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = [
            executor.submit(test_one, line)
            for line in candidates
        ]

        for index, future in enumerate(
            as_completed(futures), 1
        ):
            result = future.result()

            if result:
                healthy.append(result)

            if index % 100 == 0:
                print(
                    f"Tested: {index}/{len(candidates)} | "
                    f"Healthy: {len(healthy)}"
                )

    healthy = list(dict.fromkeys(healthy))
    healthy = healthy[:MAX_GOOD]

    if not healthy:
        raise SystemExit(
            "ERROR: No working configurations found"
        )

    TESTED.write_text(
        "\n".join(healthy) + "\n",
        encoding="utf-8"
    )

    # فقط سرورهای تست‌شده به مرحله ساخت ساب می‌روند
    SOURCE.write_text(
        "\n".join(healthy) + "\n",
        encoding="utf-8"
    )

    print("--------------------------------")
    print("VPNCLIENTPRO3 TEST RESULT")
    print("Candidates:", len(candidates))
    print("Healthy:", len(healthy))
    print("Maximum output:", MAX_GOOD)
    print("Output:", TESTED)
    print("--------------------------------")


if __name__ == "__main__":
    main()
