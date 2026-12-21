import json
import random
import subprocess
import threading
import time
import itertools
import socket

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

    xray_protocol = (
        "shadowsocks" if protocol == "ss"
        else protocol
    )

    outbound = {
        "tag": "proxy",
        "protocol": xray_protocol,
        "settings": {},
        "streamSettings": {
            "network": proxy.get("network", "tcp"),
            "security": "none"
        }
    }

    settings = outbound["settings"]
    stream = outbound["streamSettings"]

    if protocol == "vless":

        user = {
            "id": proxy["uuid"],
            "encryption": "none"
        }

        if proxy.get("flow"):
            user["flow"] = proxy["flow"]

        settings["vnext"] = [{
            "address": proxy["server"],
            "port": int(proxy["port"]),
            "users": [user]
        }]

        if proxy.get("tls"):

            if proxy.get("reality-opts"):

                reality = proxy["reality-opts"]

                stream["security"] = "reality"

                stream["realitySettings"] = {
                    "serverName": proxy.get("servername", ""),
                    "fingerprint": proxy.get(
                        "client-fingerprint", "chrome"
                    ),
                    "publicKey": reality.get("public-key", ""),
                    "shortId": reality.get("short-id", "")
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
        "log": {
            "loglevel": "none"
        },

        "inbounds": [{
            "tag": "inbound",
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

    config_path = Path(f"/tmp/xray-{port}.json")

    try:

        proxy = convert(line)

        if not proxy:
            return None

        config = make_config(proxy, port)

        if not config:
            return None

        config_path.write_text(
            json.dumps(config),
            encoding="utf-8"
        )

        process = subprocess.Popen(
            [
                XRAY,
                "run",
                "-c",
                str(config_path)
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        ready = False

        for _ in range(20):

            if process.poll() is not None:
                return None

            try:

                with socket.create_connection(
                    ("127.0.0.1", port),
                    timeout=0.3
                ):
                    ready = True
                    break

            except OSError:
                time.sleep(0.25)

        if not ready:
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

        if (
            result.returncode == 0
            and result.stdout.strip() in ("200", "204")
        ):
            return line

        return None

    except Exception:
        return None

    finally:

        if process and process.poll() is None:

            process.terminate()

            try:
                process.wait(timeout=3)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        config_path.unlink(missing_ok=True)


def main():

    if not SOURCE.exists():
        raise SystemExit("clash-source.txt not found")

    lines = SOURCE.read_text(
        encoding="utf-8",
        errors="ignore"
    ).splitlines()

    unique = list(dict.fromkeys(
        line.strip()
        for line in lines
        if line.strip().startswith(
            ("vless://", "vmess://", "trojan://", "ss://")
        )
    ))

    print("Total unique configurations:", len(unique))

    if not unique:
        raise SystemExit("No configurations found")

    random.shuffle(unique)

    selected = unique[:MAX_TEST]

    print("Selected for testing:", len(selected))

    good = []
    completed = 0

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(test_one, line): line
            for line in selected
        }

        for future in as_completed(futures):

            completed += 1

            try:
                result = future.result()

                if result:
                    good.append(result)

            except Exception:
                pass

            if completed % 100 == 0:
                print(
                    f"Tested: {completed}/{len(selected)}"
                    f" | Healthy: {len(good)}"
                )

    good = list(dict.fromkeys(good))
    good = good[:MAX_GOOD]

    TESTED.write_text(
        "\n".join(good) + ("\n" if good else ""),
        encoding="utf-8"
    )

    print("--------------------------------")
    print("Testing completed")
    print("Total tested:", completed)
    print("Healthy servers:", len(good))
    print("Output:", TESTED)
    print("--------------------------------")


if __name__ == "__main__":
    main()
