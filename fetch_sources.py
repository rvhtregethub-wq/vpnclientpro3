import base64
import urllib.request
from pathlib import Path

URLS = [
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vm.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt",
    "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",
]

SOURCE = Path("clash-source.txt")
MANUAL = Path("clash-manual.txt")
REMOTE = Path("clash-remote.txt")

if not MANUAL.exists() and SOURCE.exists():
    MANUAL.write_text(SOURCE.read_text(encoding="utf-8-sig"), encoding="utf-8")

protocols = ("vless://", "vmess://", "trojan://", "ss://")
collected = set()

for url in URLS:
    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "VPNCLIENTPRO3"}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(5 * 1024 * 1024).decode(
                "utf-8", errors="ignore"
            )

        lines = data.splitlines()

        if not any(line.strip().startswith(protocols) for line in lines):
            try:
                decoded = base64.b64decode(
                    data.strip() + "=" * (-len(data.strip()) % 4)
                ).decode("utf-8", errors="ignore")
                lines = decoded.splitlines()
            except Exception:
                pass

        for line in lines:
            line = line.strip()
            if line.startswith(protocols):
                collected.add(line)

        print("Fetched:", url)

    except Exception as error:
        print("Source error:", url, error)

if not collected:
    raise SystemExit("No public configurations downloaded")

REMOTE.write_text(
    "\n".join(sorted(collected)) + "\n",
    encoding="utf-8"
)

manual_lines = (
    MANUAL.read_text(encoding="utf-8-sig").splitlines()
    if MANUAL.exists() else []
)

combined = {
    line.strip()
    for line in manual_lines + list(collected)
    if line.strip().startswith(protocols)
}

SOURCE.write_text(
    "\n".join(sorted(combined)) + "\n",
    encoding="utf-8"
)

print("New public configs:", len(collected))
print("Total configs:", len(combined))
