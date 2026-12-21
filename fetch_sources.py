
import base64
import re
import urllib.request
from pathlib import Path

URLS = [
    # منابع قبلی
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vm.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/tr.txt",
    "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/ss.txt",
    "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",

    # منابع جدید
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt",
    "https://raw.githubusercontent.com/xiaoyan-io/v2ray-vlesd-vmees/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/xiaoyan-io/v2ray-vlesd-vmees/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/xiaoyan-io/v2ray-vlesd-vmees/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/xiaoyan-io/v2ray-vlesd-vmees/main/Splitted-By-Protocol/ss.txt",
]

SOURCE = Path("clash-source.txt")
MANUAL = Path("clash-manual.txt")
REMOTE = Path("clash-remote.txt")

PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")
PATTERN = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>]+",
    re.IGNORECASE
)


def extract_links(text):
    links = set()
    for match in PATTERN.findall(text):
        link = match.strip().rstrip("),;]}>'\"")
        if link.lower().startswith(PROTOCOLS):
            links.add(link)
    return links


def decode_base64(text):
    value = re.sub(r"\s+", "", text)
    if len(value) < 16:
        return None

    value += "=" * (-len(value) % 4)

    try:
        raw = base64.b64decode(
            value,
            altchars=b"-_",
            validate=False
        )
        decoded = raw.decode("utf-8", errors="ignore")
        if decoded and decoded != text:
            return decoded
    except Exception:
        pass

    return None


def collect_links(text, depth=0):
    if depth > 4 or not text:
        return set()

    found = extract_links(text)

    if not found:
        decoded = decode_base64(text.strip())
        if decoded:
            found.update(collect_links(decoded, depth + 1))

    for line in text.splitlines():
        line = line.strip()

        if not line or extract_links(line):
            continue

        decoded = decode_base64(line)
        if decoded:
            found.update(collect_links(decoded, depth + 1))

    return found


# حفظ کانفیگ‌های دستی قبلی
if not MANUAL.exists() and SOURCE.exists():
    MANUAL.write_text(
        SOURCE.read_text(encoding="utf-8-sig"),
        encoding="utf-8"
    )
    print("Manual backup created.")


collected = set()

for index, url in enumerate(URLS, start=1):
    try:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 VPNCLIENTPRO3",
                "Accept": "text/plain,*/*"
            }
        )

        with urllib.request.urlopen(request, timeout=40) as response:
            data = response.read(5 * 1024 * 1024).decode(
                "utf-8",
                errors="ignore"
            )

        links = collect_links(data)
        collected.update(links)

        print(
            f"[{index}/{len(URLS)}] OK | "
            f"{len(links)} configs | {url}"
        )

    except Exception as error:
        print(f"[{index}/{len(URLS)}] ERROR | {url} | {error}")


if not collected:
    raise SystemExit("ERROR: No public configurations downloaded")


REMOTE.write_text(
    "\n".join(sorted(collected)) + "\n",
    encoding="utf-8"
)


# ترکیب کانفیگ‌های دستی و عمومی
manual_configs = set()

if MANUAL.exists():
    manual_text = MANUAL.read_text(
        encoding="utf-8-sig",
        errors="ignore"
    )
    manual_configs = extract_links(manual_text)

combined = manual_configs | collected

if not combined:
    raise SystemExit("ERROR: Combined config list is empty")


SOURCE.write_text(
    "\n".join(sorted(combined)) + "\n",
    encoding="utf-8"
)

print("--------------------------------")
print("VPNCLIENTPRO3 SOURCE UPDATE")
print("Sources:", len(URLS))
print("New public configs:", len(collected))
print("Manual configs:", len(manual_configs))
print("Total unique configs:", len(combined))
print("Output:", SOURCE)
print("--------------------------------")
