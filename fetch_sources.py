import base64
import re
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, unquote, quote

URLS = [
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
]

SOURCE = Path("clash-source.txt")
MANUAL = Path("clash-manual.txt")
REMOTE = Path("clash-remote.txt")

CHANNEL = "@vpnclientpro3"

PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")

PATTERN = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>]+",
    re.IGNORECASE
)

COUNTRIES = {
    "DE": ("🇩🇪", "Germany"),
    "FI": ("🇫🇮", "Finland"),
    "US": ("🇺🇸", "USA"),
    "FR": ("🇫🇷", "France"),
    "NL": ("🇳🇱", "Netherlands"),
    "GB": ("🇬🇧", "UK"),
    "UK": ("🇬🇧", "UK"),
    "TR": ("🇹🇷", "Turkey"),
    "CA": ("🇨🇦", "Canada"),
    "SE": ("🇸🇪", "Sweden"),
    "CH": ("🇨🇭", "Switzerland"),
    "AT": ("🇦🇹", "Austria"),
    "RU": ("🇷🇺", "Russia"),
    "JP": ("🇯🇵", "Japan"),
    "SG": ("🇸🇬", "Singapore"),
    "HK": ("🇭🇰", "Hong Kong"),
    "KR": ("🇰🇷", "South Korea"),
    "IN": ("🇮🇳", "India"),
    "BR": ("🇧🇷", "Brazil"),
    "PL": ("🇵🇱", "Poland"),
    "RO": ("🇷🇴", "Romania"),
    "UA": ("🇺🇦", "Ukraine"),
    "ES": ("🇪🇸", "Spain"),
    "IT": ("🇮🇹", "Italy"),
    "BE": ("🇧🇪", "Belgium"),
    "CZ": ("🇨🇿", "Czechia"),
    "DK": ("🇩🇰", "Denmark"),
    "NO": ("🇳🇴", "Norway"),
    "IE": ("🇮🇪", "Ireland"),
    "AU": ("🇦🇺", "Australia"),
    "AE": ("🇦🇪", "UAE"),
    "IR": ("🇮🇷", "Iran"),
    "BG": ("🇧🇬", "Bulgaria"),
    "GR": ("🇬🇷", "Greece"),
    "ID": ("🇮🇩", "Indonesia"),
    "MY": ("🇲🇾", "Malaysia"),
    "TH": ("🇹🇭", "Thailand"),
    "VN": ("🇻🇳", "Vietnam"),
    "TW": ("🇹🇼", "Taiwan"),
    "MX": ("🇲🇽", "Mexico"),
    "AR": ("🇦🇷", "Argentina"),
    "CL": ("🇨🇱", "Chile"),
    "PT": ("🇵🇹", "Portugal"),
    "MD": ("🇲🇩", "Moldova"),
    "AL": ("🇦🇱", "Albania"),
    "AF": ("🇦🇫", "Afghanistan"),
}

COUNTRY_NAMES = {
    name.lower(): flag
    for flag, name in COUNTRIES.values()
}

COUNTRY_PATTERN = re.compile(
    r"\b(" + "|".join(
        sorted(COUNTRY_NAMES.keys(), key=len, reverse=True)
    ) + r")\b",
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
            found.update(
                collect_links(decoded, depth + 1)
            )

    for line in text.splitlines():
        line = line.strip()

        if not line or extract_links(line):
            continue

        decoded = decode_base64(line)

        if decoded:
            found.update(
                collect_links(decoded, depth + 1)
            )

    return found


def detect_country(name):
    decoded = unquote(name)

    # تشخیص کد کشور
    for code, (flag, country) in COUNTRIES.items():
        pattern = rf"(?<![A-Z]){code}(?![A-Z])"

        if re.search(pattern, decoded, re.IGNORECASE):
            return flag, country

    # تشخیص نام کامل کشور
    match = COUNTRY_PATTERN.search(decoded)

    if match:
        country_name = match.group(1).lower()
        return COUNTRY_NAMES[country_name], match.group(1).title()

    # حفظ پرچم موجود
    flag_match = re.search(
        r"[\U0001F1E6-\U0001F1FF]{2}",
        decoded
    )

    if flag_match:
        return flag_match.group(0), ""

    return "", ""


def rename_config(link):
    try:
        if link.lower().startswith("vmess://"):
            payload = link[8:]
            decoded = base64.b64decode(
                payload + "=" * (-len(payload) % 4),
                altchars=b"-_"
            ).decode("utf-8")

            import json
            config = json.loads(decoded)

            old_name = config.get("ps", "")
            flag, country = detect_country(old_name)

            if flag and country:
                config["ps"] = f"{flag} {country} | {CHANNEL}"
            elif flag:
                config["ps"] = f"{flag} | {CHANNEL}"
            else:
                config["ps"] = CHANNEL

            encoded = base64.b64encode(
                json.dumps(
                    config,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")

            return "vmess://" + encoded

        parts = urlsplit(link)

        old_name = unquote(parts.fragment)
        flag, country = detect_country(old_name)

        if flag and country:
            new_name = f"{flag} {country} | {CHANNEL}"
        elif flag:
            new_name = f"{flag} | {CHANNEL}"
        else:
            new_name = CHANNEL

        return urlunsplit((
            parts.scheme,
            parts.netloc,
            parts.path,
            parts.query,
            quote(new_name, safe="")
        ))

    except Exception:
        return link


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

        with urllib.request.urlopen(
            request,
            timeout=40
        ) as response:

            data = response.read(
                5 * 1024 * 1024
            ).decode("utf-8", errors="ignore")

        links = collect_links(data)
        collected.update(links)

        print(
            f"[{index}/{len(URLS)}] OK | "
            f"{len(links)} configs"
        )

    except Exception as error:
        print(f"ERROR | {url} | {error}")


if not collected:
    raise SystemExit(
        "ERROR: No public configurations downloaded"
    )


# تغییر نام کانفیگ‌های عمومی
renamed_remote = {
    rename_config(link)
    for link in collected
}

REMOTE.write_text(
    "\n".join(sorted(renamed_remote)) + "\n",
    encoding="utf-8"
)


# خواندن کانفیگ‌های دستی
manual_configs = set()

if MANUAL.exists():
    manual_text = MANUAL.read_text(
        encoding="utf-8-sig",
        errors="ignore"
    )

    manual_configs = extract_links(manual_text)


# تغییر نام کانفیگ‌های دستی نیز
renamed_manual = {
    rename_config(link)
    for link in manual_configs
}


# ترکیب و حذف تکراری‌ها
combined = renamed_remote | renamed_manual

if not combined:
    raise SystemExit(
        "ERROR: Combined config list is empty"
    )


SOURCE.write_text(
    "\n".join(sorted(combined)) + "\n",
    encoding="utf-8"
)


print("--------------------------------")
print("VPNCLIENTPRO3 SOURCE UPDATE")
print("Sources:", len(URLS))
print("Public configs:", len(collected))
print("Manual configs:", len(manual_configs))
print("Total unique configs:", len(combined))
print("Brand:", CHANNEL)
print("Output:", SOURCE)
print("--------------------------------")
