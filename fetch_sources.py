import base64
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import (
    urlsplit,
    urlunsplit,
    unquote,
    quote
)

# تنها منبع فعال
URLS = [
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
]

SOURCE = Path("clash-source.txt")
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
    name.lower(): (flag, name)
    for flag, name in COUNTRIES.values()
}

FLAG_COUNTRIES = {
    flag: name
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

        decoded = raw.decode(
            "utf-8",
            errors="ignore"
        )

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
    name = unquote(name)

    # تشخیص نام کامل کشور
    match = COUNTRY_PATTERN.search(name)

    if match:
        return COUNTRY_NAMES[
            match.group(1).lower()
        ]

    # تشخیص کد کشور
    for code, result in COUNTRIES.items():
        pattern = rf"(?<![A-Z]){code}(?![A-Z])"

        if re.search(pattern, name, re.IGNORECASE):
            return result

    # تشخیص پرچم موجود
    flag_match = re.search(
        r"[\U0001F1E6-\U0001F1FF]{2}",
        name
    )

    if flag_match:
        flag = flag_match.group(0)

        return (
            flag,
            FLAG_COUNTRIES.get(flag, "")
        )

    return "", ""


def get_old_name(link):
    if link.lower().startswith("vmess://"):
        payload = link[8:]

        decoded = base64.b64decode(
            payload + "=" * (-len(payload) % 4),
            altchars=b"-_"
        ).decode("utf-8")

        config = json.loads(decoded)

        return config.get("ps", "")

    return unquote(urlsplit(link).fragment)


def rename_config(link):
    try:
        old_name = get_old_name(link)
        flag, country = detect_country(old_name)

        if flag and country:
            new_name = f"{flag} {country} | {CHANNEL}"
        elif flag:
            new_name = f"{flag} | {CHANNEL}"
        else:
            new_name = CHANNEL

        # VMess
        if link.lower().startswith("vmess://"):
            payload = link[8:]

            decoded = base64.b64decode(
                payload + "=" * (-len(payload) % 4),
                altchars=b"-_"
            ).decode("utf-8")

            config = json.loads(decoded)
            config["ps"] = new_name

            encoded = base64.b64encode(
                json.dumps(
                    config,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")

            return "vmess://" + encoded

        # VLESS / Trojan / Shadowsocks
        parts = urlsplit(link)

        return urlunsplit((
            parts.scheme,
            parts.netloc,
            parts.path,
            parts.query,
            quote(new_name, safe="")
        ))

    except Exception as error:
        print(f"Rename error: {error}")
        raise


def make_unique_names(configs):
    result = []
    used = set()
    counters = {}

    for link in sorted(configs):
        name = get_old_name(link)

        if name not in used:
            used.add(name)
            result.append(link)
            continue

        counters[name] = counters.get(name, 1) + 1

        new_name = re.sub(
            r" \| @vpnclientpro3$",
            f" {counters[name]} | @vpnclientpro3",
            name
        )

        if new_name == name:
            new_name = f"{name} {counters[name]}"

        if link.lower().startswith("vmess://"):
            payload = link[8:]

            config = json.loads(
                base64.b64decode(
                    payload + "=" * (-len(payload) % 4),
                    altchars=b"-_"
                ).decode("utf-8")
            )

            config["ps"] = new_name

            encoded = base64.b64encode(
                json.dumps(
                    config,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")

            link = "vmess://" + encoded

        else:
            parts = urlsplit(link)

            link = urlunsplit((
                parts.scheme,
                parts.netloc,
                parts.path,
                parts.query,
                quote(new_name, safe="")
            ))

        used.add(new_name)
        result.append(link)

    return result


# دریافت منبع جدید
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
            ).decode(
                "utf-8",
                errors="ignore"
            )

        links = collect_links(data)

        collected.update(links)

        print(
            f"[{index}/{len(URLS)}] OK | "
            f"{len(links)} configs"
        )

    except Exception as error:
        print(f"ERROR | {url} | {error}")


# جلوگیری از پاک شدن خروجی در صورت خطای منبع
if not collected:
    raise SystemExit(
        "ERROR: No public configurations downloaded. "
        "Old output files were preserved."
    )


# تغییر نام تمام کانفیگ‌های جدید
renamed = set()

for link in collected:
    renamed.add(rename_config(link))


# یکتا کردن نام‌ها
final_configs = make_unique_names(renamed)

if not final_configs:
    raise SystemExit("ERROR: Final config list is empty")


# بازنویسی کامل فایل‌ها
output = "\n".join(sorted(final_configs)) + "\n"

REMOTE.write_text(
    output,
    encoding="utf-8"
)

SOURCE.write_text(
    output,
    encoding="utf-8"
)


print("--------------------------------")
print("VPNCLIENTPRO3 SOURCE UPDATE")
print("Sources:", len(URLS))
print("Downloaded configs:", len(collected))
print("Renamed configs:", len(final_configs))
print("Manual configs: 0")
print("Old manual configs: excluded")
print("Brand:", CHANNEL)
print("Output:", SOURCE)
print("--------------------------------")
