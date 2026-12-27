
import base64
import json
import re
import urllib.request

from pathlib import Path
from urllib.parse import (
    urlsplit,
    urlunsplit,
    unquote,
    quote,
    parse_qs
)

# تنها منبع فعال
URLS = [
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
]

SOURCE = Path("clash-source.txt")
REMOTE = Path("clash-remote.txt")

CHANNEL = "@vpnclientpro3"
MAX_CONFIGS = 2000
MAX_DOWNLOAD = 15 * 1024 * 1024

SCHEMES = (
    "vless",
    "vmess",
    "trojan",
    "ss",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
)

PATTERN = re.compile(
    r"(?:"
    + "|".join(SCHEMES)
    + r")://[^\s\"'<>]+",
    re.IGNORECASE
)

COUNTRIES = {
    "DE": ("🇩🇪", "Germany"),
    "FI": ("🇫🇮", "Finland"),
    "US": ("🇺🇸", "United States"),
    "FR": ("🇫🇷", "France"),
    "NL": ("🇳🇱", "Netherlands"),
    "GB": ("🇬🇧", "United Kingdom"),
    "UK": ("🇬🇧", "United Kingdom"),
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
    "AE": ("🇦🇪", "United Arab Emirates"),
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
    "EE": ("🇪🇪", "Estonia"),
    "UA": ("🇺🇦", "Ukraine"),
    "CY": ("🇨🇾", "Cyprus"),
    "IS": ("🇮🇸", "Iceland"),
    "LU": ("🇱🇺", "Luxembourg"),
    "SK": ("🇸🇰", "Slovakia"),
    "SI": ("🇸🇮", "Slovenia"),
    "HR": ("🇭🇷", "Croatia"),
    "RS": ("🇷🇸", "Serbia"),
    "BA": ("🇧🇦", "Bosnia and Herzegovina"),
    "MK": ("🇲🇰", "North Macedonia"),
    "ME": ("🇲🇪", "Montenegro"),
    "GE": ("🇬🇪", "Georgia"),
    "AM": ("🇦🇲", "Armenia"),
    "AZ": ("🇦🇿", "Azerbaijan"),
    "KZ": ("🇰🇿", "Kazakhstan"),
    "UZ": ("🇺🇿", "Uzbekistan"),
    "PK": ("🇵🇰", "Pakistan"),
    "BD": ("🇧🇩", "Bangladesh"),
    "NP": ("🇳🇵", "Nepal"),
    "LK": ("🇱🇰", "Sri Lanka"),
    "PH": ("🇵🇭", "Philippines"),
    "KH": ("🇰🇭", "Cambodia"),
    "LA": ("🇱🇦", "Laos"),
    "MM": ("🇲🇲", "Myanmar"),
    "SA": ("🇸🇦", "Saudi Arabia"),
    "QA": ("🇶🇦", "Qatar"),
    "BH": ("🇧🇭", "Bahrain"),
    "KW": ("🇰🇼", "Kuwait"),
    "OM": ("🇴🇲", "Oman"),
    "EG": ("🇪🇬", "Egypt"),
    "ZA": ("🇿🇦", "South Africa"),
    "NG": ("🇳🇬", "Nigeria"),
    "KE": ("🇰🇪", "Kenya"),
    "MA": ("🇲🇦", "Morocco"),
    "TN": ("🇹🇳", "Tunisia"),
    "PE": ("🇵🇪", "Peru"),
    "CO": ("🇨🇴", "Colombia"),
    "VE": ("🇻🇪", "Venezuela"),
    "UY": ("🇺🇾", "Uruguay"),
    "EC": ("🇪🇨", "Ecuador"),
    "CR": ("🇨🇷", "Costa Rica"),
    "PA": ("🇵🇦", "Panama"),
    "NZ": ("🇳🇿", "New Zealand"),
}

ALIASES = {
    "usa": "US",
    "united states": "US",
    "america": "US",
    "uk": "GB",
    "britain": "GB",
    "england": "GB",
    "uae": "AE",
    "south korea": "KR",
    "korea": "KR",
    "the netherlands": "NL",
    "czech republic": "CZ",
    "viet nam": "VN",
    "uae": "AE",
}

COUNTRY_NAMES = {}

for code, (flag, name) in COUNTRIES.items():
    COUNTRY_NAMES[name.lower()] = (flag, name)
    COUNTRY_NAMES[code.lower()] = (flag, name)

for alias, code in ALIASES.items():
    COUNTRY_NAMES[alias] = COUNTRIES[code]

NAME_PATTERN = re.compile(
    r"(?<![a-z])("
    + "|".join(
        re.escape(x)
        for x in sorted(COUNTRY_NAMES, key=len, reverse=True)
    )
    + r")(?![a-z])",
    re.IGNORECASE
)


def decode_base64(text):
    value = re.sub(r"\s+", "", text.strip())

    if not value:
        return None

    value += "=" * (-len(value) % 4)

    for altchars in (b"-_", None):
        try:
            raw = base64.b64decode(
                value,
                altchars=altchars,
                validate=False
            )

            decoded = raw.decode(
                "utf-8",
                errors="strict"
            )

            if decoded:
                return decoded

        except Exception:
            pass

    return None


def encode_vmess(config):
    raw = json.dumps(
        config,
        ensure_ascii=False,
        separators=(",", ":")
    ).encode("utf-8")

    return "vmess://" + base64.b64encode(raw).decode("ascii")


def extract_links(text):
    result = set()

    for match in PATTERN.findall(text):
        link = match.strip().rstrip(
            "),;]}>'\""
        )

        if link:
            result.add(link)

    return result


def collect_links(text, depth=0):
    if not text or depth > 5:
        return set()

    found = extract_links(text)

    # اگر محتوا لینک مستقیم دارد، همان‌ها کافی هستند.
    if found:
        return found

    decoded = decode_base64(text.strip())

    if decoded and decoded != text:
        return collect_links(decoded, depth + 1)

    result = set()

    for line in text.splitlines():
        line = line.strip()

        if not line:
            continue

        direct = extract_links(line)

        if direct:
            result.update(direct)
            continue

        decoded_line = decode_base64(line)

        if decoded_line:
            result.update(
                collect_links(decoded_line, depth + 1)
            )

    return result


def get_old_name(link):
    if link.lower().startswith("vmess://"):
        decoded = decode_base64(link[8:])

        if not decoded:
            raise ValueError("Invalid VMess data")

        config = json.loads(decoded)
        return str(config.get("ps") or "")

    return unquote(urlsplit(link).fragment)


def detect_country(name):
    name = unquote(name or "")

    # ابتدا پرچم موجود را بررسی می‌کنیم.
    flag_match = re.search(
        r"[\U0001F1E6-\U0001F1FF]{2}",
        name
    )

    if flag_match:
        flag = flag_match.group(0)

        for country_flag, country_name in COUNTRIES.values():
            if country_flag == flag:
                return country_flag, country_name

    # تشخیص نام کامل کشور یا نام مستعار
    match = NAME_PATTERN.search(name)

    if match:
        return COUNTRY_NAMES[
            match.group(1).lower()
        ]

    # تشخیص کد کشور با مرز مشخص
    upper_name = name.upper()

    for code, result in COUNTRIES.items():
        pattern = (
            r"(?<![A-Z0-9])"
            + re.escape(code)
            + r"(?![A-Z0-9])"
        )

        if re.search(pattern, upper_name):
            return result

    return "", ""


def get_link_host(link):
    try:
        if link.lower().startswith("vmess://"):
            decoded = decode_base64(link[8:])

            if decoded:
                data = json.loads(decoded)
                return str(data.get("add") or "")

        return urlsplit(link).hostname or ""

    except Exception:
        return ""


def make_new_name(link):
    old_name = get_old_name(link)

    flag, country = detect_country(old_name)

    # اگر نام قبلی کشور نداشت، شناسه میزبان بررسی شود.
    if not country:
        host = get_link_host(link)
        flag, country = detect_country(host)

    if flag and country:
        return f"{flag} {country} | {CHANNEL}"

    # پرچم جعلی تولید نمی‌کنیم.
    return CHANNEL


def replace_name(link, new_name):
    if link.lower().startswith("vmess://"):
        decoded = decode_base64(link[8:])

        if not decoded:
            raise ValueError("Invalid VMess data")

        config = json.loads(decoded)
        config["ps"] = new_name

        return encode_vmess(config)

    parts = urlsplit(link)

    return urlunsplit((
        parts.scheme,
        parts.netloc,
        parts.path,
        parts.query,
        quote(new_name, safe="")
    ))


def rename_config(link):
    return replace_name(
        link,
        make_new_name(link)
    )


def unique_configs(configs):
    result = []
    used_names = set()
    seen_links = set()
    counters = {}

    for link in sorted(configs):
        try:
            name = get_old_name(link)

            if name in used_names:
                counters[name] = counters.get(name, 1) + 1
                new_name = f"{name} {counters[name]}"
            else:
                new_name = name

            renamed = replace_name(link, new_name)

            if renamed in seen_links:
                continue

            used_names.add(new_name)
            seen_links.add(renamed)
            result.append(renamed)

        except Exception as error:
            print("Unique name error:", error)

    return result


def download_source(url):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 VPNCLIENTPRO3",
            "Accept": "text/plain,*/*"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=60
    ) as response:

        data = response.read(MAX_DOWNLOAD + 1)

    if len(data) > MAX_DOWNLOAD:
        raise ValueError("Source exceeds download size limit")

    return data.decode(
        "utf-8-sig",
        errors="ignore"
    )


def main():
    collected = set()

    for index, url in enumerate(URLS, 1):
        try:
            data = download_source(url)
            links = collect_links(data)

            collected.update(links)

            print(
                f"[{index}/{len(URLS)}] "
                f"Downloaded: {len(links)}"
            )

        except Exception as error:
            print(
                f"Source error [{index}]: {error}"
            )

    if not collected:
        raise SystemExit(
            "ERROR: No configurations downloaded. "
            "Existing files preserved."
        )

    print("Total downloaded:", len(collected))

    renamed = set()
    rename_errors = 0

    for link in collected:
        try:
            renamed.add(rename_config(link))

        except Exception as error:
            rename_errors += 1
            if rename_errors <= 10:
                print("Rename error:", error)

    if not renamed:
        raise SystemExit(
            "ERROR: All configurations failed renaming."
        )

    final_configs = unique_configs(renamed)

    if not final_configs:
        raise SystemExit(
            "ERROR: Final configuration list is empty."
        )

    # محدودیت نهایی
    final_configs = final_configs[:MAX_CONFIGS]

    # آمار پروتکل‌ها
    protocol_counts = {}

    for link in final_configs:
        protocol = link.split("://", 1)[0].lower()

        protocol_counts[protocol] = (
            protocol_counts.get(protocol, 0) + 1
        )

    output = "\n".join(final_configs) + "\n"

    # نوشتن موقت؛ سپس جایگزینی فایل‌ها
    temp_source = SOURCE.with_suffix(".tmp")
    temp_remote = REMOTE.with_suffix(".tmp")

    temp_source.write_text(
        output,
        encoding="utf-8"
    )

    temp_remote.write_text(
        output,
        encoding="utf-8"
    )

    temp_source.replace(SOURCE)
    temp_remote.replace(REMOTE)

    print("--------------------------------")
    print("VPNCLIENTPRO3 SOURCE UPDATE")
    print("Sources:", len(URLS))
    print("Downloaded:", len(collected))
    print("Renamed:", len(renamed))
    print("Final:", len(final_configs))
    print("Rename errors:", rename_errors)
    print("Manual configs: excluded")
    print("Brand:", CHANNEL)
    print("Protocol statistics:")

    for protocol, count in sorted(protocol_counts.items()):
        print(f"  {protocol}: {count}")

    print("Output:", SOURCE)
    print("--------------------------------")


if __name__ == "__main__":
    main()
