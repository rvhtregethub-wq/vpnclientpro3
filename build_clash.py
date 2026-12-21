    unique = {}
    for p in proxies:
        key = json.dumps(p, sort_keys=True)
        unique[key] = p

    proxies = list(unique.values())

    # محدودیت نهایی 800 سرور
    MAX_PROXIES = 800
    proxies = proxies[:MAX_PROXIES]

    print("Final proxies:", len(proxies))

    for index, p in enumerate(proxies, 1):
        p["name"] = f"VPNCLIENTPRO3 {index:03d}"
