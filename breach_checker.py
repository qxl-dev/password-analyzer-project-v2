import hashlib

import requests


def check_breach(password):
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        res = requests.get(url, timeout=5)
        res.raise_for_status()
    except requests.RequestException:
        return "Breach check unavailable (network/API issue)."

    hashes = (line.split(':') for line in res.text.splitlines())

    for h, count in hashes:
        if h == suffix:
            return f"Found in breaches {count} times"

    return "Safe - Not found in breaches"
