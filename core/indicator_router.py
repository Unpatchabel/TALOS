"""Classify an indicator without contacting the input host."""
import ipaddress
import re
from urllib.parse import urlsplit
from core.domain_investigation import normalize_domain
from core.ip_investigation import normalize_public_ip

def classify_indicator(value):
    value = str(value).strip()
    if not value or len(value)>2048 or any(c.isspace() for c in value):
        raise ValueError("Enter one public IP, domain, HTTP(S) URL or MD5/SHA-1/SHA-256 hash.")
    if re.fullmatch(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})",value):
        return "hash",value.lower()
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return "ip",str(normalize_public_ip(value))
    if "://" in value:
        try:
            parsed=urlsplit(value)
            if parsed.scheme.lower() not in {"http","https"} or parsed.username or parsed.password or not parsed.hostname:
                raise ValueError
            # Validate malformed ports, but do not contact the URL/port/path.
            _=parsed.port
            host=parsed.hostname
        except ValueError:
            raise ValueError("Enter a public HTTP or HTTPS URL without credentials.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host.rstrip(".").split(".")[-1].isdigit():raise ValueError("Enter a valid public domain or IP address.")
            return "domain",normalize_domain(host)
        return "ip",str(normalize_public_ip(host))
    if value.rstrip(".").split(".")[-1].isdigit():raise ValueError("Enter a valid public domain or IP address.")
    return "domain",normalize_domain(value)

def hash_mentions(value,items):
    kind,digest=classify_indicator(value)
    if kind!="hash":raise ValueError("Enter a supported file hash.")
    rx=re.compile(r"(?<![a-f0-9])"+re.escape(digest)+r"(?![a-f0-9])",re.I)
    return [i for i in items if rx.search(i["record"]["title"]+" "+i["record"]["text"])]
