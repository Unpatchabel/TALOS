"""Strict IOC syntax validation. No resolution, retrieval or reputation claims."""
from dataclasses import asdict, dataclass
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str

    def to_dict(self):
        return asdict(self)


def domain(value):
    value = value[:-1] if value.endswith('.') else value
    try:
        value = value.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise ValueError('Invalid internationalized domain.') from exc
    if len(value) > 253 or '.' not in value or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value.split('.')):
        raise ValueError('Use a fully qualified domain with valid DNS labels.')
    if value.split('.')[-1].isdigit():
        raise ValueError('Numeric top-level labels are not accepted.')
    return value


def classify(raw):
    if not isinstance(raw, str) or len(raw) > 2048:
        raise ValueError('Provide one indicator, at most 2048 characters.')
    value = raw.strip()
    if not value or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Empty values, whitespace and control characters are not accepted.')
    try:
        ip = ipaddress.ip_address(value)
        if '%' in value:
            raise ValueError('IPv6 zone identifiers are not accepted.')
        return Indicator('ipv4' if ip.version == 4 else 'ipv6', str(ip))
    except ValueError:
        pass
    if re.fullmatch(r'[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', value):
        return Indicator({32: 'md5', 40: 'sha1', 64: 'sha256'}[len(value)], value.lower())
    if '://' in value:
        try:
            parts = urlsplit(value)
            if parts.scheme.lower() not in ('http', 'https') or not parts.hostname or parts.username is not None or parts.password is not None or '\\' in value:
                raise ValueError('Use an HTTP(S) URL without embedded credentials or backslashes.')
            host = parts.hostname
            try:
                ip = ipaddress.ip_address(host)
                if '%' in host:
                    raise ValueError('Zone identifiers are not supported.')
                host = f'[{ip}]' if ip.version == 6 else str(ip)
            except ValueError:
                host = domain(host)
            port = parts.port
            if port == 0:
                raise ValueError('Port zero is not accepted.')
            authority = host + (f':{port}' if port is not None else '')
            # Path/query are case-sensitive. Preserve them, and preserve fragments.
            return Indicator('url', urlunsplit((parts.scheme.lower(), authority, parts.path, parts.query, parts.fragment)))
        except (ValueError, UnicodeError) as exc:
            raise ValueError('Invalid HTTP(S) URL; check host, credentials and port.') from exc
    return Indicator('domain', domain(value))
