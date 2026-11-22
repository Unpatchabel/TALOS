import pytest
from core.indicators import classify

@pytest.mark.parametrize('raw,kind,value', [
    (' 8.8.8.8 ', 'ipv4', '8.8.8.8'), ('2001:0db8::1', 'ipv6', '2001:db8::1'),
    ('EXAMPLE.COM.', 'domain', 'example.com'), ('bücher.example', 'domain', 'xn--bcher-kva.example'),
    ('HTTPS://EXAMPLE.COM/Case?Token=AbC#Part', 'url', 'https://example.com/Case?Token=AbC#Part'),
    ('http://[2001:db8::1]:8080/a', 'url', 'http://[2001:db8::1]:8080/a'),
    ('A'*32, 'md5', 'a'*32), ('B'*40, 'sha1', 'b'*40), ('C'*64, 'sha256', 'c'*64),
])
def test_normalization(raw, kind, value):
    item = classify(raw)
    assert (item.kind, item.value) == (kind, value)

@pytest.mark.parametrize('value', ['', '\n', '999.1.1.1', 'a..com', '-bad.com', 'bad-.com',
    'g'*32, 'ftp://example.com/a', 'file:///etc/passwd', 'http://user:secret@example.com',
    'http://example.com:99999', 'http://example.com:0', 'http://example.com\\@localhost',
    'http://', 'a b.com', 'example.com\x00', 'x'*2049, 'http://[bad-ip]/', 'fe80::1%eth0',
    'example.com..'])
def test_reject_invalid(value):
    with pytest.raises(ValueError):
        classify(value)
