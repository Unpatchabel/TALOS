import json
import socket
from core.pipeline import investigate, report_json, report_text


def test_offline_report_has_no_unfounded_verdict(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError('Network access attempted')
    monkeypatch.setattr(socket, 'getaddrinfo', denied)
    monkeypatch.setattr(socket, 'create_connection', denied)
    for value in ['192.0.2.1', 'example.invalid', 'https://example.invalid/A?b=C', 'a'*64]:
        r = investigate(value)
        assert r['assessment']['reputation'] == 'unknown'
        assert r['attack_mappings'] == []
        assert all(o['source'] for o in r['observations'])
        assert json.loads(report_json(r)) == r
        assert r['indicator']['value'] in report_text(r)
        assert r['created_at'].endswith('+00:00')


def test_internal_url_is_never_visited():
    assert investigate('http://127.0.0.1/admin')['mode'] == 'offline'
