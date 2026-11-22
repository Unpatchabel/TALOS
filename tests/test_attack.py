import pytest
from core import attack_search as attack


def test_dataset_ids_and_filtering():
    all_items = attack.load_techniques()
    ids = [attack.get_attack_id(t) for t in all_items]
    assert len(ids) == len(set(ids))
    assert len(all_items) == 858
    assert 0 < attack.get_technique_count() < len(all_items)
    assert len(attack.get_all_techniques()) == attack.get_technique_count()
    assert all(attack.active(t) for t in attack.filtered())
    assert attack.search_by_id(' t1059.001 ')[0]['name'] == 'PowerShell'
    assert not attack.search_by_id('T1059junk')
    assert not attack.search_by_keyword(' ')
    assert attack.search_by_keyword('powershell')
    old = next(t for t in all_items if not attack.active(t))
    assert not attack.search_by_id(attack.get_attack_id(old))
    assert attack.search_by_id(attack.get_attack_id(old), True)


def test_missing_or_malformed_dataset(monkeypatch, tmp_path):
    monkeypatch.setattr(attack, 'DATASET', tmp_path / 'bad.json')
    attack.load_techniques.cache_clear()
    try:
        with pytest.raises(attack.DatasetError):
            attack.load_techniques()
        attack.DATASET.write_text('{"type":"bundle","objects":{}}')
        with pytest.raises(attack.DatasetError):
            attack.load_techniques()
    finally:
        attack.load_techniques.cache_clear()
