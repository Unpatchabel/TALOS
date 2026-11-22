from core.attack_search import get_all_techniques
from core.scenario_engine import ROLE_LEVELS, generate_scenario, generate_quiz


def test_every_active_technique_can_generate_training():
    for technique in get_all_techniques():
        scenario = generate_scenario(technique)
        assert 'SYNTHETIC' in scenario
        assert technique['id'] in scenario
        assert 'does not establish this technique' in scenario
        for role in ROLE_LEVELS:
            quiz = generate_quiz(technique, role)
            assert quiz['answer'] in quiz['options']
            assert len(set(quiz['options'])) == 4
            assert quiz['role'] == role


def test_unsupported_tactic_is_explicit():
    t = {'id':'T0000', 'name':'Sample', 'tactics':['reconnaissance']}
    assert 'no tactic-specific template' in generate_scenario(t)
