"""Synthetic tactic-level exercises; no claim of observed incidents or AI generation."""
import json
import random
from pathlib import Path

ROLE_LEVELS = {
    "Student": "easy",
    "IT Support": "easy",
    "Junior SOC Analyst": "easy_medium",
    "Junior Pentester": "medium",
    "SOC Analyst": "medium",
    "Pentester": "medium_hard",
    "Senior SOC Analyst": "hard",
    "Senior Pentester": "hard",
    "Threat Hunter": "hard",
    "Incident Responder": "hard"
}

TEMPLATE_FILE = Path(__file__).resolve().parents[1] / 'data' / 'scenario_templates.json'


def load_templates():
    data = json.loads(TEMPLATE_FILE.read_text(encoding='utf-8'))
    if not data.get('industries') or not data.get('events') or not data.get('evidence_sources'):
        raise ValueError('Scenario templates are incomplete.')
    return data


def choose_primary_tactic(tactics):
    return tactics[0].lower() if tactics else 'execution'


def generate_scenario(technique):
    data = load_templates()
    tactic = choose_primary_tactic(technique.get('tactics', []))
    # No execution fallback for unsupported tactics: the exercise scope stays explicit.
    events = data['events'].get(tactic)
    event = random.choice(events) if events else 'a monitoring alert requires investigation; no tactic-specific template is available'
    return (f"SYNTHETIC TRAINING EXERCISE — not an incident report\n\n"
            f"Organisation: {random.choice(data['industries'])}\n"
            f"Prompt: {event}.\n\n"
            f"Study reference: {technique['id']} — {technique['name']}\n"
            f"Tactic: {tactic}\n"
            "The generic prompt does not establish this technique. Review its description and identify what evidence would distinguish it from alternatives.")


def generate_quiz(technique, role='Student'):
    data = load_templates()
    tactic = choose_primary_tactic(technique.get('tactics', []))
    sources = data['evidence_sources'].get(tactic)
    answer = ('Review ' + ', '.join(sources) + ' in the incident time window.') if sources else 'Collect relevant telemetry and establish a timeline before proposing a technique.'
    options = [answer, 'Assign the study technique based only on the prompt.',
               'Block all external traffic before preserving evidence.',
               'Treat the absence of an antivirus alert as proof of safety.']
    random.shuffle(options)
    return {'question': 'Which approach best supports this tactic-level investigation?',
            'options': options, 'answer': answer, 'role': role,
            'difficulty': ROLE_LEVELS.get(role, 'easy'),
            'explanation': 'This is a basic triage exercise. Role labels do not represent calibrated difficulty or measured analyst proficiency.'}
