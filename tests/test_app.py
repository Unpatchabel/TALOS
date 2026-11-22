from pathlib import Path
from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / 'app.py'


def test_navigation_investigation_downloads_and_clear():
    app = AppTest.from_file(str(APP)).run(timeout=30)
    assert not app.exception
    for page in ['Reports', 'ATT&CK Explorer', 'Tabletop Simulator', 'IOC Investigation']:
        app.sidebar.radio[0].set_value(page).run()
        assert not app.exception
    app.text_input[0].set_value('HTTPS://EXAMPLE.INVALID/Case')
    app.button[0].click().run()
    assert not app.exception
    assert app.session_state['report']['indicator']['value'] == 'https://example.invalid/Case'
    app.sidebar.radio[0].set_value('Reports').run()
    assert len(app.get('download_button')) == 2
    app.button[0].click().run()
    assert not app.exception
    assert 'No investigation' in app.info[0].value


def test_search_and_exercise_state_survive_reruns():
    app = AppTest.from_file(str(APP)).run(timeout=30)
    app.sidebar.radio[0].set_value('ATT&CK Explorer').run()
    app.text_input[0].set_value('T1059.001')
    app.button[0].click().run()
    assert 'PowerShell' in app.subheader[0].value
    app.checkbox[0].check().run()
    assert 'PowerShell' in app.subheader[0].value
    app.sidebar.radio[0].set_value('Tabletop Simulator').run()
    app.button[0].click().run()
    quiz = app.session_state['exercise']['quiz']
    app.radio[0].set_value(quiz['answer']).run()
    app.button[1].click().run()
    assert app.success
    app.button[0].click().run()
    assert app.radio[0].value is None
    assert not app.exception


def test_invalid_input_does_not_show_previous_notes():
    app = AppTest.from_file(str(APP)).run(timeout=30)
    app.sidebar.radio[0].set_value('IOC Investigation').run()
    app.text_input[0].set_value('example.invalid')
    app.button[0].click().run()
    app.text_input[0].set_value('invalid')
    app.button[0].click().run()
    assert app.error
    app.sidebar.radio[0].set_value('Reports').run()
    assert app.info
