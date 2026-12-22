import unittest
from datetime import datetime, timezone

from core.incident_feed import parse_recent


class IncidentFeedTests(unittest.TestCase):
    def test_only_supported_recent_filing_jurisdictions_become_markers(self):
        today = datetime.now(timezone.utc).strftime("%B %d, %Y")
        html = f'''<table><tr><th>Organization</th></tr>
        <tr><td><a href="/org/alpha">Alpha</a></td><td>100</td>
        <td>{today}</td><td>US-TX</td><td>Regulator</td></tr>
        <tr><td><a href="/org/unknown">Unknown</a></td><td>—</td>
        <td>{today}</td><td>ZZ</td><td>Regulator</td></tr></table>'''
        events = parse_recent(html)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["country"], "United States")
        self.assertEqual(events[0]["jurisdiction"], "US-TX")
        self.assertEqual(events[0]["url"], "https://breachcensus.com/org/alpha")


if __name__ == "__main__":
    unittest.main()
