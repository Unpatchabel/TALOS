import unittest
import tempfile
from pathlib import Path
from datetime import date
from core.indicator_router import classify_indicator,hash_mentions
from core.incident_feed import parse_global_csv
from core.intelligence_feed import refresh_sources,geographic_records
from core.presentation_text import simulation_text, report_for_export
from core.scenario_engine import load_cases

class FinalReleaseTests(unittest.TestCase):
    def test_url_routes_to_host_without_path_or_credentials(self):
        self.assertEqual(classify_indicator("https://chat.deepseek.com/"),("domain","chat.deepseek.com"))
        self.assertEqual(classify_indicator("https://example.org/path?query=private"),("domain","example.org"))
        self.assertEqual(classify_indicator("https://8.8.8.8:443/path"),("ip","8.8.8.8"))
        self.assertEqual(classify_indicator("8.8.8.8"),("ip","8.8.8.8"))
        self.assertEqual(classify_indicator("A"*64),("hash","a"*64))
        for value in ("http://127.0.0.1/","http://[::1]/","https://user:pass@example.org","file:///etc/passwd","https://example.org:bad"):
            with self.subTest(value=value),self.assertRaises(ValueError):classify_indicator(value)

    def test_hash_lookup_exact_and_missing(self):
        digest="a"*64
        items=[{"record":{"title":"Hash report","text":digest}},{"record":{"title":"Long hex","text":digest+"b"}}]
        self.assertEqual(hash_mentions(digest,items),items[:1])
        self.assertEqual(hash_mentions("c"*64,items),[])

    def fixture(self,day):
        return ("# ICCSO CC BY 4.0\ndate,organisation,country,uk impact,sector,region,attack type,status,source URL\n"
                f"{day},A,United Kingdom,no,Finance,UK,Data breach,confirmed,https://example.org/a\n"
                f"{day},B,Japan,no,Healthcare,Japan,Ransomware,confirmed,https://example.org/b\n"
                f"{day},C,France,no,Finance,France,Data breach,reported,https://example.org/c\n"
                f"{day},D,Unknown,no,Finance,Unknown,Data breach,confirmed,https://example.org/d\n"
                f"{day},E,Canada,no,Finance,Canada,Data breach,confirmed,javascript:alert(1)\n").encode()

    def test_geo_confirmed_only_with_source_and_country(self):
        rows=parse_global_csv(self.fixture("2026-12-22"),now=date(2026,12,22))
        self.assertEqual({r["country"] for r in rows},{"United Kingdom","Japan"})
        self.assertEqual(rows[1]["category"],"Ransomware")
        self.assertTrue(all(r["url"].startswith("https://") for r in rows))
        self.assertEqual(parse_global_csv(self.fixture("2026-09-01"),now=date(2026,12,22)),[])

    def test_refresh_retains_on_schema_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"intelligence.sqlite3"
            good=refresh_sources(["global_incidents"],db,fetch=lambda url:self.fixture(date.today().isoformat()))
            self.assertEqual(good[0]["count"],2)
            bad=refresh_sources(["global_incidents"],db,fetch=lambda url:b"no recognizable header")
            self.assertTrue(bad[0]["error"])
            self.assertEqual(len(geographic_records(db)),2)

    def test_story_and_presentation_exports(self):
        self.assertEqual(simulation_text("At fictional GulfLink Fuels"),"At GulfLink Fuels")
        self.assertTrue(all("fictional" not in " ".join(c["scene"]).lower() for c in load_cases()))
        saved={"type":"fictional_training_exercise","fictional_exercise":{"title":"AOTIS at GulfLink (fictional)","scene":["At fictional GulfLink, the alert arrives."]},
               "source_facts":{"source_text":"Exact source mentions fictional AOTIS."}}
        result=report_for_export(saved)
        self.assertEqual(result["type"],"training_simulation")
        self.assertIn("simulation_exercise",result)
        self.assertEqual(result["simulation_exercise"]["title"],"TALOS at GulfLink")
        self.assertEqual(result["source_facts"],saved["source_facts"])

if __name__=="__main__": unittest.main()
