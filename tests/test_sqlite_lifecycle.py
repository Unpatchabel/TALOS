"""Explicitly verify closure even where POSIX allows deleting open DB files."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from core.ip_investigation import save_case,list_cases,load_case
from core.domain_investigation import save_domain_case,list_domain_cases,load_domain_case

class TrackingConnection(sqlite3.Connection):
    def close(self):
        self.closed_by_client=True
        return super().close()

class SQLiteLifecycleTests(unittest.TestCase):
    def check_case(self, save, listing, load, kind):
        real_connect=sqlite3.connect
        connections=[]
        def track(*args,**kwargs):
            db=real_connect(*args,**kwargs,factory=TrackingConnection)
            db.closed_by_client=False
            connections.append(db)
            return db
        case={"id":"fixture","updated_at":"2026-01-01","indicator":{"type":kind,"value":"example.invalid"},"verdict":"Insufficient evidence"}
        with tempfile.TemporaryDirectory() as temp, patch("core.ip_investigation.sqlite3.connect",side_effect=track):
            db_path=Path(temp)/"fixture.sqlite3"
            save(case,db_path)
            self.assertEqual(len(listing(db_path)),1)
            self.assertEqual(load("fixture",db_path),case)
            with self.assertRaises(ValueError):load("absent",db_path)
            with self.assertRaises(KeyError):save({},db_path)
            self.assertEqual(len(connections),5)
            self.assertTrue(all(db.closed_by_client for db in connections))
            for db in connections:
                with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
            db_path.unlink()
    def test_ip_connections_closed_on_success_and_error(self):
        self.check_case(save_case,list_cases,load_case,"ip")
    def test_domain_connections_closed_on_success_and_error(self):
        self.check_case(save_domain_case,list_domain_cases,load_domain_case,"domain")

if __name__=="__main__": unittest.main()
