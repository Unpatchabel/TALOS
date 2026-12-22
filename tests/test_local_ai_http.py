"""HTTP smoke tests use a local synthetic server, never an actual model."""
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from core import local_ai
from core.intelligence_nlp import analyze_record
from test_local_ai import RECORD, OUTPUT

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        self.respond()
    def do_POST(self):
        size=int(self.headers["Content-Length"])
        self.server.payloads.append(json.loads(self.rfile.read(size)))
        self.respond()
    def respond(self):
        mode=self.server.mode
        if self.path=="/api/tags":
            data=json.dumps({"models":[{"name":local_ai.DEFAULT_MODEL,"digest":"fixture","size":123}]}).encode()
        else:
            if mode=="redirect":
                self.send_response(302);self.send_header("Location","http://example.invalid");self.end_headers();return
            if mode=="http_error":
                self.send_response(503);self.end_headers();return
            if mode=="oversized": data=b"x"*(local_ai.MAX_RESPONSE+1)
            elif mode=="malformed": data=b"not-json"
            elif mode=="timeout":
                time.sleep(0.2);data=b"{}"
            else:
                output=dict(OUTPUT)
                if mode=="bad_id": output["summary_evidence_id"]="E99"
                data=json.dumps({"done":True,"model":local_ai.DEFAULT_MODEL,"message":{"content":json.dumps(output)}}).encode()
        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)));self.end_headers()
        try: self.wfile.write(data)
        except ConnectionError: pass

class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0), Handler)
        cls.server.daemon_threads=True
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.patch=patch.object(local_ai,"BASE_URL",f"http://127.0.0.1:{cls.server.server_port}")
        cls.patch.start()
    @classmethod
    def tearDownClass(cls):
        cls.patch.stop();cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def setUp(self):
        self.server.mode="ok";self.server.payloads=[]
    def test_real_http_roundtrip(self):
        result=local_ai.generate(RECORD,analyze_record(RECORD),local_ai.DEFAULT_MODEL,"Healthcare","Advanced")
        self.assertEqual(result["llm_output"]["summary_evidence"]["quote"],RECORD["text"])
        self.assertEqual(len(self.server.payloads),1)
        self.assertEqual(self.server.payloads[0]["model"],local_ai.DEFAULT_MODEL)
        self.assertIn("E02",self.server.payloads[0]["format"]["properties"]["summary_evidence_id"]["enum"])
    def test_http_invalid_reference(self):
        self.server.mode="bad_id"
        with self.assertRaises(local_ai.LocalAIError):
            local_ai.generate(RECORD,analyze_record(RECORD),local_ai.DEFAULT_MODEL,"Healthcare","Advanced")
        self.assertEqual(len(self.server.payloads),2)
    def test_redirect_rejected(self):
        self.server.mode="redirect"
        with self.assertRaisesRegex(local_ai.LocalAIError,"HTTP 302"):local_ai._request("/api/chat",{})
    def test_http_error(self):
        self.server.mode="http_error"
        with self.assertRaisesRegex(local_ai.LocalAIError,"503"):local_ai._request("/api/chat",{})
    def test_response_size(self):
        self.server.mode="oversized"
        with self.assertRaisesRegex(local_ai.LocalAIError,"too large"):local_ai._request("/api/chat",{})
    def test_malformed_json(self):
        self.server.mode="malformed"
        with self.assertRaisesRegex(local_ai.LocalAIError,"valid JSON"):local_ai._request("/api/chat",{})
    def test_socket_timeout(self):
        self.server.mode="timeout"
        with self.assertRaisesRegex(local_ai.LocalAIError,"timed out"):local_ai._request("/api/chat",{},timeout=0.05)
    def test_proxy_environment_ignored(self):
        with patch.dict(os.environ, {"HTTP_PROXY":"http://127.0.0.1:1","NO_PROXY":""}):
            self.assertIn(local_ai.DEFAULT_MODEL,local_ai.list_models())
    def test_server_missing(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            with patch.object(local_ai,"BASE_URL",f"http://127.0.0.1:{sock.getsockname()[1]}"):
                with self.assertRaises(local_ai.LocalAIError):local_ai._request("/api/tags",timeout=0.1)

if __name__=="__main__":
    unittest.main()
