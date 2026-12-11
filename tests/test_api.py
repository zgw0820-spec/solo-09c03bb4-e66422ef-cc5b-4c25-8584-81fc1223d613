"""In-process HTTP API tests (server on an ephemeral port + temp data)."""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from btfplatform.server import build_server

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="btf-unittest-")
        cls.httpd = build_server(cls.tmp, str(SAMPLES), host="127.0.0.1", port=0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)

    def call(self, method, path, body=None, headers=None):
        data = None
        hdrs = dict(headers or {})
        if isinstance(body, dict):
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def json_call(self, method, path, body=None, headers=None):
        st, _h, raw = self.call(method, path, body, headers)
        return st, json.loads(raw.decode())

    def test_health_and_catalog(self):
        st, _h, raw = self.call("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["status"], "ok")
        st, cat = self.json_call("GET", "/api/v1")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(cat["routes"]), 25)

    def test_verify_verdict_and_strict_status(self):
        bad = (SAMPLES / "bad_magic_swapped.btf").read_bytes()
        st, rep = self.json_call("POST", "/api/v1/verify", bad,
                                 {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 200)
        self.assertFalse(rep["valid"])
        self.assertEqual(rep["error"]["code"], "bad_magic")
        self.assertEqual(rep["error"]["offset"], 0)
        st, rep = self.json_call("POST", "/api/v1/validate", bad,
                                 {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 422)
        self.assertEqual(rep["error"]["code"], "bad_magic")
        good = (SAMPLES / "valid_minimal.btf").read_bytes()
        st, rep = self.json_call("POST", "/api/v1/verify", good,
                                 {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 200)
        self.assertTrue(rep["valid"])

    def test_fixture_raw_and_manifest(self):
        st, fx = self.json_call("GET", "/api/v1/fixtures")
        self.assertEqual(st, 200)
        self.assertEqual(len(fx["fixtures"]), 24)
        st, _h, raw = self.call("GET", "/api/v1/fixtures/valid_minimal/raw")
        self.assertEqual(st, 200)
        self.assertEqual(raw, (SAMPLES / "valid_minimal.btf").read_bytes())

    def test_library_gate_and_identity(self):
        bad = (SAMPLES / "bad_bitfield_out_of_range.btf").read_bytes()
        st, rep = self.json_call("POST", "/api/v1/library/samples?name=x", bad,
                                 {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 422)
        self.assertEqual(rep["error"]["code"], "bitfield_out_of_range")
        good = (SAMPLES / "valid_whitelist.btf").read_bytes()
        st, rep = self.json_call("POST",
                                 "/api/v1/library/samples?name=wl", good,
                                 {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 201, rep)
        sid = rep["sample"]["id"]
        st, _h, raw = self.call("GET", f"/api/v1/library/samples/{sid}/raw")
        self.assertEqual(raw, good)
        st, _ = self.json_call("DELETE", f"/api/v1/library/samples/{sid}")
        self.assertEqual(st, 200)

    def test_kernel_probe_binding_protection_export_flow(self):
        st, rep = self.json_call("POST", "/api/v1/kernels",
                                 {"id": "k1", "name": "K1",
                                  "fixture_id": "valid_probe_demo_a"})
        self.assertEqual(st, 201, rep)
        accesses = [{"root": "task_struct", "path": ".pid"},
                    {"root": "task_struct", "path": ".spin"},
                    {"root": "task_struct", "path": ".mm->pgd"}]
        st, rep = self.json_call("POST", "/api/v1/probes",
                                 {"name": "p", "accesses": accesses,
                                  "kernel_ids": ["k1"]})
        self.assertEqual(st, 201, rep)
        pid = rep["probe"]["id"]
        terms = {r["access"]["path"]: r["terminal"]
                 for r in rep["bindings"]["resolutions"]["k1"]}
        self.assertEqual(terms[".pid"]["bit_width"], 32)
        self.assertEqual(terms[".spin"]["bit_width"], 3)
        self.assertEqual(terms[".mm->pgd"]["kind"], "PTR")

        # bound probe/kernel cannot be deleted
        st, rep = self.json_call("DELETE", f"/api/v1/probes/{pid}")
        self.assertEqual(st, 409)
        self.assertEqual(rep["error"]["code"], "resource_bound")
        st, rep = self.json_call("DELETE", "/api/v1/kernels/k1")
        self.assertEqual(st, 409)

        # export streams and is consistent
        st, hdr, raw = self.call("GET", "/api/v1/kernels/k1/export")
        self.assertEqual(st, 200)
        self.assertEqual(int(hdr["Content-Length"]), len(raw))
        self.assertEqual(hdr["X-BTF-Consistent"], "1")
        # The un-traversed pgd_struct target is rewritten to a named FWD.
        self.assertIn(b"pgd_struct", raw)
        from btfplatform.validator import verify_bytes
        vrep = verify_bytes(raw)
        self.assertTrue(vrep["valid"], vrep.get("error"))
        self.assertGreaterEqual(vrep["summary"]["kind_counts"].get("FWD", 0), 1)

        st, rep = self.json_call("POST", "/api/v1/kernels/k1/export", {})
        self.assertEqual(st, 200)
        self.assertTrue(rep["manifest"]["consistency"]
                        ["all_relocations_consistent"])

        # atomic rejection on bind
        st, rep = self.json_call("POST", f"/api/v1/probes/{pid}/bindings",
                                  {"kernel_ids": ["k1"]})
        # already bound -> idempotent success
        self.assertEqual(st, 200, rep)

        # unbind then delete everything
        st, _ = self.json_call("DELETE",
                                f"/api/v1/probes/{pid}/bindings/k1")
        self.assertEqual(st, 200)
        st, _ = self.json_call("DELETE", f"/api/v1/probes/{pid}")
        self.assertEqual(st, 200)
        st, _ = self.json_call("DELETE", "/api/v1/kernels/k1")
        self.assertEqual(st, 200)

    def test_alias_routes(self):
        st, _rep = self.json_call("POST", "/api/btf/verify",
                                  (SAMPLES / "valid_minimal.btf").read_bytes(),
                                  {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 200)
        st, fx = self.json_call("GET", "/api/fixtures")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(fx["fixtures"]), 24)

    def test_unknown_route_404_json(self):
        st, rep = self.json_call("GET", "/api/v1/nope")
        self.assertEqual(st, 404)
        self.assertEqual(rep["error"]["code"], "route_not_found")

    def test_stateless_trim_endpoint(self):
        import base64 as b64mod
        demo = (SAMPLES / "valid_probe_demo_a.btf").read_bytes()
        body = {
            "btf_b64": b64mod.b64encode(demo).decode(),
            "accesses": [
                {"root": "task_struct", "path": ".pid"},
                {"root": "task_struct", "path": ".spin"},
                {"root": "task_struct", "path": ".mm->pgd"},
            ],
        }
        st, rep = self.json_call("POST", "/api/v1/trim", body)
        self.assertEqual(st, 200, rep)
        self.assertTrue(rep["consistency"]["all_relocations_consistent"])
        out = b64mod.b64decode(rep["btf_b64"])
        self.assertEqual(len(out), rep["size"])
        from btfplatform.validator import verify_bytes
        self.assertTrue(verify_bytes(out)["valid"])
        self.assertIn(b"pgd_struct", out)  # untraversed target -> FWD name

        # Binary output via ?format=binary with full-form access query params
        st, hdr, raw = self.call(
            "POST",
            "/api/v1/trim?format=binary&access=task_struct.pid&access=task_struct.spin",
            demo, {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 200)
        self.assertEqual(hdr["Content-Type"], "application/octet-stream")
        self.assertEqual(int(hdr["Content-Length"]), len(raw))
        self.assertEqual(hdr["X-BTF-Consistent"], "1")

        # Bad path -> 422 whole order rejected
        st, rep = self.json_call("POST", "/api/v1/trim",
                                 {"btf_b64": b64mod.b64encode(demo).decode(),
                                  "accesses": [{"root": "task_struct",
                                                "path": ".nope"}]})
        self.assertEqual(st, 422)
        self.assertEqual(rep["error"]["errors"][0]["code"], "member_not_found")

    def test_multipart_upload_and_form_fields(self):
        boundary = "----btftestboundary7f3"
        good = (SAMPLES / "valid_ptr_cycle.btf").read_bytes()
        parts = []
        parts.append(
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="name"\r\n\r\n'
            "mp-name\r\n".encode())
        parts.append(
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; '
            'filename="cycle.btf"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n".encode()
            + good + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        body = b"".join(parts)
        st, rep = self.json_call(
            "POST", "/api/v1/library/samples", body,
            {"Content-Type": f"multipart/form-data; boundary={boundary}"})
        self.assertEqual(st, 201, rep)
        self.assertEqual(rep["sample"]["name"], "mp-name")
        st, _h, raw = self.call(
            "GET", f"/api/v1/library/samples/{rep['sample']['id']}/raw")
        self.assertEqual(raw, good)

        bad = (SAMPLES / "bad_void_record.btf").read_bytes()
        body2 = (f"--{boundary}\r\n"
                 'Content-Disposition: form-data; name="file"; '
                 'filename="bad.btf"\r\n'
                 "Content-Type: application/octet-stream\r\n\r\n".encode()
                 + bad + f"\r\n--{boundary}--\r\n".encode())
        st, rep = self.json_call(
            "POST", "/api/v1/verify", body2,
            {"Content-Type": f"multipart/form-data; boundary={boundary}"})
        self.assertEqual(st, 200)
        self.assertFalse(rep["valid"])
        self.assertEqual(rep["error"]["code"], "illegal_type_kind")


if __name__ == "__main__":
    unittest.main()
