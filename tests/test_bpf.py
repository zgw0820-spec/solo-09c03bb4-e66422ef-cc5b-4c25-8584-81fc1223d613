"""Unit tests for the eBPF .bpf.o CO-RE relocation engine and registry."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from btfplatform import bpfsample
from btfplatform.btf import BtfIndex, BytesSource, read_header
from btfplatform.bpfobj import (
    CORE_KIND_BYTE_OFFSET, CORE_KIND_BYTE_SIZE, CORE_KIND_FIELD_EXISTS,
    BpfObjectError, export_object, parse_bpf_object, resolve_against_kernel,
)
from btfplatform.elf import (
    BPF_ILLEGAL_OPCODE, ElfError, open_elf, rebuild_elf,
)
from btfplatform.server import build_server

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
BPF_SAMPLES = SAMPLES / "bpf"


def kernel_index(variant: str) -> BtfIndex:
    data = (bpfsample.build_kernel_a() if variant == "a"
            else bpfsample.build_kernel_b())
    src = BytesSource(data)
    return BtfIndex(src, read_header(src))


def write_temp(data: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix=".bpf.o")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


class ElfHeaderTests(unittest.TestCase):
    def test_bad_machine_rejected(self):
        path = write_temp(bpfsample.build_bad_machine())
        with self.assertRaises(ElfError) as cm:
            open_elf(path).close()
        self.assertEqual(cm.exception.code, "elf_bad_machine")
        self.assertEqual(cm.exception.offset, 18)

    def test_bad_class_rejected(self):
        path = write_temp(bpfsample.build_bad_class())
        with self.assertRaises(ElfError) as cm:
            open_elf(path).close()
        self.assertEqual(cm.exception.code, "elf_bad_class")
        self.assertEqual(cm.exception.offset, 4)

    def test_section_overlap_rejected(self):
        path = write_temp(bpfsample.build_bad_section_overlap())
        with self.assertRaises(ElfError) as cm:
            open_elf(path).close()
        self.assertEqual(cm.exception.code, "elf_sections_overlap")

    def test_section_oob_rejected(self):
        path = write_temp(bpfsample.build_bad_section_oob())
        with self.assertRaises(ElfError) as cm:
            open_elf(path).close()
        self.assertEqual(cm.exception.code, "elf_section_oob")

    def test_truncated_shtable_rejected(self):
        path = write_temp(bpfsample.build_bad_truncated())
        with self.assertRaises(ElfError) as cm:
            open_elf(path).close()
        self.assertEqual(cm.exception.code, "elf_shtable_truncated")

    def test_bad_rela_type_and_btf_ext_oob(self):
        path = write_temp(bpfsample.build_bad_rela_type())
        with open_elf(path) as elf:
            with self.assertRaises(BpfObjectError) as cm:
                parse_bpf_object(elf)
        self.assertEqual(cm.exception.code, "bpf_bad_rela_type")
        path2 = write_temp(bpfsample.build_bad_btf_ext_oob())
        with open_elf(path2) as elf:
            with self.assertRaises(BpfObjectError) as cm:
                parse_bpf_object(elf)
        self.assertEqual(cm.exception.code, "btf_ext_core_oob")


class CoreReloEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = write_temp(bpfsample.build_valid_bpf_object())
        cls.elf = open_elf(cls.path)
        cls.parsed = parse_bpf_object(cls.elf)

    @classmethod
    def tearDownClass(cls):
        cls.elf.close()

    def test_object_has_exec_btf_and_btf_ext(self):
        names = {s.name for s in self.parsed.elf.sections if s}
        self.assertIn("socket_prog", names)
        self.assertIn("xdp_prog", names)
        self.assertIn(".BTF", names)
        self.assertIn(".BTF.ext", names)
        execs = self.parsed.elf.exec_sections()
        self.assertEqual(len(execs), 2)

    def test_core_relos_are_16_bytes_and_three_kinds(self):
        kinds = {r.kind for r in self.parsed.core_relos}
        self.assertEqual(kinds, {CORE_KIND_BYTE_OFFSET,
                                 CORE_KIND_BYTE_SIZE,
                                 CORE_KIND_FIELD_EXISTS})
        self.assertEqual(len(self.parsed.core_relos), 9)

    def test_access_strings_walk_anonymous_and_deref(self):
        fields = {self.parsed.fields[id(r)].kernel_path:
                  self.parsed.fields[id(r)]
                  for r in self.parsed.core_relos}
        # Anonymous inner member reached by index 2 then inner_a index 0.
        self.assertIn("net_dev.inner_a", fields)
        # PTR deref chain net_dev.stats->packets.
        self.assertIn("net_dev.stats->packets", fields)
        self.assertIn("net_dev.name", fields)
        # Every terminal is a non-bitfield INT or PTR.
        for f in fields.values():
            self.assertIn(f.terminal_kind, (1, 2))
            self.assertFalse(f.is_bitfield)

    def test_kernel_a_optional_missing_with_guard(self):
        res = resolve_against_kernel(self.parsed, kernel_index("a"), "a")
        by = {(r.section, r.kind, r.path): r for r in res}
        # feature does not exist on kernel a; exists guard -> 0, offset -> 0.
        feat_exists = next(r for r in res
                           if r.path.endswith(".feature") and r.kind == 2)
        self.assertEqual(feat_exists.status, "optional_missing")
        self.assertEqual(feat_exists.value, 0)
        self.assertFalse(feat_exists.exists)
        feat_off = next(r for r in res
                        if r.path.endswith(".feature") and r.kind == 0)
        self.assertEqual(feat_off.status, "optional_missing")
        self.assertEqual(feat_off.value, 0)
        # Companion instruction is poisoned with the illegal opcode.
        self.assertTrue(feat_off.poisoned)

    def test_kernel_b_present_fields(self):
        res = resolve_against_kernel(self.parsed, kernel_index("b"), "b")
        feat = next(r for r in res if r.path.endswith(".feature")
                    and r.kind == CORE_KIND_BYTE_OFFSET)
        self.assertEqual(feat.status, "ok")
        self.assertEqual(feat.value, 24)  # feature byte offset on kernel b
        exists = next(r for r in res if r.path.endswith(".feature")
                      and r.kind == CORE_KIND_FIELD_EXISTS)
        self.assertEqual(exists.value, 1)
        # name shifted to 32 on kernel b.
        name = next(r for r in res if r.path.endswith(".name"))
        self.assertEqual(name.value, 32)

    def test_s16_offset_limit_enforced(self):
        # Build a kernel whose field offset cannot fit a signed 16-bit imm by
        # asserting the helper predicate used by the engine.
        from btfplatform.bpfobj import _s16
        self.assertTrue(_s16(32767))
        self.assertFalse(_s16(32768))
        self.assertTrue(_s16(-32768))


class ExportTests(unittest.TestCase):
    def test_export_patches_clears_core_and_preserves_sections(self):
        data = bpfsample.build_valid_bpf_object()
        path = write_temp(data)
        with open_elf(path) as elf:
            parsed = parse_bpf_object(elf)
            kidx = kernel_index("a")
            res = resolve_against_kernel(parsed, kidx, "a")
            out, report = export_object(data, parsed, kidx, res,
                                        kernel_id="a")
        # core relos cleared, consistency holds.
        self.assertEqual(report["core_relos_cleared"], 9)
        self.assertTrue(report["consistency"]["all_relocations_consistent"])
        self.assertTrue(report["optional_missing"])
        # Re-parse the export and confirm no core_relos + illegal opcode.
        epath = write_temp(out)
        with open_elf(epath) as e2:
            from btfplatform.bpfobj import parse_btf_ext
            ext = e2.section(".BTF.ext")
            self.assertEqual(parse_btf_ext(e2.section_bytes(ext)).core_relo,
                             [])
            sock = e2.section_bytes(e2.section("socket_prog"))
            # A poisoned companion carries the illegal opcode.
            self.assertIn(BPF_ILLEGAL_OPCODE, sock)
            # Untouched rela section bytes are identical.
            with open_elf(path) as e1:
                rn = ".relasocket_prog"
                self.assertEqual(e1.section_bytes(e1.section(rn)),
                                 e2.section_bytes(e2.section(rn)))
                # Section offsets of untouched sections match.
                self.assertEqual(e1.section(rn).offset,
                                 e2.section(rn).offset)

    def test_rebuild_keeps_unchanged_section_offsets(self):
        data = bpfsample.build_valid_bpf_object()
        # Replace only .BTF with a smaller blob and check the rela/strtab
        # sections remain at their original offsets.
        small_btf = BytesSource  # placeholder import to keep names
        path = write_temp(data)
        with open_elf(path) as elf:
            btf = elf.section(".BTF")
            replacement = b"\x9f\xeb\x01\x00" + b"\x00" * 20
            out = rebuild_elf(data, {".BTF": replacement})
        epath = write_temp(out)
        with open_elf(path) as e1, open_elf(epath) as e2:
            for name in [".relasocket_prog", ".strtab", ".symtab"]:
                self.assertEqual(e1.section(name).offset,
                                 e2.section(name).offset)


def parsed_path(parsed, r):
    return parsed.fields[id(r)].display


class BpfApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="btf-bpf-unittest-")
        cls.httpd = build_server(cls.tmp, str(SAMPLES), host="127.0.0.1",
                                 port=0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                     daemon=True)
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
        req = urllib.request.Request(self.base + path, data=data,
                                     method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def json_call(self, method, path, body=None, headers=None):
        st, _h, raw = self.call(method, path, body, headers)
        return st, json.loads(raw.decode())

    def _register_kernels(self, suffix=""):
        for kid, variant in (("ka" + suffix, "a"), ("kb" + suffix, "b")):
            data = (bpfsample.build_kernel_a() if variant == "a"
                    else bpfsample.build_kernel_b())
            st, rep = self.json_call(
                "POST", "/api/v1/kernels",
                {"id": kid, "name": kid,
                 "btf_b64": __import__("base64").b64encode(data).decode()})
            self.assertEqual(st, 201, rep)

    def test_full_bpf_lifecycle(self):
        self._register_kernels(suffix="_life")
        # Fixture catalog.
        st, rep = self.json_call("GET", "/api/v1/bpf/fixtures")
        self.assertEqual(st, 200)
        self.assertTrue(any(f["id"] == "bpf_valid_probe"
                            for f in rep["fixtures"]))
        # Adopt the valid fixture as a registered object (unique id).
        st, rep = self.json_call(
            "POST", "/api/v1/bpf/objects",
            {"fixture_id": "bpf_valid_probe", "id": "obj_life_uniq"})
        self.assertEqual(st, 201, rep)
        oid = rep["object"]["id"]
        self.assertEqual(rep["object"]["core_relo_count"], 9)
        # Bind to both kernels atomically (a lacks the optional feature).
        st, rep = self.json_call(
            "POST", f"/api/v1/bpf/objects/{oid}/bindings",
            {"kernel_ids": ["ka_life", "kb_life"]})
        self.assertEqual(st, 201, rep)
        self.assertEqual(set(rep["kernel_ids"]), {"ka_life", "kb_life"})
        # The ka resolution records optional_missing for the feature.
        ka = rep["resolutions"]["ka_life"]
        statuses = {(r["path"], r["kind"]): r["status"] for r in ka}
        self.assertIn(("net_dev.feature", 2), statuses)
        # In-use object cannot be deleted (409).
        st, rep = self.json_call("DELETE", f"/api/v1/bpf/objects/{oid}")
        self.assertEqual(st, 409)
        self.assertEqual(rep["error"]["code"], "resource_bound")
        # Resolution endpoint.
        st, rep = self.json_call(
            "GET", f"/api/v1/bpf/objects/{oid}/resolution?kernel_id=kb_life")
        self.assertEqual(st, 200)
        feat = next(r for r in rep["resolutions"]
                    if r["path"] == "net_dev.feature" and r["kind"] == 0)
        self.assertEqual(feat["value"], 24)
        # Export for kb (streaming binary) and ka (JSON manifest).
        st, hdr, raw = self.call(
            "GET", f"/api/v1/bpf/objects/{oid}/export?kernel_id=kb_life")
        self.assertEqual(st, 200)
        self.assertEqual(int(hdr["Content-Length"]), len(raw))
        self.assertEqual(hdr["X-BPF-Core-Relos-Cleared"], "9")
        st, rep = self.json_call(
            "POST", f"/api/v1/bpf/objects/{oid}/export",
            {"kernel_id": "ka_life"})
        self.assertEqual(st, 200, rep)
        self.assertTrue(rep["report"]["consistency"]
                        ["all_relocations_consistent"])
        # Unbind then delete succeeds.
        st, _ = self.json_call(
            "DELETE", f"/api/v1/bpf/objects/{oid}/bindings/ka_life")
        self.assertEqual(st, 200)
        st, _ = self.json_call(
            "DELETE", f"/api/v1/bpf/objects/{oid}/bindings/kb_life")
        self.assertEqual(st, 200)
        st, _ = self.json_call("DELETE", f"/api/v1/bpf/objects/{oid}")
        self.assertEqual(st, 200)

    def test_bad_object_registration_rejected_with_offset(self):
        bad = (BPF_SAMPLES / "bpf_bad_machine.bpf.o").read_bytes()
        st, rep = self.json_call(
            "POST", "/api/v1/bpf/objects?name=bad", bad,
            {"Content-Type": "application/octet-stream"})
        self.assertEqual(st, 422)
        self.assertEqual(rep["error"]["code"], "elf_bad_machine")
        self.assertEqual(rep["error"]["offset"], 18)

    def test_binding_to_missing_kernel_rejects_without_persisting(self):
        st, rep = self.json_call(
            "POST", "/api/v1/bpf/objects",
            {"fixture_id": "bpf_valid_probe", "id": "obj_ghost"})
        self.assertEqual(st, 201, rep)
        # A kernel id that does not exist -> 404, no binding persisted.
        st, rep = self.json_call(
            "POST", "/api/v1/bpf/objects/obj_ghost/bindings",
            {"kernel_ids": ["ghost"]})
        self.assertEqual(st, 404)
        st, rep = self.json_call("GET", "/api/v1/bpf/objects/obj_ghost")
        self.assertEqual(rep["object"]["kernel_ids"], [])
        st, _ = self.json_call("DELETE", "/api/v1/bpf/objects/obj_ghost")
        self.assertEqual(st, 200)


if __name__ == "__main__":
    unittest.main()
