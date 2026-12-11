"""Corpus + validator contract tests against the shipped samples."""
import json
import unittest
from pathlib import Path

from btfplatform.btf import BTF_MAGIC
from btfplatform.validator import verify_path, verify_bytes, library_admission
from btfplatform.btf import BytesSource, read_header, BtfIndex

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
MANIFEST = json.loads((SAMPLES / "manifest.json").read_text("utf-8"))


class SampleCorpusTests(unittest.TestCase):
    def test_manifest_covers_required_defect_classes(self):
        cats = {e["category"] for e in MANIFEST["fixtures"]}
        for required in ["bad-magic", "section-oob", "section-overlap",
                         "string-nul", "string-oob", "illegal-void",
                         "illegal-type", "non-pointer-cycle",
                         "bitfield-oob", "broken-tail"]:
            self.assertIn(required, cats)

    def test_every_fixture_matches_expected_verdict_and_offset(self):
        for e in MANIFEST["fixtures"]:
            with self.subTest(fixture=e["id"]):
                rep = verify_path(str(SAMPLES / e["file"]), compute_hash=False)
                exp = e.get("expect") or {}
                if e["verdict"] == "invalid":
                    self.assertFalse(rep["valid"], rep)
                    err = rep["error"]
                    if exp.get("code"):
                        self.assertEqual(err["code"], exp["code"], err)
                    if exp.get("offset") is not None:
                        self.assertEqual(err["offset"], exp["offset"], err)
                else:
                    self.assertTrue(rep["valid"], rep.get("error"))

    def test_bad_magic_is_little_endian_swap(self):
        raw = (SAMPLES / "bad_magic_swapped.btf").read_bytes()
        self.assertEqual(raw[:2], (0x9FEB).to_bytes(2, "little"))
        self.assertEqual(int.from_bytes(raw[:2], "little"), 0x9FEB)
        self.assertNotEqual(int.from_bytes(raw[:2], "little"), BTF_MAGIC)
        rep = verify_bytes(raw)
        self.assertEqual(rep["error"]["code"], "bad_magic")
        self.assertEqual(rep["error"]["offset"], 0)

    def test_original_bytes_never_mutated_by_verify(self):
        for fid in ["bad_bitfield_tail", "bad_section_overlap",
                    "valid_probe_demo_a"]:
            e = next(x for x in MANIFEST["fixtures"] if x["id"] == fid)
            p = SAMPLES / e["file"]
            before = p.read_bytes()
            verify_path(str(p), compute_hash=True)
            self.assertEqual(p.read_bytes(), before)

    def test_whitelist_fixture_passes_admission(self):
        for fid in ["valid_whitelist", "valid_ptr_cycle", "valid_minimal"]:
            e = next(x for x in MANIFEST["fixtures"] if x["id"] == fid)
            data = (SAMPLES / e["file"]).read_bytes()
            with BytesSource(data) as src:
                idx = BtfIndex(src, read_header(src))
                gate = library_admission(idx)
            self.assertTrue(gate["allowed"], (fid, gate["violations"]))

    def test_defective_fixtures_fail_admission_or_validation(self):
        # Every invalid fixture must be rejected by hard validation.
        for e in MANIFEST["fixtures"]:
            if e["verdict"] != "invalid":
                continue
            rep = verify_bytes((SAMPLES / e["file"]).read_bytes())
            self.assertFalse(rep["valid"], e["id"])

    def test_32mb_fixture_exact_size_and_limits(self):
        e = next(x for x in MANIFEST["fixtures"] if x["id"] == "valid_32mb")
        p = SAMPLES / e["file"]
        self.assertEqual(p.stat().st_size, 32 * 1024 * 1024)
        rep = verify_path(str(p), compute_hash=False)
        self.assertTrue(rep["valid"], rep.get("error"))
        self.assertLessEqual(rep["summary"]["type_count"], 0x000FFFFF)
        self.assertLessEqual(rep["summary"]["string_len"], 0x1000000)


if __name__ == "__main__":
    unittest.main()
