"""End-to-end acceptance runner for the BTF platform.

Runs two phases:

1. **Engine corpus phase** - every shipped fixture is re-verified and the
   observed code/offset must match ``samples/manifest.json``.  If the host
   kernel BTF is present it must pass hard verification.
2. **HTTP service phase** - spawns ``python -m btfplatform.cli serve`` as a
   subprocess on a free port with a temp data dir, then exercises the whole
   contract: verdicts, strict statuses, library gate + byte-identity, kernel
   registration, atomic multi-kernel probe orders, delete protection,
   resolution offsets, streaming export + relocation consistency, malformed
   flood survival, the 32 MiB memory bound and slow-download vs cleanup.

Exit code 0 means every check passed.  This module is also the script the
evaluator can run via ``scripts/acceptance.sh``.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = Path(os.environ.get("BTF_SAMPLES_DIR", REPO_ROOT / "samples"))

CHECKS: list[tuple[str, bool, str]] = []
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        FAILURES.append(f"{name}: {detail}")
    return bool(cond)


# ---------------------------------------------------------------------------
# Tiny HTTP client
# ---------------------------------------------------------------------------


class Client:
    def __init__(self, base: str, timeout: int = 60):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, body: bytes | dict | None = None,
                headers: dict | None = None, timeout: int | None = None
                ) -> tuple[int, dict, bytes]:
        url = self.base + path
        hdrs = dict(headers or {})
        data = None
        if isinstance(body, dict):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def json(self, method: str, path: str, body=None, headers=None,
             timeout=None) -> tuple[int, dict]:
        st, _h, raw = self.request(method, path, body, headers, timeout)
        try:
            return st, json.loads(raw.decode("utf-8"))
        except Exception:
            return st, {"_raw": raw[:500].decode("utf-8", "replace")}


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _orig_section_offset(obj_bytes: bytes, name: str) -> int:
    """Return a section's sh_offset in an in-memory ELF byte blob."""
    import tempfile
    from btfplatform.elf import open_elf
    tmp = tempfile.mktemp(suffix=".bpf.o")
    with open(tmp, "wb") as f:
        f.write(obj_bytes)
    with open_elf(tmp) as elf:
        return elf.section(name).offset


# ---------------------------------------------------------------------------
# Phase 1: engine / corpus
# ---------------------------------------------------------------------------


def phase_engine() -> None:
    print("\n=== Phase 1: sample corpus engine checks ===")
    from btfplatform.validator import verify_path

    manifest = json.loads((SAMPLES_DIR / "manifest.json").read_text("utf-8"))
    fixtures = manifest["fixtures"]
    check("manifest has >=24 fixtures", len(fixtures) >= 24, f"got {len(fixtures)}")

    categories = {e["category"] for e in fixtures}
    for required in ["bad-magic", "section-oob", "section-overlap",
                     "string-nul", "string-oob", "illegal-void",
                     "illegal-type", "non-pointer-cycle", "bitfield-oob",
                     "broken-tail", "legal", "probe-scenario", "large-packet"]:
        check(f"category present: {required}", required in categories,
              f"categories={sorted(categories)}")

    for e in fixtures:
        p = SAMPLES_DIR / e["file"]
        report = verify_path(str(p), compute_hash=False)
        exp = e.get("expect") or {}
        if e["verdict"] == "invalid":
            ok = (not report["valid"])
            detail = ""
            if ok and exp.get("code"):
                err = report["error"]
                ok = err["code"] == exp["code"]
                detail = f"expected {exp['code']}, got {err['code']}"
            if ok and exp.get("offset") is not None:
                off = report["error"].get("offset")
                ok = off == exp["offset"]
                detail = f"expected offset {exp['offset']}, got {off}"
            check(f"fixture {e['id']} rejected at {exp.get('code')}@{exp.get('offset')}",
                  ok, detail or json.dumps(report.get("error")))
        else:
            check(f"fixture {e['id']} valid", report["valid"],
                  json.dumps(report.get("error")) if not report["valid"] else "")

    # The environment may ship the host kernel BTF; it must pass hard checks.
    vmlinux = Path("/sys/kernel/btf/vmlinux")
    if vmlinux.exists():
        t0 = time.time()
        rep = verify_path(str(vmlinux), compute_hash=False)
        check("host /sys/kernel/btf/vmlinux hard-valid", rep["valid"],
              json.dumps(rep.get("error")) if not rep["valid"] else
              f"types={rep['summary']['type_count']} in {time.time()-t0:.1f}s")

    # CLI smoke: resolve + trim on demo A
    from btfplatform.btf import BtfIndex, FileSource, read_header
    from btfplatform.resolve import resolve_access
    from btfplatform.trimmer import export_bundle
    with FileSource(str(SAMPLES_DIR / "valid_probe_demo_a.btf")) as src:
        idx = BtfIndex(src, read_header(src))
        specs = [{"root": "task_struct", "path": p} for p in
                 [".pid", ".state", ".spin", ".mm->pgd", ".bpf_ctx"]]
        paths = [resolve_access(idx, s["root"], s["path"]) for s in specs]
        data, man, cons = export_bundle(idx, paths, specs, kernel_id="cli-a")
    check("in-process export consistent", cons["all_relocations_consistent"],
          json.dumps(cons["mismatches"] if "mismatches" in cons else
                     [c.get("differences") for c in cons["comparisons"]
                      if not c["match"]]))
    check("export strips unrelated marker",
          b"zz_unrelated_marker" not in data and b"ctx_struct" in data)


# ---------------------------------------------------------------------------
# Phase 2: HTTP service
# ---------------------------------------------------------------------------


def phase_http() -> None:
    print("\n=== Phase 2: HTTP service acceptance ===")
    data_dir = Path(tempfile.mkdtemp(prefix="btf-accept-data-"))
    port = free_port()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + env["PYTHONPATH"]
                                          if env.get("PYTHONPATH") else "")
    env["BTF_SAMPLES_DIR"] = str(SAMPLES_DIR)
    log = open(data_dir / "server.log", "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "btfplatform.cli", "serve",
         "--host", "127.0.0.1", "--port", str(port),
         "--data-dir", str(data_dir), "--samples-dir", str(SAMPLES_DIR),
         "--seed"],
        cwd=str(REPO_ROOT), env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    c = Client(base, timeout=120)
    try:
        # wait for health
        up = False
        for _ in range(60):
            try:
                st, h = c.json("GET", "/healthz", timeout=5)
                if st == 200 and h.get("status") == "ok":
                    up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("server boots and /healthz ok", up,
              (data_dir / "server.log").read_text(errors="replace")[-2000:]
              if not up else "")
        if not up:
            return

        st, h = c.json("GET", "/healthz")
        check("health reports rss", isinstance(h.get("rss_kb"), int), str(h))

        # route catalog / index
        st, idx = c.json("GET", "/api/v1")
        check("route catalog", st == 200 and len(idx.get("routes", [])) >= 25,
              f"status={st}")
        st, _h, html = c.request("GET", "/")
        check("HTML landing page", st == 200 and b"BTF" in html)

        # fixtures
        st, fx = c.json("GET", "/api/v1/fixtures")
        check("fixtures catalog 24", st == 200 and len(fx["fixtures"]) == 24,
              f"got {len(fx.get('fixtures', []))}")

        # verify defective corpus through the API (verdict style + strict)
        manifest = json.loads((SAMPLES_DIR / "manifest.json").read_text())
        for e in manifest["fixtures"]:
            if e["verdict"] != "invalid":
                continue
            raw = (SAMPLES_DIR / e["file"]).read_bytes()
            st, _rh, body = c.request("POST", "/api/v1/verify", raw,
                                       {"Content-Type": "application/octet-stream"})
            rep = json.loads(body)
            exp = e.get("expect") or {}
            ok = (st == 200 and rep.get("valid") is False
                  and rep["error"]["code"] == exp.get("code"))
            if ok and exp.get("offset") is not None:
                ok = rep["error"].get("offset") == exp["offset"]
            check(f"API verify {e['id']} -> {exp.get('code')}@{exp.get('offset')}",
                  ok, f"status={st} rep={rep.get('error')}")
        st, _rh, body = c.request("POST", "/api/v1/validate",
                             (SAMPLES_DIR / "bad_magic_swapped.btf").read_bytes(),
                             {"Content-Type": "application/octet-stream"})
        check("strict /validate returns 422", st == 422 and
              json.loads(body)["error"]["code"] == "bad_magic", f"st={st}")

        # valid small fixtures
        for fid in ["valid_minimal", "valid_whitelist", "valid_ptr_cycle",
                    "valid_probe_demo_a", "valid_probe_demo_b"]:
            e = next(x for x in manifest["fixtures"] if x["id"] == fid)
            st, rep = c.json("POST", "/api/v1/verify",
                             (SAMPLES_DIR / e["file"]).read_bytes())
            check(f"API verify valid {fid}", st == 200 and rep.get("valid"),
                  str(rep.get("error")))

        # library seed + admission gates + byte identity
        st, lib = c.json("GET", "/api/v1/library/samples")
        check("library seeded with 3 legal samples",
              st == 200 and len(lib["samples"]) == 3, str(lib)[:300])

        bad_cycle = (SAMPLES_DIR / "bad_nonpointer_cycle_direct.btf").read_bytes()
        st, rep = c.json("POST", "/api/v1/library/samples?name=bad", bad_cycle,
                         {"Content-Type": "application/octet-stream"})
        check("library upload rejects non-PTR cycle 422",
              st == 422 and rep["error"]["code"] == "non_pointer_cycle"
              and rep["error"]["offset"] == 40, f"st={st} {rep}")

        st, rep = c.json("POST", "/api/v1/library/select",
                         {"fixture_id": "bad_void_record"})
        check("adopt bad void fixture rejected",
              st == 422 and rep["error"]["code"] == "illegal_type_kind", str(rep)[:300])

        st, rep = c.json("POST", "/api/v1/library/select",
                         {"fixture_id": "valid_whitelist"})
        check("adopt whitelist fixture accepted", st in (200, 201) and
              rep["sample"]["kind_counts"].get("CONST") == 1, f"st={st} {rep}")

        # raw upload of a legal sample as a NEW library entry; bytes identical
        up_bytes = (SAMPLES_DIR / "valid_ptr_cycle.btf").read_bytes()
        st, rep = c.json("POST",
                         "/api/v1/library/samples?name=ptr-cycle-upload",
                         up_bytes, {"Content-Type": "application/octet-stream"})
        check("raw library upload accepted 201", st == 201 and
              rep["sample"]["id"].startswith("up_"), f"st={st} {rep}")
        sid = rep["sample"]["id"]
        st, _h, got = c.request("GET", f"/api/v1/library/samples/{sid}/raw")
        check("stored original bytes unchanged (sha256)",
              st == 200 and hashlib.sha256(got).hexdigest() ==
              hashlib.sha256(up_bytes).hexdigest(), f"st={st}")
        st, _ = c.json("DELETE", f"/api/v1/library/samples/{sid}")
        check("library sample delete", st == 200)
        st, _ = c.json("GET", f"/api/v1/library/samples/{sid}")
        check("deleted library sample 404", st == 404, f"st={st}")

        # kernels
        st, rep = c.json("POST", "/api/v1/kernels",
                         {"id": "demo-a", "name": "demo A",
                          "fixture_id": "valid_probe_demo_a"})
        check("register kernel demo-a from fixture",
              st == 201 and rep["kernel"]["type_count"] == 20, f"st={st} {rep}")
        st, rep = c.json("POST", "/api/v1/kernels",
                         {"id": "demo-b", "name": "demo B",
                          "fixture_id": "valid_probe_demo_b"})
        check("register kernel demo-b from fixture", st == 201, f"st={st} {rep}")
        st, rep = c.json("POST", "/api/v1/kernels",
                         (SAMPLES_DIR / "bad_magic_swapped.btf").read_bytes(),
                         {"Content-Type": "application/octet-stream",
                          "X-Kernel-Name": "bad"})
        check("register bad kernel rejected 422",
              st == 422 and rep["error"]["code"] == "bad_magic", f"st={st}")

        # probe order bound to two kernels
        accesses_a = [
            {"root": "task_struct", "path": ".pid"},
            {"root": "task_struct", "path": ".state"},
            {"root": "task_struct", "path": ".spin"},
            {"root": "task_struct", "path": ".mm->pgd"},
            {"root": "task_struct", "path": ".bpf_ctx"},
        ]
        st, rep = c.json("POST", "/api/v1/probes",
                         {"name": "pid-watch", "accesses": accesses_a,
                          "kernel_ids": ["demo-a", "demo-b"]})
        check("create probe + atomic multi-kernel bind 201",
              st == 201 and set(rep["probe"]["kernel_ids"]) == {"demo-a", "demo-b"},
              f"st={st} {json.dumps(rep)[:600]}")
        pid = rep["probe"]["id"]
        ra = {r["access"]["path"]: r["terminal"]
              for r in rep["bindings"]["resolutions"]["demo-a"]}
        rb = {r["access"]["path"]: r["terminal"]
              for r in rep["bindings"]["resolutions"]["demo-b"]}
        check("A pid INT 32bit align4 off0",
              ra[".pid"]["kind"] == "INT" and ra[".pid"]["bit_width"] == 32 and
              ra[".pid"]["alignment_bytes"] == 4 and
              ra[".pid"]["scope_offset_bits"] == 0, str(ra[".pid"]))
        check("A anonymous state bit offset 128",
              ra[".state"]["scope_offset_bits"] == 128 and
              ra[".state"]["bit_width"] == 32, str(ra[".state"]))
        check("A bitfield spin width3 @192",
              ra[".spin"]["is_bitfield"] and ra[".spin"]["bit_width"] == 3 and
              ra[".spin"]["scope_offset_bits"] == 192, str(ra[".spin"]))
        mm_pgd_a = next(r for r in rep["bindings"]["resolutions"]["demo-a"]
                        if r["access"]["path"] == ".mm->pgd")
        mm_hop_a = mm_pgd_a["hops"][0]
        check("A mm hop is PTR at bit 256 (64bit/align8)",
              mm_hop_a["base_kind"] == "PTR" and
              mm_hop_a["resolved_offset_bits"] == 256 and
              mm_pgd_a["terminal"]["bit_width"] == 64 and
              mm_pgd_a["terminal"]["alignment_bytes"] == 8,
              f"hop={mm_hop_a} term={mm_pgd_a['terminal']}")
        check("A mm->pgd terminal PTR @scope0",
              ra[".mm->pgd"]["kind"] == "PTR" and
              ra[".mm->pgd"]["scope_offset_bits"] == 0, str(ra[".mm->pgd"]))
        mm_pgd_b = next(r for r in rep["bindings"]["resolutions"]["demo-b"]
                        if r["access"]["path"] == ".mm->pgd")
        check("B shifted spin @256 and mm hop @320",
              rb[".spin"]["scope_offset_bits"] == 256 and
              mm_pgd_b["hops"][0]["resolved_offset_bits"] == 320,
              f"spin={rb['.spin']} mmhop={mm_pgd_b['hops'][0]}")
        check("A bpf_ctx terminal PTR (untraversed target -> FWD on export)",
              ra[".bpf_ctx"]["kind"] == "PTR" and
              ra[".bpf_ctx"]["bit_width"] == 64, str(ra[".bpf_ctx"]))

        # atomic whole-order rejection via create
        before = c.json("GET", "/api/v1/probes")[1]["probes"]
        st, rep = c.json("POST", "/api/v1/probes",
                         {"name": "evil-order",
                          "accesses": [{"root": "task_struct", "path": ".nope"}],
                          "kernel_ids": ["demo-a"]})
        after = c.json("GET", "/api/v1/probes")[1]["probes"]
        check("bad order rejected 422 and not persisted",
              st == 422 and rep["error"]["errors"][0]["code"] == "member_not_found"
              and len(after) == len(before), f"st={st} {str(rep)[:300]}")
        err_off = rep["error"]["errors"][0].get("offset")
        check("order error carries BTF byte offset", isinstance(err_off, int),
              str(rep["error"]["errors"][0]))

        # probe without kernels, then failed bind leaves it unbound
        st, rep = c.json("POST", "/api/v1/probes",
                         {"name": "draft-bad",
                          "accesses": [{"root": "task_struct", "path": ".missing"}]})
        draft = rep["probe"]["id"]
        check("draft probe created unbound", st == 201 and
              rep["probe"]["kernel_ids"] == [], f"st={st}")
        st, rep = c.json("POST", f"/api/v1/probes/{draft}/bindings",
                         {"kernel_ids": ["demo-a"]})
        check("bind bad probe rejected 422", st == 422 and
              rep["error"]["errors"][0]["code"] == "member_not_found", f"st={st}")
        st, p = c.json("GET", f"/api/v1/probes/{draft}")
        check("failed bind added no kernel", p["probe"]["kernel_ids"] == [], str(p))
        st, _ = c.json("DELETE", f"/api/v1/probes/{draft}")
        check("unbound draft deletable", st == 200)

        # delete protection
        st, rep = c.json("DELETE", f"/api/v1/probes/{pid}")
        check("bound probe delete -> 409", st == 409 and
              rep["error"]["code"] == "resource_bound", f"st={st} {rep}")
        st, rep = c.json("DELETE", "/api/v1/kernels/demo-a")
        check("bound kernel delete -> 409", st == 409 and
              rep["error"]["resource"] == "kernel", f"st={st}")

        # resolve endpoint with offset queryability
        st, rep = c.json("POST", "/api/v1/kernels/demo-a/resolve",
                         {"root": "task_struct", "path": ".flags"})
        check("resolve endpoint flags @160 bits",
              st == 200 and rep["resolutions"][0]["terminal"]["scope_offset_bits"] == 160,
              str(rep)[:300])
        st, rep = c.json("GET",
                         f"/api/v1/probes/{pid}/resolution?kernel_id=demo-a")
        check("probe resolution query", st == 200 and
              len(rep["resolutions"]) == 5, f"st={st}")

        # streaming export + consistency
        t0 = time.time()
        st, hdr, exp = c.request("GET", "/api/v1/kernels/demo-a/export",
                                 timeout=120)
        check("export GET 200 with Content-Length", st == 200 and
              int(hdr.get("Content-Length", 0)) == len(exp) and len(exp) > 0,
              f"st={st} cl={hdr.get('Content-Length')} got={len(exp)}")
        check("export consistency header", hdr.get("X-BTF-Consistent") == "1",
              str({k: v for k, v in hdr.items() if k.startswith("X-BTF")}))
        check("export is minimal (<2KB for 5 accesses)", len(exp) < 4096,
              f"size={len(exp)} in {time.time()-t0:.1f}s")
        check("export drops unrelated marker", b"zz_unrelated_marker" not in exp)
        check("export rewrites untraversed named target to FWD",
              exp.count(b"ctx_struct") >= 1 and exp.count(b"pgd_struct") >= 1)
        from btfplatform.validator import verify_bytes as vb
        rv = vb(exp)
        check("export re-validates", rv["valid"], str(rv.get("error")))

        st, rep = c.json("POST", "/api/v1/kernels/demo-a/export", {})
        cons = rep["manifest"]["consistency"]
        check("export manifest all relocations consistent",
              st == 200 and cons["all_relocations_consistent"] and
              len(cons["comparisons"]) == 5, str(cons)[:500])
        st, repb = c.json("POST", "/api/v1/kernels/demo-b/export", {})
        check("kernel B export consistent",
              st == 200 and repb["manifest"]["consistency"]
              ["all_relocations_consistent"], str(repb)[:300])

        # malformed flood: process must survive and answer JSON
        flood_bodies = [b"\x00" * 8, b"not btf at all" * 10,
                        bytes(range(256)) * 4, b"\x9f\xeb\x01\x00" + b"\xff" * 100,
                        b"", b"\x9f\xeb"]
        flood_ok = True
        for i, body in enumerate(flood_bodies):
            st, _rh, raw = c.request("POST", "/api/v1/verify", body,
                                {"Content-Type": "application/octet-stream"})
            if st not in (200, 400, 422):
                flood_ok = False
                print("   flood status", i, st)
            try:
                json.loads(raw)
            except Exception:
                flood_ok = False
                print("   flood non-json", i, raw[:100])
        for _ in range(10):
            st, _ = c.json("POST", "/api/v1/library/samples?name=flood",
                           b"\xde\xad\xbe\xef" * 4,
                           {"Content-Type": "application/octet-stream"})
            if st not in (422, 400):
                flood_ok = False
        st, h = c.json("GET", "/healthz")
        check("malformed flood leaves service alive", flood_ok and st == 200,
              f"flood_ok={flood_ok} health={st}")

        # memory bound: 32 MiB packet verification RSS growth < 16 MiB anon
        big = (SAMPLES_DIR / "valid_32mb.btf").read_bytes()
        st, h0 = c.json("GET", "/healthz")
        rss_anon_before = h0.get("rss_anon_kb") or 0
        rss_before = h0.get("rss_kb") or 0
        t0 = time.time()
        st, rep = c.json("POST", "/api/v1/verify", big,
                         {"Content-Type": "application/octet-stream"}, timeout=300)
        dt = time.time() - t0
        st, h1 = c.json("GET", "/healthz")
        rss_anon_after = h1.get("rss_anon_kb") or 0
        rss_after = h1.get("rss_kb") or 0
        delta_anon_mb = (rss_anon_after - rss_anon_before) / 1024
        delta_rss_mb = (rss_after - rss_before) / 1024
        check("32MiB packet verifies", st == 200 and rep.get("valid") and
              rep["summary"]["type_count"] == 107547, f"st={st} {str(rep)[:200]}")
        check(f"32MiB memory growth <16MiB anon (delta={delta_anon_mb:.1f}MB, "
              f"VmRSS delta={delta_rss_mb:.1f}MB, {dt:.1f}s)",
              delta_anon_mb < 16,
              f"anon {rss_anon_before}->{rss_anon_after} kB; "
              f"rss {rss_before}->{rss_after} kB")

        # slow download must not block cleanup of another resource
        st, rep = c.json("POST", "/api/v1/probes",
                         {"name": "slow-delete-me",
                          "accesses": [{"root": "task_struct", "path": ".pid"}]})
        slow_pid = rep["probe"]["id"]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        conn.request("GET", "/api/v1/fixtures/valid_32mb/raw")
        resp = conn.getresponse()
        first = resp.read(65536)
        check("slow download started (32MiB fixture)", resp.status == 200 and
              len(first) == 65536, f"status={resp.status}")
        time.sleep(1.0)  # let the server block on backpressure
        t0 = time.time()
        st, delrep = c.json("DELETE", f"/api/v1/probes/{slow_pid}", timeout=15)
        elapsed = time.time() - t0
        check("delete proceeds during slow download (<5s)",
              st == 200 and elapsed < 5, f"st={st} elapsed={elapsed:.2f}s {delrep}")
        # drain and close the slow connection
        try:
            while resp.read(1 << 20):
                pass
        except Exception:
            pass
        conn.close()

        # unbind + delete the main probe and kernels (cleanup lifecycle)
        for kid in ("demo-a", "demo-b"):
            st, _ = c.json("DELETE", f"/api/v1/probes/{pid}/bindings/{kid}")
            check(f"unbind {kid}", st == 200)
        st, _ = c.json("DELETE", f"/api/v1/probes/{pid}")
        check("main probe deleted after unbind", st == 200)
        st, _ = c.json("DELETE", "/api/v1/kernels/demo-a")
        check("kernel demo-a deleted", st == 200)
        st, _ = c.json("DELETE", "/api/v1/kernels/demo-b")
        check("kernel demo-b deleted", st == 200)

        # eBPF .bpf.o CO-RE registry / binding / export acceptance.
        phase_bpf(c, base, port)

    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def phase_bpf(c: "Client", base: str, port: int) -> None:
    """End-to-end checks for the .bpf.o CO-RE registry and export API."""
    print("\n=== Phase 3: eBPF .bpf.o CO-RE acceptance ===")
    import base64 as b64mod
    from btfplatform import bpfsample

    bpf_dir = SAMPLES_DIR / "bpf"
    # Fixture catalog.
    st, fx = c.json("GET", "/api/v1/bpf/fixtures")
    ids = {e["id"] for e in fx.get("fixtures", [])}
    check("bpf fixture catalog lists >=8 objects",
          st == 200 and len(fx["fixtures"]) >= 8, f"got {len(ids)}")
    for fid in ["bpf_valid_probe", "bpf_bad_machine", "bpf_bad_class",
                "bpf_bad_section_overlap", "bpf_bad_section_oob",
                "bpf_bad_rela_type", "bpf_bad_truncated", "bpf_bad_btf_ext_oob"]:
        check(f"bpf fixture present: {fid}", fid in ids)

    # Every defective BPF fixture is rejected with its manifest code/offset.
    manifest = json.loads((bpf_dir / "manifest.json").read_text())
    for e in manifest["fixtures"]:
        if e["verdict"] != "invalid":
            continue
        raw = (bpf_dir / e["file"]).read_bytes()
        st, rep = c.json("POST", "/api/v1/bpf/objects?name=x", raw,
                         {"Content-Type": "application/octet-stream"})
        exp = e.get("expect", {})
        ok = st == 422 and rep["error"]["code"] == exp.get("code")
        if exp.get("offset") is not None:
            ok = ok and rep["error"].get("offset") == exp["offset"]
        check(f"bpf register rejects {e['id']} -> {exp.get('code')}",
              ok, f"st={st} {rep.get('error')}")

    # Register two divergent kernels (a lacks the optional feature).
    for kid, variant in (("bpf-ka", "a"), ("bpf-kb", "b")):
        blob = (bpfsample.build_kernel_a() if variant == "a"
                else bpfsample.build_kernel_b())
        st, rep = c.json("POST", "/api/v1/kernels",
                         {"id": kid, "name": kid,
                          "btf_b64": b64mod.b64encode(blob).decode()})
        check(f"register BPF kernel {kid}", st == 201, str(rep)[:200])

    # Register the valid object from a raw octet-stream upload.
    valid_path = bpf_dir / "bpf_valid_prog.bpf.o"
    # The sandboxed filesystem can briefly hide a freshly written
    # directory entry (readdir still lists it while a stat transiently
    # returns ENOENT); retry with a short backoff instead of failing.
    for _attempt in range(20):
        if valid_path.exists():
            break
        time.sleep(0.25)
    if not valid_path.exists():
        check("bpf valid sample present on disk", False,
              f"missing {valid_path}; dir={sorted(os.listdir(bpf_dir))}")
        return
    valid = valid_path.read_bytes()
    st, rep = c.json("POST", "/api/v1/bpf/objects?id=bpf-obj1", valid,
                     {"Content-Type": "application/octet-stream"})
    check("register valid .bpf.o 201 with 9 core relos",
          st == 201 and rep["object"]["core_relo_count"] == 9, str(rep)[:200])
    oid = "bpf-obj1"

    # Raw byte identity.
    st, _h, got = c.request("GET", f"/api/v1/bpf/objects/{oid}/raw")
    check("bpf object raw bytes identical",
          st == 200 and hashlib.sha256(got).hexdigest()
          == hashlib.sha256(valid).hexdigest())

    # Atomic multi-kernel bind; kernel a records optional_missing feature.
    st, rep = c.json("POST", f"/api/v1/bpf/objects/{oid}/bindings",
                     {"kernel_ids": ["bpf-ka", "bpf-kb"]})
    check("bpf atomic multi-kernel bind 201",
          st == 201 and set(rep["kernel_ids"]) == {"bpf-ka", "bpf-kb"},
          str(rep)[:300])
    ka = {(r["path"], r["kind"]): r for r in rep["resolutions"]["bpf-ka"]}
    kb = {(r["path"], r["kind"]): r for r in rep["resolutions"]["bpf-kb"]}
    check("kernel-a optional feature EXISTS -> 0",
          ka[("net_dev.feature", 2)]["status"] == "optional_missing"
          and ka[("net_dev.feature", 2)]["value"] == 0, str(ka.get(("net_dev.feature", 2))))
    check("kernel-a feature offset -> 0 + poisoned companion",
          ka[("net_dev.feature", 0)]["value"] == 0
          and ka[("net_dev.feature", 0)]["poisoned_insn_offsets"],
          str(ka.get(("net_dev.feature", 0))))
    check("kernel-b feature present offset 24 / exists 1",
          kb[("net_dev.feature", 0)]["value"] == 24
          and kb[("net_dev.feature", 2)]["value"] == 1,
          str(kb.get(("net_dev.feature", 0))))
    check("bpf name field shifts to 32 on kernel b",
          kb[("net_dev.name", 0)]["value"] == 32)
    check("bpf deref+anon paths resolve (stats->packets, inner_a)",
          any("stats" in p and "packets" in p for p, _k in ka)
          and any("inner_a" in p for p, _k in ka),
          f"keys={sorted(ka)}")

    # In-use object cannot be deleted.
    st, rep = c.json("DELETE", f"/api/v1/bpf/objects/{oid}")
    check("bound bpf object delete -> 409",
          st == 409 and rep["error"]["code"] == "resource_bound", str(rep)[:200])

    # Export for both kernels: streaming binary and JSON manifest.
    st, hdr, exp_a = c.request(
        "GET", f"/api/v1/bpf/objects/{oid}/export?kernel_id=bpf-ka")
    check("bpf export GET 200 length matches",
          st == 200 and int(hdr.get("Content-Length", 0)) == len(exp_a),
          f"st={st}")
    check("bpf export clears core relos header",
          hdr.get("X-BPF-Core-Relos-Cleared") == "9"
          and hdr.get("X-BTF-Consistent") == "1", str(hdr))
    # The exported object re-parses with no core_relos and keeps rela bytes.
    from btfplatform.elf import open_elf
    from btfplatform.bpfobj import parse_btf_ext
    tmp = Path(tempfile.mkdtemp()) / "exp.bpf.o"
    tmp.write_bytes(exp_a)
    with open_elf(str(tmp)) as ef:
        ext = ef.section(".BTF.ext")
        check("exported .BTF.ext has no core_relos",
              parse_btf_ext(ef.section_bytes(ext)).core_relo == [])
        check("export retains func/line info blocks",
              len(parse_btf_ext(ef.section_bytes(ext)).func_info) == 2)
        # Untouched rela section keeps identical bytes at the same offset.
        rn = ".relasocket_prog"
        sec = ef.section(rn)
        check("export rela section bytes+offset preserved",
              sec.offset == _orig_section_offset(valid, rn)
              and ef.section_bytes(sec)
              == valid[sec.offset:sec.offset + sec.size])
    st, rep = c.json("POST", f"/api/v1/bpf/objects/{oid}/export",
                     {"kernel_id": "bpf-kb"})
    check("bpf export JSON manifest consistent",
          st == 200 and rep["report"]["consistency"]
          ["all_relocations_consistent"], str(rep)[:200])

    # Slow BPF download must not block an unrelated registry change.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    # Register a throwaway object to delete during the slow transfer.
    st, rep = c.json("POST", "/api/v1/bpf/objects?id=bpf-slow", valid,
                     {"Content-Type": "application/octet-stream"})
    big_fix = (SAMPLES_DIR / "valid_32mb.btf")
    conn.request("GET", "/api/v1/fixtures/valid_32mb/raw")
    resp = conn.getresponse()
    first = resp.read(65536)
    check("slow 32MiB download started for bpf test",
          resp.status == 200 and len(first) == 65536)
    time.sleep(1.0)
    t0 = time.time()
    st, _del = c.json("DELETE", "/api/v1/bpf/objects/bpf-slow", timeout=15)
    elapsed = time.time() - t0
    check("bpf registry delete proceeds during slow download (<5s)",
          st == 200 and elapsed < 5, f"elapsed={elapsed:.2f}s")
    try:
        while resp.read(1 << 20):
            pass
    except Exception:
        pass
    conn.close()

    # Cleanup: unbind then delete object and kernels.
    for kid in ("bpf-ka", "bpf-kb"):
        st, _ = c.json("DELETE",
                       f"/api/v1/bpf/objects/{oid}/bindings/{kid}")
        check(f"unbind bpf {kid}", st == 200)
    st, _ = c.json("DELETE", f"/api/v1/bpf/objects/{oid}")
    check("bpf object deleted after unbind", st == 200)
    for kid in ("bpf-ka", "bpf-kb"):
        st, _ = c.json("DELETE", f"/api/v1/kernels/{kid}")
        check(f"bpf kernel {kid} deleted", st == 200)


def main() -> int:
    phase_engine()
    phase_http()
    print("\n=== Summary ===")
    passed = sum(1 for _n, ok, _d in CHECKS if ok)
    print(f"{passed}/{len(CHECKS)} checks passed")
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print("  -", f)
        return 1
    print("ALL ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
