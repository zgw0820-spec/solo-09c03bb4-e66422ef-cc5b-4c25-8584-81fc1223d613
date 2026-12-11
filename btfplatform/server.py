"""Stdlib HTTP/JSON service for the BTF verification & trimming platform.

No third-party dependencies: runs on Python 3.11 and inside the shipped
``python:3.11-slim`` image via Docker Compose.

Design notes
------------
* Uploaded packets are streamed to a spool file in ``<data>/tmp``; the BTF
  engine parses through a file source with compact index tables, so a 32 MiB
  packet never becomes a heap-resident ``bytes`` copy on the request path.
* Export / raw downloads stream from bytes/files in chunks.  No store lock is
  held while writing a response, so a slow client cannot block delete/update
  operations handled by other worker threads (``ThreadingHTTPServer``).
* Every request is guarded: malformed input yields a structured JSON error
  with byte offset + reason and the worker process stays alive.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .btf import BtfError, BTF_MAGIC
from .bpfstore import BpfBindingRejected
from .bpfobj import BpfObjectError
from .elf import ElfError
from .library import AdmissionError
from .resolve import OrderRejected, PathError, resolve_order
from .trimmer import export_bundle
from .store import (
    BindingRejected, BoundError, PlatformStore, normalize_accesses,
)
from .validator import open_validated_index, validate_bytes, verify_bytes, verify_path

MAX_JSON_BODY = 128 * 1024 * 1024
MAX_RAW_BODY = 512 * 1024 * 1024
CHUNK = 1 << 20

ROUTE_CATALOG = [
    ("GET", "/healthz", "liveness + process RSS"),
    ("GET", "/api/v1", "service index and route catalog"),
    ("POST", "/api/v1/verify", "verify an uploaded BTF (verdict JSON)"),
    ("POST", "/api/v1/validate", "strict verify (422 on invalid BTF)"),
    ("POST", "/api/v1/trim", "stateless merge-trim BTF by access paths"),
    ("GET", "/api/v1/fixtures", "shipped sample catalog"),
    ("GET", "/api/v1/fixtures/<id>", "fixture metadata"),
    ("GET", "/api/v1/fixtures/<id>/raw", "download fixture bytes"),
    ("POST", "/api/v1/library/samples", "upload sample into library (7-kind gate)"),
    ("GET", "/api/v1/library/samples", "list library samples"),
    ("GET", "/api/v1/library/samples/<id>", "library sample metadata"),
    ("GET", "/api/v1/library/samples/<id>/raw", "download library bytes"),
    ("DELETE", "/api/v1/library/samples/<id>", "delete library sample"),
    ("POST", "/api/v1/library/select", "adopt a catalog fixture into library"),
    ("POST", "/api/v1/library/samples/<fixture_id>/adopt", "adopt fixture"),
    ("GET", "/api/v1/kernels", "list registered kernels"),
    ("POST", "/api/v1/kernels", "register a kernel BTF"),
    ("GET", "/api/v1/kernels/<id>", "kernel detail + bindings"),
    ("DELETE", "/api/v1/kernels/<id>", "delete kernel (409 while bound)"),
    ("GET", "/api/v1/kernels/<id>/raw", "download kernel BTF"),
    ("POST", "/api/v1/kernels/<id>/resolve", "dry-run path resolution"),
    ("GET", "/api/v1/kernels/<id>/export", "stream merged minimal .btf"),
    ("POST", "/api/v1/kernels/<id>/export", "export manifest + consistency JSON"),
    ("GET", "/api/v1/probes", "list probes"),
    ("POST", "/api/v1/probes", "create probe order (optionally bind kernels)"),
    ("GET", "/api/v1/probes/<id>", "probe detail"),
    ("DELETE", "/api/v1/probes/<id>", "delete probe (409 while bound)"),
    ("POST", "/api/v1/probes/<id>/bindings", "atomically bind to kernel(s)"),
    ("DELETE", "/api/v1/probes/<id>/bindings/<kid>", "unbind kernel"),
    ("GET", "/api/v1/probes/<id>/resolution", "resolved offsets for a kernel"),
    ("GET", "/api/v1/bpf/fixtures", "shipped .bpf.o fixture catalog"),
    ("GET", "/api/v1/bpf/fixtures/<id>/raw", "download a .bpf.o fixture"),
    ("POST", "/api/v1/bpf/objects", "register a .bpf.o object"),
    ("GET", "/api/v1/bpf/objects", "list registered .bpf.o objects"),
    ("GET", "/api/v1/bpf/objects/<id>", "object detail + bindings"),
    ("DELETE", "/api/v1/bpf/objects/<id>", "delete object (409 while bound)"),
    ("GET", "/api/v1/bpf/objects/<id>/raw", "download original object bytes"),
    ("POST", "/api/v1/bpf/objects/<id>/bindings", "atomic multi-kernel CO-RE bind"),
    ("DELETE", "/api/v1/bpf/objects/<id>/bindings/<kid>", "unbind a kernel"),
    ("GET", "/api/v1/bpf/objects/<id>/resolution", "CO-RE resolution for a kernel"),
    ("GET", "/api/v1/bpf/objects/<id>/export", "export relocated .bpf.o for a kernel"),
    ("POST", "/api/v1/bpf/objects/<id>/export", "export manifest JSON"),
]

ALIASES = {
    "/api": "/api/v1",
    "/api/btf": "/api/v1",
    "/api/v1/btf": "/api/v1",
    "/": "/_index_html",
    "/verify": "/api/v1/verify",
    "/api/verify": "/api/v1/verify",
    "/api/btf/verify": "/api/v1/verify",
    "/api/v1/btf/verify": "/api/v1/verify",
    "/validate": "/api/v1/validate",
    "/check": "/api/v1/validate",
    "/api/validate": "/api/v1/validate",
    "/api/check": "/api/v1/validate",
    "/api/btf/validate": "/api/v1/validate",
    "/api/v1/btf/validate": "/api/v1/validate",
    "/trim": "/api/v1/trim",
    "/api/trim": "/api/v1/trim",
    "/api/btf/trim": "/api/v1/trim",
    "/api/v1/btf/trim": "/api/v1/trim",
    "/fixtures": "/api/v1/fixtures",
    "/api/fixtures": "/api/v1/fixtures",
    "/samples": "/api/v1/library/samples",
    "/api/samples": "/api/v1/library/samples",
    "/api/v1/samples": "/api/v1/library/samples",
    "/library/samples": "/api/v1/library/samples",
    "/api/library/samples": "/api/v1/library/samples",
    "/kernels": "/api/v1/kernels",
    "/api/kernels": "/api/v1/kernels",
    "/probes": "/api/v1/probes",
    "/api/probes": "/api/v1/probes",
    "/orders": "/api/v1/probes",
    "/api/orders": "/api/v1/probes",
}


def rss_info() -> dict:
    info = {"rss_kb": None, "rss_anon_kb": None}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                info["rss_kb"] = int(line.split()[1])
            elif line.startswith("RssAnon:"):
                info["rss_anon_kb"] = int(line.split()[1])
    except OSError:
        try:
            import resource
            info["rss_kb"] = resource.getrusage(
                resource.RUSAGE_SELF).ru_maxrss
        except Exception:
            pass
    return info


class BtfHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store: Optional[PlatformStore] = None
    server_version = f"btf-platform/{__version__}"

    # -- logging ------------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.log_date_time_string(),
                                        fmt % args))

    # -- low-level response helpers ----------------------------------------

    def _send_json(self, obj: Any, status: int = 200,
                    extra_headers: Optional[dict] = None) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_bytes(self, body: bytes, content_type: str,
                    filename: Optional[str] = None, status: int = 200,
                    extra_headers: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{filename}"')
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        if self.command != "HEAD":
            for i in range(0, len(body), CHUNK):
                self.wfile.write(body[i:i + CHUNK])

    def _stream_file(self, path: Path, content_type: str,
                     filename: Optional[str] = None,
                     extra_headers: Optional[dict] = None) -> None:
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        if filename:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{filename}"')
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _stream_bytes_chunks(self, body: bytes, content_type: str,
                             filename: Optional[str] = None,
                             extra_headers: Optional[dict] = None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{filename}"')
        for k, v in (extra_headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        if self.command == "HEAD":
            return
        for i in range(0, len(body), CHUNK):
            self.wfile.write(body[i:i + CHUNK])

    def _error(self, status: int, code: str, message: str,
               offset: Optional[int] = None, **extra) -> None:
        err = {"code": code, "message": message, "offset": offset}
        err.update(extra)
        self._send_json({"ok": False, "error": err}, status=status)

    # -- request body helpers ----------------------------------------------

    def _query(self) -> dict:
        q = urllib.parse.urlparse(self.path).query
        return {k: v[0] for k, v in urllib.parse.parse_qs(q).items()}

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_JSON_BODY:
            raise ValueError(f"JSON body too large: {length}")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"invalid JSON body: {e}") from e
        if not isinstance(obj, dict):
            raise ValueError("JSON body must be an object")
        return obj

    def _spool_raw(self) -> tuple[str, int, str]:
        """Stream the raw request body to a spool file.

        Returns ``(path, size, sha256_hex)``.  Chunked transfer encoding is
        not expected from the API clients (they set Content-Length).
        """
        length = int(self.headers.get("Content-Length") or -1)
        if length is None or length < 0:
            # No length: read until EOF is unsafe on keep-alive; clients always
            # send a length for binary uploads.
            raise ValueError("Content-Length required for binary upload")
        if length > MAX_RAW_BODY:
            raise ValueError(f"body too large: {length} > {MAX_RAW_BODY}")
        tmp_dir = self.store.library.tmp_dir
        fd, path = tempfile.mkstemp(prefix="btf-req-", suffix=".part",
                                     dir=str(tmp_dir))
        import hashlib
        h = hashlib.sha256()
        remaining = length
        try:
            with os.fdopen(fd, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(CHUNK, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    h.update(chunk)
                    remaining -= len(chunk)
            if remaining != 0:
                raise ValueError("truncated upload")
            return path, length, h.hexdigest()
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise

    def _btf_from_json(self, obj: dict) -> Optional[bytes]:
        for key in ("btf_b64", "data_b64", "base64", "btf_base64", "b64"):
            val = obj.get(key)
            if isinstance(val, str) and val:
                s = val.strip()
                if s.startswith("data:") and "," in s:
                    s = s.split(",", 1)[1]
                try:
                    return base64.b64decode(s, validate=False)
                except (binascii.Error, ValueError) as e:
                    raise ValueError(f"invalid base64 in {key}: {e}") from e
        for key in ("hex", "data_hex", "btf_hex"):
            val = obj.get(key)
            if isinstance(val, str) and val:
                try:
                    return bytes.fromhex(val.strip())
                except ValueError as e:
                    raise ValueError(f"invalid hex in {key}: {e}") from e
        return None

    def _multipart_part(self) -> tuple[bytes, dict]:
        """Extract the first file part and text fields from a multipart body.

        Uses the stdlib email parser (no third-party deps).  Multipart is a
        convenience path for browser/requests ``files=`` clients; the
        memory-sensitive 32 MiB path uses raw octet-stream streaming.
        """
        from email.parser import BytesParser
        from email.policy import default as email_policy
        ctype = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_RAW_BODY:
            raise ValueError(f"multipart body too large: {length}")
        raw = self.rfile.read(length) if length else b""
        head = f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
        msg = BytesParser(policy=email_policy).parsebytes(head + raw)
        fields: dict = {}
        payload: Optional[bytes] = None
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            filename = part.get_filename()
            ctype = part.get_content_type()
            if filename is not None or (name and ctype == "application/octet-stream"):
                if payload is None:  # first file part wins
                    payload = part.get_payload(decode=True) or b""
                continue
            if name:
                try:
                    fields[str(name)] = (part.get_payload(decode=True) or b"").decode(
                        "utf-8", "replace")
                except Exception:
                    fields[str(name)] = ""
        if payload is None:
            raise ValueError("multipart request contains no file part")
        return payload, fields

    # -- dispatch -----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        assert self.store is not None
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            if path in ALIASES:
                target = ALIASES[path]
                if target == "/_index_html":
                    return self._index_html()
                path = target
            self._route(method, path)
        except AdmissionError as e:
            self._send_json({"ok": False, "error": e.error}, status=e.status)
        except BpfBindingRejected as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=422)
        except BindingRejected as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=422)
        except OrderRejected as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=422)
        except BoundError as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=409)
        except KeyError as e:
            self._error(404, "not_found", str(e).strip("'"))
        except FileNotFoundError as e:
            self._error(404, "not_found", str(e))
        except ValueError as e:
            self._error(400, "bad_request", str(e))
        except BtfError as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=422)
        except PathError as e:
            self._send_json({"ok": False, "error": e.to_dict()}, status=422)
        except Exception as e:  # noqa: BLE001 - keep the process alive
            traceback.print_exc()
            self._error(500, "internal_error", f"{type(e).__name__}: {e}")

    # -- routing table ------------------------------------------------------

    def _route(self, method: str, path: str) -> None:
        s = self.store
        assert s is not None
        q = self._query()

        # Health / index ----------------------------------------------------
        if path == "/healthz":
            return self._send_json({"status": "ok", "service": "btf-platform",
                                    "version": __version__, "pid": os.getpid(),
                                    "uptime_s": round(time.time() - _START, 1),
                                    "data_dir": str(s.data_dir), **rss_info()})
        if path in ("/api", "/api/v1"):
            return self._send_json({
                "ok": True, "service": "btf-platform", "version": __version__,
                "magic": f"0x{BTF_MAGIC:04X}", "endian": "little",
                "btf_version": 1, "stats": s.stats(),
                "routes": [{"method": m, "path": p, "description": d}
                           for m, p, d in ROUTE_CATALOG]})

        # Verify -------------------------------------------------------------
        if path in ("/api/v1/verify", "/api/v1/validate"):
            strict = path.endswith("/validate") or q.get("strict") in ("1", "true")
            return self._handle_verify(strict=strict)

        # Stateless trim -----------------------------------------------------
        if path == "/api/v1/trim":
            return self._handle_trim()

        # Fixtures -----------------------------------------------------------
        m = re.fullmatch(r"/api/v1/fixtures/([A-Za-z0-9_.-]+)(/raw|/download)?",
                         path)
        if m and method == "GET":
            fid, sub = m.group(1), m.group(2)
            if sub:
                p = s.library.fixture_path(fid)
                return self._stream_file(p, "application/octet-stream",
                                         filename=p.name)
            return self._send_json({"ok": True, "fixture": s.library.get_fixture(fid)})
        if path == "/api/v1/fixtures" and method == "GET":
            return self._send_json({"ok": True,
                                    "fixtures": s.library.list_fixtures()})
        m = re.fullmatch(r"/api/v1/fixtures/([A-Za-z0-9_.-]+)/verify", path)
        if m and method == "POST":
            report = s.library.verify_fixture_bytes(m.group(1))
            return self._verdict_response(report, strict=q.get("strict") == "1")

        # Library ------------------------------------------------------------
        if path == "/api/v1/library/samples" and method == "GET":
            return self._send_json({"ok": True, "samples": s.library.list_samples()})
        if path == "/api/v1/library/samples" and method == "POST":
            return self._handle_library_upload()
        if path == "/api/v1/library/select" and method == "POST":
            obj = self._read_json()
            fid = obj.get("fixture_id") or obj.get("id")
            if not fid:
                raise ValueError("fixture_id is required")
            meta = s.library.adopt_fixture(str(fid))
            return self._send_json({"ok": True, "sample": meta,
                                    "message": f"fixture {fid} admitted to library"},
                                   status=201)
        m = re.fullmatch(r"/api/v1/library/samples/([A-Za-z0-9_.-]+)/adopt", path)
        if m and method == "POST":
            meta = s.library.adopt_fixture(m.group(1))
            return self._send_json({"ok": True, "sample": meta}, status=201)
        m = re.fullmatch(r"/api/v1/library/samples/([A-Za-z0-9_.-]+)(/raw|/download)?",
                         path)
        if m:
            sid, sub = m.group(1), m.group(2)
            if method == "GET" and sub:
                p = s.library.sample_blob_path(sid)
                return self._stream_file(p, "application/octet-stream",
                                         filename=p.name)
            if method == "GET":
                return self._send_json({"ok": True, "sample": s.library.get_sample(sid)})
            if method == "DELETE":
                ok = s.library.delete_sample(sid)
                return self._send_json({"ok": ok, "deleted": sid})

        # Kernels ------------------------------------------------------------
        if path == "/api/v1/kernels" and method == "GET":
            return self._send_json({"ok": True, "kernels": s.list_kernels()})
        if path == "/api/v1/kernels" and method == "POST":
            return self._handle_kernel_register()
        m = re.fullmatch(r"/api/v1/kernels/([A-Za-z0-9_.-]+)(/raw|/btf)?", path)
        if m:
            kid, sub = m.group(1), m.group(2)
            if method == "GET" and sub:
                p = s.kernel_blob_path(kid)
                return self._stream_file(p, "application/octet-stream",
                                         filename=f"{kid}.btf")
            if method == "GET":
                return self._send_json({"ok": True, "kernel": s.get_kernel(kid)})
            if method == "DELETE":
                return self._send_json({"ok": True, **s.delete_kernel(kid)})
        m = re.fullmatch(r"/api/v1/kernels/([A-Za-z0-9_.-]+)/resolve", path)
        if m and method == "POST":
            obj = self._read_json()
            accesses = obj.get("accesses")
            if accesses is None:
                accesses = [{"root": obj.get("root"), "path": obj.get("path", "")}]
            result = s.resolve_arbitrary(m.group(1), accesses)
            return self._send_json({"ok": True, **result})
        m = re.fullmatch(r"/api/v1/kernels/([A-Za-z0-9_.-]+)/export(?:\.btf)?", path)
        if m:
            kid = m.group(1)
            if method == "GET":
                return self._handle_export_get(kid, q)
            if method == "POST":
                obj = self._read_json() or {}
                pids = obj.get("probe_ids")
                data, manifest, consistency = s.export_kernel(kid, pids)
                manifest["consistency"] = consistency
                return self._send_json({"ok": True, "kernel_id": kid,
                                        "size": len(data),
                                        "download": f"/api/v1/kernels/{kid}/export",
                                        "manifest": manifest})

        # Probes -------------------------------------------------------------
        if path == "/api/v1/probes" and method == "GET":
            return self._send_json({"ok": True, "probes": s.list_probes()})
        if path == "/api/v1/probes" and method == "POST":
            return self._handle_probe_create()
        m = re.fullmatch(r"/api/v1/probes/([A-Za-z0-9_.-]+)/bindings/([A-Za-z0-9_.-]+)",
                         path)
        if m and method == "DELETE":
            pid, kid = m.group(1), m.group(2)
            return self._send_json({"ok": True, **s.unbind_probe(pid, kid)})
        m = re.fullmatch(r"/api/v1/probes/([A-Za-z0-9_.-]+)/bindings", path)
        if m and method == "POST":
            pid = m.group(1)
            obj = self._read_json()
            kids = obj.get("kernel_ids")
            if kids is None and obj.get("kernel_id"):
                kids = [obj["kernel_id"]]
            if not kids:
                raise ValueError("kernel_ids (or kernel_id) is required")
            result = s.bind_probe(pid, [str(k) for k in kids])
            return self._send_json({"ok": True, **result})
        m = re.fullmatch(r"/api/v1/probes/([A-Za-z0-9_.-]+)/resolution", path)
        if m and method == "GET":
            pid = m.group(1)
            kid = q.get("kernel_id")
            if not kid:
                raise ValueError("query parameter kernel_id is required")
            return self._send_json({"ok": True, **s.resolve_probe(pid, kid)})
        m = re.fullmatch(r"/api/v1/probes/([A-Za-z0-9_.-]+)", path)
        if m:
            pid = m.group(1)
            if method == "GET":
                return self._send_json({"ok": True, "probe": s.get_probe(pid)})
            if method == "DELETE":
                return self._send_json({"ok": True, **s.delete_probe(pid)})

        # eBPF .bpf.o objects ------------------------------------------------
        return self._route_bpf(method, path, q)

    def _route_bpf(self, method: str, path: str, q: dict) -> None:
        s = self.store
        # Fixture catalog.
        if path == "/api/v1/bpf/fixtures" and method == "GET":
            return self._send_json(
                {"ok": True, "fixtures": s.library.list_bpf_fixtures()})
        m = re.fullmatch(r"/api/v1/bpf/fixtures/([A-Za-z0-9_.-]+)/raw", path)
        if m and method == "GET":
            p = s.library.bpf_fixture_path(m.group(1))
            return self._stream_file(p, "application/octet-stream",
                                     filename=p.name)

        # Object registry.
        if path == "/api/v1/bpf/objects" and method == "GET":
            return self._send_json({"ok": True, "objects": s.bpf.list_objects()})
        if path == "/api/v1/bpf/objects" and method == "POST":
            return self._handle_bpf_register()

        m = re.fullmatch(
            r"/api/v1/bpf/objects/([A-Za-z0-9_.-]+)"
            r"(/raw|/export|/resolution)?", path)
        if m:
            oid, sub = m.group(1), m.group(2)
            if method == "GET" and sub == "/raw":
                p = s.bpf.blob_path(oid)
                return self._stream_file(p, "application/octet-stream",
                                         filename=f"{oid}.bpf.o")
            if method == "GET" and not sub:
                return self._send_json({"ok": True, "object": s.bpf.get_object(oid)})
            if method == "DELETE" and not sub:
                return self._send_json({"ok": True, **s.bpf.delete_object(oid)})
            if method == "GET" and sub == "/resolution":
                kid = q.get("kernel_id")
                if not kid:
                    raise ValueError("query parameter kernel_id is required")
                return self._send_json(
                    {"ok": True, **s.bpf.resolution_for(oid, kid)})
            if sub == "/export" and method in ("GET", "POST"):
                kid = q.get("kernel_id")
                if method == "GET" and not kid:
                    raise ValueError(
                        "query parameter kernel_id is required for GET export")
                return self._handle_bpf_export(oid, kid, method)

        m = re.fullmatch(
            r"/api/v1/bpf/objects/([A-Za-z0-9_.-]+)/bindings(?:/([A-Za-z0-9_.-]+))?",
            path)
        if m:
            oid, kid = m.group(1), m.group(2)
            if method == "POST" and kid is None:
                obj = self._read_json()
                kids = obj.get("kernel_ids")
                if kids is None and obj.get("kernel_id"):
                    kids = [obj["kernel_id"]]
                if not kids:
                    raise ValueError("kernel_ids (or kernel_id) is required")
                result = s.bpf.bind_object(oid, [str(k) for k in kids])
                return self._send_json({"ok": True, **result}, status=201)
            if method == "DELETE" and kid is not None:
                return self._send_json(
                    {"ok": True, **s.bpf.unbind_object(oid, kid)})

        self._error(404, "route_not_found", f"no route for {method} {path}",
                    routes=len(ROUTE_CATALOG))

    # -- route handlers -----------------------------------------------------

    def _verdict_response(self, report: dict, *, strict: bool) -> None:
        if report.get("valid"):
            return self._send_json({"ok": True, **report}, status=200)
        status = 422 if strict else 200
        return self._send_json({"ok": not strict, **report}, status=status)

    def _handle_verify(self, *, strict: bool) -> None:
        q = self._query()
        sample = q.get("sample") or q.get("fixture_id")
        ctype = (self.headers.get("Content-Type") or "").lower()
        if sample:
            p = self.store.library.fixture_path(sample)
            report = verify_path(str(p), compute_hash=False)
            return self._verdict_response(report, strict=strict)
        if ctype.startswith("multipart/form-data"):
            payload, fields = self._multipart_part()
            fsample = fields.get("sample") or fields.get("fixture_id")
            if fsample:
                p = self.store.library.fixture_path(str(fsample))
                report = verify_path(str(p), compute_hash=False)
            else:
                report = verify_bytes(payload, lint=q.get("lint") in ("1", "true"))
            return self._verdict_response(report, strict=strict)
        if "application/json" in ctype:
            obj = self._read_json()
            if obj.get("sample") or obj.get("fixture_id"):
                p = self.store.library.fixture_path(
                    str(obj.get("sample") or obj.get("fixture_id")))
                report = verify_path(str(p), compute_hash=False)
                return self._verdict_response(report, strict=strict or obj.get("strict") is True)
            data = self._btf_from_json(obj)
            if data is None:
                raise ValueError("JSON body must contain btf_b64/data_b64/hex "
                                 "or sample")
            report = verify_bytes(data, compute_hash=bool(obj.get("sha256")),
                                   lint=bool(q.get("lint") or obj.get("lint")))
            return self._verdict_response(report, strict=strict)
        # Raw binary streaming path (memory-frugal).
        spool, _size, _sha = self._spool_raw()
        try:
            report = verify_path(spool, compute_hash=False,
                                 lint=q.get("lint") in ("1", "true"))
        finally:
            try:
                os.unlink(spool)
            except OSError:
                pass
        return self._verdict_response(report, strict=strict)

    def _handle_trim(self) -> None:
        """Stateless trim: BTF bytes + access paths -> minimal merged .btf.

        Accepts JSON ``{btf_b64|hex|fixture_id, accesses:[{root,path}]}``,
        multipart file plus an ``accesses`` JSON text field, or a raw BTF body
        with repeated ``?access=root.member`` query parameters.  With
        ``?format=binary`` (or ``Accept: application/octet-stream``) the
        trimmed BTF is streamed; otherwise JSON carries ``btf_b64`` + manifest.
        """
        q = self._query()
        ctype = (self.headers.get("Content-Type") or "").lower()
        accesses: Optional[list[dict]] = None
        data: Optional[bytes] = None
        spool: Optional[str] = None
        src_cm = None
        idx = None
        try:
            if "application/json" in ctype:
                obj = self._read_json()
                accesses = obj.get("accesses")
                if accesses is None and (obj.get("root") or obj.get("path")):
                    accesses = [{"root": obj.get("root"),
                                 "path": obj.get("path", "")}]
                if obj.get("fixture_id") or obj.get("sample"):
                    p = self.store.library.fixture_path(
                        str(obj.get("fixture_id") or obj.get("sample")))
                    data = p.read_bytes()
                else:
                    data = self._btf_from_json(obj)
            elif ctype.startswith("multipart/form-data"):
                payload, fields = self._multipart_part()
                data = payload
                if fields.get("accesses"):
                    accesses = json.loads(fields["accesses"])
                elif fields.get("root") or fields.get("path"):
                    accesses = [{"root": fields.get("root", ""),
                                 "path": fields.get("path", "")}]
            else:
                raw_q = urllib.parse.parse_qs(
                    urllib.parse.urlparse(self.path).query)
                accs = raw_q.get("access", [])
                if accs:
                    accesses = [{"root": None, "path": a} for a in accs]
                spool, _size, _sha = self._spool_raw()

            accesses = normalize_accesses(accesses or [])

            if spool:
                src_cm = open_validated_index(spool)
                idx = src_cm.__enter__()
            else:
                if data is None:
                    raise ValueError(
                        "trim requires BTF bytes (btf_b64/hex/raw body)")
                idx = validate_bytes(data)

            paths = resolve_order(idx, accesses)
            out, manifest, consistency = export_bundle(
                idx, paths, accesses, kernel_id=q.get("kernel_id"),
                probe_ids=None)
        finally:
            if src_cm is not None:
                src_cm.__exit__(None, None, None)
            if spool:
                try:
                    os.unlink(spool)
                except OSError:
                    pass

        want_binary = q.get("format") == "binary" or \
            "application/octet-stream" in (self.headers.get("Accept") or "")
        if want_binary:
            self._stream_bytes_chunks(
                out, "application/octet-stream", filename="trimmed.btf",
                extra_headers={
                    "X-BTF-Type-Count": str(manifest.exported_type_count),
                    "X-BTF-SHA256": manifest.sha256 or "",
                    "X-BTF-Consistent": "1"
                    if consistency["all_relocations_consistent"] else "0"})
            return
        self._send_json({
            "ok": True, "size": len(out), "sha256": manifest.sha256,
            "btf_b64": base64.b64encode(out).decode("ascii"),
            "manifest": manifest.to_dict(), "consistency": consistency})

    def _handle_library_upload(self) -> None:
        q = self._query()
        ctype = (self.headers.get("Content-Type") or "").lower()
        name = q.get("name") or q.get("sample_name") or "upload-sample"
        category = q.get("category", "")
        description = q.get("description", "")
        if ctype.startswith("multipart/form-data"):
            payload, fields = self._multipart_part()
            if fields.get("fixture_id") or fields.get("sample"):
                meta = self.store.library.adopt_fixture(
                    str(fields.get("fixture_id") or fields.get("sample")))
                return self._send_json({"ok": True, "sample": meta}, status=201)
            meta = self.store.library.add_bytes(
                str(fields.get("name") or name), payload,
                category=str(fields.get("category") or category),
                description=str(fields.get("description") or description))
            return self._send_json({"ok": True, "sample": meta}, status=201)
        if "application/json" in ctype:
            obj = self._read_json()
            name = obj.get("name") or name
            category = obj.get("category") or category
            description = obj.get("description") or description
            if obj.get("fixture_id") or obj.get("sample"):
                meta = self.store.library.adopt_fixture(
                    str(obj.get("fixture_id") or obj.get("sample")))
                return self._send_json({"ok": True, "sample": meta}, status=201)
            data = self._btf_from_json(obj)
            if data is None:
                raise ValueError("upload requires raw bytes or btf_b64/hex")
            meta = self.store.library.add_bytes(
                str(name), data, category=str(category),
                description=str(description))
            return self._send_json({"ok": True, "sample": meta}, status=201)
        spool, size, _sha = self._spool_raw()
        meta = self.store.library.add_spooled_file(
            str(name), spool, category=str(category),
            description=str(description))
        return self._send_json({"ok": True, "sample": meta,
                                "received_size": size}, status=201)

    def _handle_kernel_register(self) -> None:
        q = self._query()
        ctype = (self.headers.get("Content-Type") or "").lower()
        if ctype.startswith("multipart/form-data"):
            payload, fields = self._multipart_part()
            meta = self.store.register_kernel(
                str(fields.get("name") or q.get("name") or "kernel"),
                kernel_id=fields.get("id") or q.get("id") or fields.get("kernel_id"),
                version=str(fields.get("version", "")),
                note=str(fields.get("note", "")), data=payload)
            return self._send_json({"ok": True, "kernel": meta}, status=201)
        if "application/json" in ctype:
            obj = self._read_json()
            kwargs = dict(
                name=str(obj.get("name") or obj.get("id") or "kernel"),
                kernel_id=obj.get("id") or obj.get("kernel_id"),
                version=str(obj.get("version", "")),
                note=str(obj.get("note", "")),
            )
            if obj.get("fixture_id"):
                kwargs["fixture_id"] = str(obj["fixture_id"])
            elif obj.get("library_sample_id") or obj.get("sample_id"):
                kwargs["library_sample_id"] = str(
                    obj.get("library_sample_id") or obj["sample_id"])
            else:
                data = self._btf_from_json(obj)
                if data is None:
                    raise ValueError("kernel registration needs btf bytes, "
                                     "fixture_id or library_sample_id")
                kwargs["data"] = data
            meta = self.store.register_kernel(**kwargs)
            return self._send_json({"ok": True, "kernel": meta}, status=201)
        name = q.get("name") or q.get("kernel_name") or "kernel"
        kid = q.get("id") or q.get("kernel_id")
        spool, _size, _sha = self._spool_raw()
        meta = self.store.register_kernel(
            str(name), kernel_id=kid, version=q.get("version", ""),
            note=q.get("note", ""), spool_path=spool)
        return self._send_json({"ok": True, "kernel": meta}, status=201)

    def _handle_probe_create(self) -> None:
        obj = self._read_json()
        name = str(obj.get("name") or obj.get("probe_name") or "probe")
        accesses = obj.get("accesses")
        if accesses is None and (obj.get("root") or obj.get("path")):
            accesses = [{"root": obj.get("root"), "path": obj.get("path", ""),
                         "alias": obj.get("alias", "")}]
        accesses = normalize_accesses(accesses)
        kids = obj.get("kernel_ids")
        if kids is None and obj.get("kernel_id"):
            kids = [obj["kernel_id"]]
        kids = [str(k) for k in (kids or [])] or None
        probe, bind_info = self.store.create_probe(
            name, accesses, description=str(obj.get("description", "")),
            kernel_ids=kids)
        resp: dict[str, Any] = {"ok": True, "probe": probe}
        if bind_info:
            resp["bindings"] = {
                "kernel_ids": bind_info["kernel_ids"],
                "added": bind_info["added"],
                "resolutions": bind_info["resolutions"],
            }
        return self._send_json(resp, status=201)

    def _handle_export_get(self, kid: str, q: dict) -> None:
        probe_ids = None
        if q.get("probe_ids"):
            probe_ids = [p for p in q["probe_ids"].split(",") if p]
        data, manifest, consistency = self.store.export_kernel(kid, probe_ids)
        manifest["consistency"] = consistency
        if q.get("manifest") in ("1", "true", "json") or \
                (self.headers.get("Accept") or "").startswith("application/json"):
            return self._send_json({"ok": True, "kernel_id": kid,
                                    "size": len(data), "manifest": manifest})
        self._stream_bytes_chunks(
            data, "application/octet-stream",
            filename=f"btf-{kid}-merged.btf",
            extra_headers={
                "X-BTF-Kernel": kid,
                "X-BTF-Type-Count": str(manifest["exported_type_count"]),
                "X-BTF-SHA256": manifest.get("sha256") or "",
                "X-BTF-Consistent": "1" if consistency["all_relocations_consistent"] else "0",
            })

    # -- BPF .bpf.o route handlers -----------------------------------------

    def _handle_bpf_register(self) -> None:
        q = self._query()
        ctype = (self.headers.get("Content-Type") or "").lower()
        if ctype.startswith("multipart/form-data"):
            payload, fields = self._multipart_part()
            if fields.get("fixture_id"):
                return self._adopt_bpf_fixture(str(fields["fixture_id"]),
                                               fields.get("name"))
            meta = self.store.bpf.register_object(
                str(fields.get("name") or q.get("name") or "bpf-object"),
                object_id=fields.get("id") or q.get("id"),
                description=str(fields.get("description", "")),
                data=payload)
            return self._send_json({"ok": True, "object": meta}, status=201)
        if "application/json" in ctype:
            obj = self._read_json()
            if obj.get("fixture_id"):
                return self._adopt_bpf_fixture(
                    str(obj["fixture_id"]), obj.get("name"),
                    object_id=obj.get("id"))
            data = self._btf_from_json(obj)
            if data is None:
                raise ValueError("bpf registration needs raw bytes, btf_b64/"
                                 "hex or fixture_id")
            meta = self.store.bpf.register_object(
                str(obj.get("name") or obj.get("id") or "bpf-object"),
                object_id=obj.get("id"),
                description=str(obj.get("description", "")), data=data)
            return self._send_json({"ok": True, "object": meta}, status=201)
        name = q.get("name") or "bpf-object"
        oid = q.get("id")
        spool, size, _sha = self._spool_raw()
        meta = self.store.bpf.register_object(
            name, object_id=oid, description=q.get("description", ""),
            spool_path=spool)
        return self._send_json({"ok": True, "object": meta,
                                "received_size": size}, status=201)

    def _adopt_bpf_fixture(self, fixture_id: str,
                           name: Optional[str],
                           object_id: Optional[str] = None) -> None:
        p = self.store.library.bpf_fixture_path(fixture_id)
        data = p.read_bytes()
        meta = self.store.bpf.register_object(
            name or fixture_id, object_id=object_id,
            description=f"adopted from BPF fixture {fixture_id}", data=data)
        self._send_json({"ok": True, "object": meta}, status=201)

    def _handle_bpf_export(self, oid: str, kid: str, method: str) -> None:
        if method == "POST":
            obj = self._read_json() or {}
            kernel_id = obj.get("kernel_id") or kid
            data, report = self.store.bpf.export_object(oid, kernel_id)
            return self._send_json(
                {"ok": True, "object_id": oid, "kernel_id": kernel_id,
                 "size": len(data), "sha256": report["sha256"],
                 "download": f"/api/v1/bpf/objects/{oid}/export"
                             f"?kernel_id={kernel_id}",
                 "report": report})
        # GET: stream the relocated .bpf.o.
        data, report = self.store.bpf.export_object(oid, kid)
        self._stream_bytes_chunks(
            data, "application/octet-stream",
            filename=f"{oid}-{kid}.bpf.o",
            extra_headers={
                "X-BPF-Object": oid,
                "X-BPF-Kernel": kid,
                "X-BPF-Core-Relos-Cleared": str(report["core_relos_cleared"]),
                "X-BPF-SHA256": report["sha256"],
                "X-BTF-Consistent": "1"
                if report["consistency"]["all_relocations_consistent"]
                else "0",
            })

    def _index_html(self) -> None:
        store = self.store
        stats = store.stats() if store else {}
        rows = "".join(
            f"<tr><td><code>{m}</code></td><td><code>{p}</code></td>"
            f"<td>{d}</td></tr>" for m, p, d in ROUTE_CATALOG)
        html = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>BTF Platform</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#1a202c;background:#f7fafc}}
code{{background:#edf2f7;padding:.1rem .3rem;border-radius:4px}}
table{{border-collapse:collapse;background:#fff}}td,th{{border:1px solid #cbd5e0;
padding:.35rem .6rem;font-size:.85rem;vertical-align:top}}
h1{{margin-bottom:.2rem}}.muted{{color:#4a5568}}</style></head><body>
<h1>BTF 核验与裁剪平台</h1>
<p class="muted">64-bit little-endian BTF v1 (<code>0x{BTF_MAGIC:04X}</code>) ·
version {__version__} · stats {json.dumps(stats)}</p>
<p>Quick checks: <a href="/healthz">/healthz</a> ·
<a href="/api/v1/fixtures">/api/v1/fixtures</a> ·
<a href="/api/v1/kernels">/api/v1/kernels</a> ·
<a href="/api/v1/probes">/api/v1/probes</a></p>
<table><tr><th>Method</th><th>Path</th><th>Description</th></tr>{rows}</table>
<p class="muted">See <code>README.md</code> for the full contract and
<code>python -m btfplatform.acceptance</code> for the end-to-end acceptance run.</p>
</body></html>""".encode("utf-8")
        self._send_bytes(html, "text/html; charset=utf-8")


_START = time.time()


def build_server(data_dir: str, samples_dir: str, host: str = "0.0.0.0",
                 port: int = 8080) -> ThreadingHTTPServer:
    store = PlatformStore(data_dir, samples_dir)
    BtfHandler.store = store
    httpd = ThreadingHTTPServer((host, port), BtfHandler)
    httpd.daemon_threads = True
    return httpd


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="BTF verification & trimming service")
    p.add_argument("--host", default=os.environ.get("BTF_HOST", "0.0.0.0"))
    p.add_argument("--port", type=int,
                   default=int(os.environ.get("BTF_PORT", "8080")))
    p.add_argument("--data-dir",
                   default=os.environ.get("BTF_DATA_DIR", "/workspace/data"))
    p.add_argument("--samples-dir",
                   default=os.environ.get(
                       "BTF_SAMPLES_DIR",
                       os.path.join(os.path.dirname(os.path.dirname(
                           os.path.abspath(__file__))), "samples")))
    p.add_argument("--seed", action="store_true",
                   help="adopt shipped legal fixtures into the library on boot")
    args = p.parse_args(argv)

    Path(args.data_dir).mkdir(parents=True, exist_ok=True)
    httpd = build_server(args.data_dir, args.samples_dir, args.host, args.port)
    if args.seed or os.environ.get("BTF_SEED_LIBRARY") == "1":
        try:
            seeded = httpd.RequestHandlerClass.store.library.seed_allowed_fixtures()
            print(f"seeded {len(seeded)} library samples", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"seed warning: {e}", flush=True)
    print(f"BTF platform listening on http://{args.host}:{args.port} "
          f"(data={args.data_dir}, samples={args.samples_dir})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
