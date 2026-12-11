"""Persistent domain store: kernels, probes, bindings and export orchestration.

State (small JSON metadata) lives in ``<data_dir>/state.json``; BTF blobs live
under ``<data_dir>/kernels`` and the sample library under
``<data_dir>/library`` (see :mod:`btfplatform.library`).

Long-running parsing/export happens *outside* the state lock so a slow
download or a big verification never blocks delete/change operations.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from .btf import BtfError, BtfIndex, BytesSource, FileSource, read_header
from .library import SampleLibrary, AdmissionError
from .resolve import OrderRejected, ResolvedPath, resolve_order
from .trimmer import export_bundle
from .validator import (
    open_validated_index, sha256_bytes, sha256_file, validate_source,
    validate_bytes,
)

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class BoundError(Exception):
    """Raised when a bound resource cannot be deleted (HTTP 409)."""

    def __init__(self, message: str, *, resource: str, resource_id: str,
                 blockers: list[dict]):
        super().__init__(message)
        self.code = "resource_bound"
        self.resource = resource
        self.resource_id = resource_id
        self.blockers = blockers

    def to_dict(self) -> dict:
        return {"code": "resource_bound", "message": str(self),
                "resource": self.resource, "resource_id": self.resource_id,
                "blockers": self.blockers}


class BindingRejected(Exception):
    """Atomic multi-kernel binding order rejected (HTTP 422)."""

    def __init__(self, errors: list[dict]):
        self.errors = errors
        super().__init__(f"binding order rejected with {len(errors)} error(s)")

    def to_dict(self) -> dict:
        return {"code": "order_rejected", "rejected": True,
                "error_count": len(self.errors), "errors": self.errors}


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def normalize_accesses(accesses: list[dict]) -> list[dict]:
    out = []
    for i, a in enumerate(accesses or []):
        if not isinstance(a, dict):
            raise ValueError(f"access #{i} must be an object")
        root = a.get("root") or ""
        path = a.get("path") or ""
        if not path and not root:
            raise ValueError(f"access #{i} needs root/path")
        out.append({
            "aid": a.get("aid") or f"acc_{i + 1:02d}_{uuid.uuid4().hex[:6]}",
            "root": str(root),
            "path": str(path),
            "alias": a.get("alias") or "",
        })
    if not out:
        raise ValueError("at least one access path is required")
    return out


class PlatformStore:
    def __init__(self, data_dir: str | os.PathLike,
                 samples_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.kernel_dir = self.data_dir / "kernels"
        self.state_path = self.data_dir / "state.json"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.kernel_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.library = SampleLibrary(self.data_dir, samples_dir)
        self._state: dict = {"version": 1, "kernels": {}, "probes": {},
                             "bindings": []}
        if self.state_path.exists():
            try:
                self._state = json.loads(self.state_path.read_text("utf-8"))
            except (json.JSONDecodeError, OSError):
                pass
        self._state.setdefault("kernels", {})
        self._state.setdefault("probes", {})
        self._state.setdefault("bindings", [])
        # eBPF .bpf.o object registry + multi-kernel CO-RE bindings.
        from .bpfstore import BpfObjectStore
        self.bpf = BpfObjectStore(self.data_dir, self)

    # -- persistence --------------------------------------------------------

    def _persist_locked(self) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.state_path)

    def stats(self) -> dict:
        with self._lock:
            return {
                "kernels": len(self._state["kernels"]),
                "probes": len(self._state["probes"]),
                "bindings": len(self._state["bindings"]),
                "library_samples": len(self.library.list_samples()),
                "fixtures": len(self.library.list_fixtures()),
                **self.bpf.stats(),
            }

    # -- kernels -------------------------------------------------------------

    def list_kernels(self) -> list[dict]:
        with self._lock:
            bcount: dict[str, int] = {}
            for b in self._state["bindings"]:
                bcount[b["kernel_id"]] = bcount.get(b["kernel_id"], 0) + 1
            out = []
            for k in self._state["kernels"].values():
                m = dict(k)
                m["binding_count"] = bcount.get(k["id"], 0)
                out.append(m)
            return sorted(out, key=lambda k: k.get("created_at", 0))

    def get_kernel(self, kid: str) -> dict:
        with self._lock:
            k = self._state["kernels"].get(kid)
            if not k:
                raise KeyError(f"kernel not found: {kid}")
            m = dict(k)
            m["bindings"] = [dict(b) for b in self._state["bindings"]
                            if b["kernel_id"] == kid]
            m["probe_ids"] = sorted({b["probe_id"]
                                    for b in self._state["bindings"]
                                    if b["kernel_id"] == kid})
            return m

    def kernel_blob_path(self, kid: str) -> Path:
        return self.kernel_dir / f"{kid}.btf"

    @contextmanager
    def kernel_index(self, kid: str):
        """Open the kernel BTF as a compact index (closed on exit)."""
        path = self.kernel_blob_path(kid)
        if not path.exists():
            raise KeyError(f"kernel BTF blob missing for {kid}")
        src = FileSource(str(path))
        try:
            idx = BtfIndex(src, read_header(src))
            yield idx
        finally:
            src.close()

    def register_kernel(self, name: str, *, kernel_id: Optional[str] = None,
                        version: str = "", note: str = "",
                        data: Optional[bytes] = None,
                        spool_path: Optional[str] = None,
                        fixture_id: Optional[str] = None,
                        library_sample_id: Optional[str] = None) -> dict:
        if kernel_id is not None and not ID_RE.match(kernel_id):
            raise ValueError("kernel id must match [A-Za-z0-9_.-]{1,64}")
        kid = kernel_id or new_id("kern")
        with self._lock:
            if kid in self._state["kernels"]:
                raise ValueError(f"kernel id already exists: {kid}")

        # Obtain / validate the BTF outside the state lock.
        import shutil
        blob = self.kernel_blob_path(kid)
        source_label = "upload"
        if fixture_id:
            src_path = self.library.fixture_path(fixture_id)
            with open_validated_index(str(src_path)) as idx:
                kind_counts = idx.kind_counts()
                type_count = idx.type_count
            size = src_path.stat().st_size
            sha = sha256_file(str(src_path))
            shutil.copyfile(src_path, blob)
            source_label = "fixture:" + fixture_id
        elif library_sample_id:
            src_path = self.library.sample_blob_path(library_sample_id)
            with open_validated_index(str(src_path)) as idx:
                kind_counts = idx.kind_counts()
                type_count = idx.type_count
            size = src_path.stat().st_size
            sha = sha256_file(str(src_path))
            shutil.copyfile(src_path, blob)
            source_label = "library:" + library_sample_id
        elif spool_path:
            with open_validated_index(spool_path) as idx:
                kind_counts = idx.kind_counts()
                type_count = idx.type_count
            size = os.path.getsize(spool_path)
            sha = sha256_file(spool_path)
            os.replace(spool_path, blob)
            source_label = "upload-spool"
        elif data is not None:
            src = BytesSource(data)
            try:
                idx, _w = validate_source(src)
                kind_counts = idx.kind_counts()
                type_count = idx.type_count
            finally:
                src.close()
            size = len(data)
            sha = sha256_bytes(data)
            with open(blob, "wb") as f:
                f.write(data)
        else:
            raise ValueError(
                "one of data/spool_path/fixture_id/library_sample_id required")

        meta = {
            "id": kid, "name": name or kid, "version": version, "note": note,
            "file": f"{kid}.btf", "size": size, "sha256": sha,
            "type_count": type_count, "kind_counts": kind_counts,
            "created_at": time.time(), "source": source_label,
        }
        with self._lock:
            # Re-check under lock: another request may have taken the id.
            if kid in self._state["kernels"]:
                try:
                    blob.unlink()
                except OSError:
                    pass
                raise ValueError(f"kernel id already exists: {kid}")
            self._state["kernels"][kid] = meta
            self._persist_locked()
        return dict(meta)

    def delete_kernel(self, kid: str) -> dict:
        with self._lock:
            if kid not in self._state["kernels"]:
                raise KeyError(f"kernel not found: {kid}")
            blockers = [b for b in self._state["bindings"]
                        if b["kernel_id"] == kid]
            if blockers:
                probes = sorted({b["probe_id"] for b in blockers})
                raise BoundError(
                    f"kernel {kid} is bound to {len(probes)} probe(s); "
                    f"unbind before deletion",
                    resource="kernel", resource_id=kid,
                    blockers=[{"probe_id": p} for p in probes])
            del self._state["kernels"][kid]
            self._persist_locked()
        try:
            p = self.kernel_blob_path(kid)
            if p.exists():
                p.unlink()
        except OSError:
            pass
        return {"deleted": kid}

    # -- probes --------------------------------------------------------------

    def list_probes(self) -> list[dict]:
        with self._lock:
            out = []
            for p in self._state["probes"].values():
                m = dict(p)
                m["kernel_ids"] = sorted(
                    b["kernel_id"] for b in self._state["bindings"]
                    if b["probe_id"] == p["id"])
                out.append(m)
            return sorted(out, key=lambda p: p.get("created_at", 0))

    def get_probe(self, pid: str) -> dict:
        with self._lock:
            p = self._state["probes"].get(pid)
            if not p:
                raise KeyError(f"probe not found: {pid}")
            m = dict(p)
            m["kernel_ids"] = sorted(
                b["kernel_id"] for b in self._state["bindings"]
                if b["probe_id"] == pid)
            m["bindings"] = [dict(b) for b in self._state["bindings"]
                             if b["probe_id"] == pid]
            return m

    def create_probe(self, name: str, accesses: list[dict],
                     description: str = "",
                     kernel_ids: Optional[list[str]] = None
                     ) -> tuple[dict, Optional[dict]]:
        acc = normalize_accesses(accesses)
        pid = new_id("prb")
        # Validate the whole binding order atomically before persisting.
        bind_info = None
        if kernel_ids:
            bind_info = self._bind_atomic(pid, kernel_ids, acc, commit=False)
        meta = {
            "id": pid, "name": name or pid, "description": description,
            "accesses": acc, "created_at": time.time(),
        }
        with self._lock:
            self._state["probes"][pid] = meta
            if kernel_ids:
                for kid in dict.fromkeys(kernel_ids):
                    if kid in self._state["kernels"] and not any(
                            b["probe_id"] == pid and b["kernel_id"] == kid
                            for b in self._state["bindings"]):
                        self._state["bindings"].append(
                            {"probe_id": pid, "kernel_id": kid,
                             "created_at": time.time()})
            self._persist_locked()
        return self.get_probe(pid), bind_info

    def delete_probe(self, pid: str) -> dict:
        with self._lock:
            if pid not in self._state["probes"]:
                raise KeyError(f"probe not found: {pid}")
            blockers = [b for b in self._state["bindings"]
                        if b["probe_id"] == pid]
            if blockers:
                kids = sorted({b["kernel_id"] for b in blockers})
                raise BoundError(
                    f"probe {pid} is bound to kernel(s) {kids}; unbind "
                    f"before deletion (bound probes cannot be deleted)",
                    resource="probe", resource_id=pid,
                    blockers=[{"kernel_id": k} for k in kids])
            del self._state["probes"][pid]
            self._persist_locked()
        return {"deleted": pid}

    def _resolve_accesses(self, kid: str, accesses: list[dict]) -> list[ResolvedPath]:
        with self.kernel_index(kid) as idx:
            try:
                return resolve_order(idx, accesses)
            except OrderRejected as e:
                for d in e.errors:
                    d["kernel_id"] = kid
                raise BindingRejected(e.errors)

    def _bind_atomic(self, pid: str, kernel_ids: list[str],
                     accesses: list[dict], *, commit: bool) -> dict:
        if not kernel_ids:
            raise ValueError("kernel_ids must not be empty")
        unique = list(dict.fromkeys(kernel_ids))
        with self._lock:
            missing = [k for k in unique if k not in self._state["kernels"]]
        if missing:
            raise KeyError(f"kernel(s) not found: {missing}")
        # Resolve against every kernel first; any failure rejects the whole
        # multi-kernel order without touching bindings.
        resolutions: dict[str, list[dict]] = {}
        for kid in unique:
            rps = self._resolve_accesses(kid, accesses)
            resolutions[kid] = [rp.to_dict() for rp in rps]
        if commit:
            with self._lock:
                if pid not in self._state["probes"]:
                    raise KeyError(f"probe not found: {pid}")
                added = []
                for kid in unique:
                    exists = any(b["probe_id"] == pid and b["kernel_id"] == kid
                                 for b in self._state["bindings"])
                    if not exists:
                        self._state["bindings"].append(
                            {"probe_id": pid, "kernel_id": kid,
                             "created_at": time.time()})
                        added.append(kid)
                self._persist_locked()
            return {"probe_id": pid, "kernel_ids": unique, "added": added,
                    "resolutions": resolutions}
        return {"probe_id": pid, "kernel_ids": unique, "added": unique,
                "resolutions": resolutions}

    def bind_probe(self, pid: str, kernel_ids: list[str]) -> dict:
        probe = self.get_probe(pid)  # existence check
        return self._bind_atomic(pid, kernel_ids, probe["accesses"], commit=True)

    def unbind_probe(self, pid: str, kid: str) -> dict:
        with self._lock:
            before = len(self._state["bindings"])
            self._state["bindings"] = [
                b for b in self._state["bindings"]
                if not (b["probe_id"] == pid and b["kernel_id"] == kid)]
            removed = before - len(self._state["bindings"])
            if removed:
                self._persist_locked()
        return {"probe_id": pid, "kernel_id": kid, "unbound": bool(removed)}

    def resolve_probe(self, pid: str, kid: str) -> dict:
        probe = self.get_probe(pid)
        rps = self._resolve_accesses(kid, probe["accesses"])
        return {"probe_id": pid, "kernel_id": kid,
                "resolutions": [rp.to_dict() for rp in rps]}

    def resolve_arbitrary(self, kid: str, accesses: list[dict]) -> dict:
        acc = normalize_accesses(accesses)
        rps = self._resolve_accesses(kid, acc)
        return {"kernel_id": kid, "resolutions": [rp.to_dict() for rp in rps]}

    # -- export --------------------------------------------------------------

    def export_kernel(self, kid: str,
                      probe_ids: Optional[list[str]] = None
                      ) -> tuple[bytes, dict, dict]:
        kernel = self.get_kernel(kid)
        with self._lock:
            bindings = [b for b in self._state["bindings"]
                        if b["kernel_id"] == kid]
        if probe_ids is not None:
            pset = set(probe_ids)
            bindings = [b for b in bindings if b["probe_id"] in pset]
        if not bindings:
            raise BoundError(
                f"kernel {kid} has no bound probes; nothing to export",
                resource="kernel", resource_id=kid, blockers=[])
        pids = list(dict.fromkeys(b["probe_id"] for b in bindings))
        specs: list[dict] = []
        paths: list[ResolvedPath] = []
        with self.kernel_index(kid) as idx:
            for pid in pids:
                probe = self.get_probe(pid)
                for acc in probe["accesses"]:
                    specs.append({"root": acc.get("root") or None,
                                  "path": acc["path"]})
            # Resolve all accesses in one order (atomic per kernel).
            try:
                paths = resolve_order(idx, specs)
            except OrderRejected as e:
                for d in e.errors:
                    d["kernel_id"] = kid
                raise BindingRejected(e.errors)
            data, manifest, consistency = export_bundle(
                idx, paths, specs, kernel_id=kid, probe_ids=pids)
        return data, manifest.to_dict(), consistency
