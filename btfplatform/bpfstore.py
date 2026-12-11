"""Persistent registry for eBPF ``.bpf.o`` objects and multi-kernel bindings.

Mirrors the BTF platform's store design:

* object blobs are streamed to ``<data>/bpf/objects`` and never mutated after
  adoption; small JSON metadata lives atomically in ``bpf/state.json``;
* binding an object to kernels is an *atomic* order: every CO-RE relocation is
  resolved against every target kernel before any binding is committed, so a
  missing field without an existence guard, an ambiguous/oob field or a
  16-bit-offset overflow rejects the whole batch and leaves state unchanged;
* a bound (in-use) object cannot be deleted;
* export rebuilds the object per kernel (patched instructions, minimal merged
  ``.BTF``, cleared ``core_relos``) with every other section byte-identical.

Long-running parse/export work happens outside the metadata lock so a slow
download never blocks registry changes.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from .btf import BtfError, BytesSource, FileSource, read_header, BtfIndex
from .bpfobj import (
    BpfObjectError, KernelResolution, export_object, parse_bpf_object,
)
from .elf import ElfError, ElfObject, open_elf
from .store import BoundError, ID_RE, new_id
from .validator import sha256_bytes, sha256_file


class BpfBindingRejected(Exception):
    """Atomic multi-kernel BPF binding order rejected (HTTP 422)."""

    def __init__(self, errors: list[dict]):
        self.errors = errors
        super().__init__(f"bpf binding order rejected with {len(errors)} error(s)")

    def to_dict(self) -> dict:
        return {"code": "bpf_order_rejected", "rejected": True,
                "error_count": len(self.errors), "errors": self.errors}


class BpfObjectStore:
    def __init__(self, data_dir: str | os.PathLike,
                 platform_store: "PlatformStore"):  # noqa: F821
        self.data_dir = Path(data_dir)
        self.dir = self.data_dir / "bpf"
        self.obj_dir = self.dir / "objects"
        self.tmp_dir = self.data_dir / "tmp"
        self.state_path = self.dir / "state.json"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.obj_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.platform = platform_store
        self._lock = threading.RLock()
        self._state: dict = {"version": 1, "objects": {}, "bindings": []}
        if self.state_path.exists():
            try:
                self._state = json.loads(self.state_path.read_text("utf-8"))
            except (json.JSONDecodeError, OSError):
                pass
        self._state.setdefault("objects", {})
        self._state.setdefault("bindings", [])

    # -- persistence --------------------------------------------------------

    def _persist_locked(self) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.state_path)

    def blob_path(self, oid: str) -> Path:
        return self.obj_dir / f"{oid}.bpf.o"

    def stats(self) -> dict:
        with self._lock:
            return {
                "bpf_objects": len(self._state["objects"]),
                "bpf_bindings": len(self._state["bindings"]),
            }

    # -- parsing helper -----------------------------------------------------

    def _parse_blob(self, path: str) -> dict:
        """Hard-validate a .bpf.o and return a compact metadata summary."""
        with open_elf(path) as elf:
            parsed = parse_bpf_object(elf)
            return {
                "core_relo_count": len(parsed.core_relos),
                "exec_sections": [s.name for s in parsed.elf.exec_sections()],
                "sections": [s.name for s in parsed.elf.sections if s],
                "relocations": [
                    {"section": r.section_name, "insn_off": r.insn_off,
                     "kind": r.kind,
                     "path": parsed.fields[id(r)].display}
                    for r in parsed.core_relos],
            }

    # -- registration -------------------------------------------------------

    def register_object(self, name: str, *, object_id: Optional[str] = None,
                        description: str = "",
                        data: Optional[bytes] = None,
                        spool_path: Optional[str] = None) -> dict:
        if object_id is not None and not ID_RE.match(object_id):
            raise ValueError("object id must match [A-Za-z0-9_.-]{1,64}")
        oid = object_id or new_id("bpf")
        with self._lock:
            if oid in self._state["objects"]:
                raise ValueError(f"bpf object id already exists: {oid}")
        blob = self.blob_path(oid)
        if spool_path:
            # Validate before promoting the spool.
            summary = self._parse_blob(spool_path)
            size = os.path.getsize(spool_path)
            sha = sha256_file(spool_path)
            os.replace(spool_path, blob)
            source = "upload-spool"
        elif data is not None:
            tmp = self.tmp_dir / f"{uuid.uuid4().hex}.part"
            with open(tmp, "wb") as f:
                f.write(data)
            try:
                summary = self._parse_blob(str(tmp))
            except Exception:
                tmp.unlink(missing_ok=True)
                raise
            size = len(data)
            sha = sha256_bytes(data)
            os.replace(tmp, blob)
            source = "upload"
        else:
            raise ValueError("one of data/spool_path required")

        meta = {
            "id": oid, "name": name or oid, "description": description,
            "file": f"{oid}.bpf.o", "size": size, "sha256": sha,
            "created_at": time.time(), "source": source, **summary,
        }
        with self._lock:
            if oid in self._state["objects"]:
                blob.unlink(missing_ok=True)
                raise ValueError(f"bpf object id already exists: {oid}")
            self._state["objects"][oid] = meta
            self._persist_locked()
        return dict(meta)

    def list_objects(self) -> list[dict]:
        with self._lock:
            bcount: dict[str, int] = {}
            for b in self._state["bindings"]:
                bcount[b["object_id"]] = bcount.get(b["object_id"], 0) + 1
            out = []
            for o in self._state["objects"].values():
                m = dict(o)
                m["binding_count"] = bcount.get(o["id"], 0)
                m["kernel_ids"] = sorted({
                    b["kernel_id"] for b in self._state["bindings"]
                    if b["object_id"] == o["id"]})
                out.append(m)
            return sorted(out, key=lambda o: o.get("created_at", 0))

    def get_object(self, oid: str) -> dict:
        with self._lock:
            o = self._state["objects"].get(oid)
            if not o:
                raise KeyError(f"bpf object not found: {oid}")
            m = dict(o)
            m["bindings"] = [dict(b) for b in self._state["bindings"]
                             if b["object_id"] == oid]
            m["kernel_ids"] = sorted({b["kernel_id"]
                                      for b in m["bindings"]})
            return m

    def delete_object(self, oid: str) -> dict:
        with self._lock:
            if oid not in self._state["objects"]:
                raise KeyError(f"bpf object not found: {oid}")
            blockers = [b for b in self._state["bindings"]
                        if b["object_id"] == oid]
            if blockers:
                kids = sorted({b["kernel_id"] for b in blockers})
                raise BoundError(
                    f"bpf object {oid} is in use by kernel(s) {kids}; unbind "
                    f"before deletion (bound objects cannot be deleted)",
                    resource="bpf_object", resource_id=oid,
                    blockers=[{"kernel_id": k} for k in kids])
            del self._state["objects"][oid]
            self._persist_locked()
        self.blob_path(oid).unlink(missing_ok=True)
        return {"deleted": oid}

    # -- binding ------------------------------------------------------------

    def _kernel_index(self, kid: str):
        path = self.platform.kernel_blob_path(kid)
        if not path.exists():
            raise KeyError(f"kernel BTF blob missing for {kid}")
        src = FileSource(str(path))
        try:
            return src, BtfIndex(src, read_header(src))
        except Exception:
            src.close()
            raise

    def bind_object(self, oid: str, kernel_ids: list[str],
                    *, commit: bool = True) -> dict:
        """Atomically bind an object to one or more kernels.

        Every CO-RE relocation is resolved against every kernel first; any
        hard failure rejects the entire order without touching bindings.
        """
        if not kernel_ids:
            raise ValueError("kernel_ids must not be empty")
        unique = list(dict.fromkeys(kernel_ids))
        with self._lock:
            if oid not in self._state["objects"]:
                raise KeyError(f"bpf object not found: {oid}")
            missing = [k for k in unique
                       if k not in self.platform._state["kernels"]]
        if missing:
            raise KeyError(f"kernel(s) not found: {missing}")

        blob = self.blob_path(oid)
        errors: list[dict] = []
        per_kernel: dict[str, list[dict]] = {}
        with open_elf(str(blob)) as elf:
            parsed = parse_bpf_object(elf)
            for kid in unique:
                ksrc = None
                try:
                    ksrc, kidx = self._kernel_index(kid)
                    try:
                        resolutions = self._resolve(parsed, kidx, kid)
                    except BpfObjectError as e:
                        errors.append({
                            "kernel_id": kid, "code": e.code,
                            "message": e.message, "offset": e.offset,
                            "details": e.details})
                        continue
                    per_kernel[kid] = [self._resolution_dict(r)
                                       for r in resolutions]
                finally:
                    if ksrc is not None:
                        ksrc.close()
        if errors:
            raise BpfBindingRejected(errors)

        added: list[str] = []
        if commit:
            with self._lock:
                if oid not in self._state["objects"]:
                    raise KeyError(f"bpf object not found: {oid}")
                for kid in unique:
                    exists = any(
                        b["object_id"] == oid and b["kernel_id"] == kid
                        for b in self._state["bindings"])
                    if not exists:
                        self._state["bindings"].append(
                            {"object_id": oid, "kernel_id": kid,
                             "created_at": time.time()})
                        added.append(kid)
                self._persist_locked()
        else:
            added = list(unique)
        return {"object_id": oid, "kernel_ids": unique, "added": added,
                "resolutions": per_kernel}

    def _resolve(self, parsed, kidx, kid: str) -> list[KernelResolution]:
        from .bpfobj import resolve_against_kernel
        return resolve_against_kernel(parsed, kidx, kid)

    @staticmethod
    def _resolution_dict(r: KernelResolution) -> dict:
        return {
            "section": r.section, "insn_off": r.insn_off, "kind": r.kind,
            "path": r.path, "status": r.status, "value": r.value,
            "byte_offset": r.byte_offset, "byte_width": r.byte_width,
            "exists": r.exists, "poisoned_insn_offsets": r.poisoned,
        }

    def unbind_object(self, oid: str, kid: str) -> dict:
        with self._lock:
            before = len(self._state["bindings"])
            self._state["bindings"] = [
                b for b in self._state["bindings"]
                if not (b["object_id"] == oid and b["kernel_id"] == kid)]
            removed = before - len(self._state["bindings"])
            if removed:
                self._persist_locked()
        return {"object_id": oid, "kernel_id": kid, "unbound": bool(removed)}

    def resolution_for(self, oid: str, kid: str) -> dict:
        if not self.get_object(oid):
            raise KeyError(f"bpf object not found: {oid}")
        blob = self.blob_path(oid)
        with open_elf(str(blob)) as elf:
            parsed = parse_bpf_object(elf)
            ksrc, kidx = self._kernel_index(kid)
            try:
                resolutions = self._resolve(parsed, kidx, kid)
            finally:
                ksrc.close()
            return {"object_id": oid, "kernel_id": kid,
                    "resolutions": [self._resolution_dict(r)
                                    for r in resolutions]}

    # -- export -------------------------------------------------------------

    def export_object(self, oid: str, kid: str) -> tuple[bytes, dict]:
        # Confirm the binding exists.
        with self._lock:
            bound = any(b["object_id"] == oid and b["kernel_id"] == kid
                        for b in self._state["bindings"])
        if not bound:
            raise BoundError(
                f"bpf object {oid} is not bound to kernel {kid}; bind before "
                f"export",
                resource="bpf_object", resource_id=oid,
                blockers=[{"kernel_id": kid}])
        blob = self.blob_path(oid)
        original = blob.read_bytes()
        with open_elf(str(blob)) as elf:
            parsed = parse_bpf_object(elf)
            ksrc, kidx = self._kernel_index(kid)
            try:
                resolutions = self._resolve(parsed, kidx, kid)
                data, report = export_object(
                    original, parsed, kidx, resolutions, kernel_id=kid)
            finally:
                ksrc.close()
        report["object_id"] = oid
        report["kernel_id"] = kid
        report["sha256"] = sha256_bytes(data)
        return data, report
