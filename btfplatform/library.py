"""Persisted sample library with the strict 7-kind admission gate.

The *fixture catalog* shipped under ``samples/`` (including all defective
corpora) is read-only reference data exposed via ``/fixtures``.  The *library*
(``<data_dir>/library``) holds samples that were uploaded or explicitly
adopted from the catalog.  Every library entry must pass full BTF verification
and contain only INT/PTR/STRUCT/UNION/FWD/TYPEDEF/CONST kinds; PTR cycles are
allowed by the validator's cycle rule.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from .btf import BtfError, BtfIndex
from .validator import (
    library_admission, open_validated_index, sha256_bytes, sha256_file,
    validate_bytes, verify_bytes,
)


class AdmissionError(Exception):
    def __init__(self, error: dict, status: int = 422):
        self.error = error
        self.status = status
        super().__init__(error.get("message", "sample admission rejected"))


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class SampleLibrary:
    def __init__(self, data_dir: str | os.PathLike,
                 fixtures_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.dir = self.data_dir / "library"
        self.blob_dir = self.dir / "blobs"
        self.tmp_dir = self.data_dir / "tmp"
        self.fixtures_dir = Path(fixtures_dir)
        self.index_path = self.dir / "index.json"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._index: dict = {"version": 1, "samples": {}}
        if self.index_path.exists():
            try:
                self._index = json.loads(self.index_path.read_text("utf-8"))
            except (json.JSONDecodeError, OSError):
                # Keep a corrupt index from blocking startup; blobs stay on disk.
                self._index = {"version": 1, "samples": {}}
        self._manifest: Optional[dict] = None

    # -- fixtures (shipped, read-only catalog) -----------------------------

    def fixtures_manifest(self) -> dict:
        if self._manifest is None:
            mp = self.fixtures_dir / "manifest.json"
            if mp.exists():
                self._manifest = json.loads(mp.read_text("utf-8"))
            else:
                self._manifest = {"fixtures": []}
        return self._manifest

    def list_fixtures(self) -> list[dict]:
        return self.fixtures_manifest().get("fixtures", [])

    def get_fixture(self, fid: str) -> dict:
        for e in self.list_fixtures():
            if e["id"] == fid:
                return e
        raise KeyError(f"fixture not found: {fid}")

    def fixture_path(self, fid: str) -> Path:
        entry = self.get_fixture(fid)
        p = self.fixtures_dir / entry["file"]
        if not p.is_file():
            raise FileNotFoundError(p)
        return p

    # -- library index ------------------------------------------------------

    def list_samples(self) -> list[dict]:
        with self._lock:
            return sorted(self._index["samples"].values(),
                          key=lambda s: s.get("created_at", 0))

    def get_sample(self, sid: str) -> dict:
        with self._lock:
            s = self._index["samples"].get(sid)
            if not s:
                raise KeyError(f"library sample not found: {sid}")
            return dict(s)

    def sample_blob_path(self, sid: str) -> Path:
        meta = self.get_sample(sid)
        return self.blob_dir / meta["file"]

    def _persist(self) -> None:
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._index, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.index_path)

    def _admit_index(self, idx: BtfIndex, *, name: str, category: str,
                     description: str, source: str,
                     fixture_id: Optional[str], size: int,
                     sha: str) -> dict:
        gate = library_admission(idx)
        if not gate["allowed"]:
            v = gate["violations"][0]
            raise AdmissionError({
                "code": "library_kind_not_allowed",
                "message": "sample rejected by library kind allow-list "
                           "(INT/PTR/STRUCT/UNION/FWD/TYPEDEF/CONST only; "
                           "PTR cycles allowed)",
                "offset": v.get("offset"),
                "violations": gate["violations"],
            })
        sid = f"adopt_{fixture_id}" if fixture_id else _new_id("up")
        with self._lock:
            if sid in self._index["samples"]:
                return dict(self._index["samples"][sid])
            fname = f"{sid}.btf"
            meta = {
                "id": sid,
                "name": name,
                "category": category or ("fixture" if fixture_id else "upload"),
                "description": description or "",
                "source": source,
                "fixture_id": fixture_id,
                "file": fname,
                "size": size,
                "sha256": sha,
                "type_count": idx.type_count,
                "kind_counts": idx.kind_counts(),
                "created_at": time.time(),
            }
            self._index["samples"][sid] = meta
            self._persist()
            return dict(meta)

    def add_bytes(self, name: str, data: bytes, *, category: str = "",
                  description: str = "", source: str = "upload") -> dict:
        try:
            idx = validate_bytes(data)
        except BtfError as e:
            raise AdmissionError(e.to_dict()) from e
        meta = self._admit_index(
            idx, name=name or "upload-sample", category=category,
            description=description, source=source, fixture_id=None,
            size=len(data), sha=sha256_bytes(data))
        blob = self.blob_dir / meta["file"]
        with open(blob, "wb") as f:
            f.write(data)
        return meta

    def add_spooled_file(self, name: str, spool_path: str, *,
                         category: str = "", description: str = "",
                         source: str = "upload") -> dict:
        """Admit a file already streamed to disk (memory-frugal path)."""
        size = os.path.getsize(spool_path)
        sha = sha256_file(spool_path)
        try:
            with open_validated_index(spool_path) as idx:
                meta = self._admit_index(
                    idx, name=name or "upload-sample", category=category,
                    description=description, source=source, fixture_id=None,
                    size=size, sha=sha)
        except BtfError as e:
            # Remove the rejected spool so tmp does not accumulate bad packets.
            try:
                os.unlink(spool_path)
            except OSError:
                pass
            raise AdmissionError(e.to_dict()) from e
        blob = self.blob_dir / meta["file"]
        os.replace(spool_path, blob)
        return meta

    def adopt_fixture(self, fixture_id: str) -> dict:
        entry = self.get_fixture(fixture_id)
        src = self.fixture_path(fixture_id)
        try:
            with open_validated_index(str(src)) as idx:
                meta = self._admit_index(
                    idx, name=entry["id"],
                    category=entry.get("category", "fixture"),
                    description=entry.get("description", ""), source="fixture",
                    fixture_id=fixture_id, size=entry["size"],
                    sha=entry.get("sha256") or sha256_file(str(src)))
        except BtfError as e:
            raise AdmissionError({
                **e.to_dict(),
                "fixture_id": fixture_id,
                "message": f"fixture {fixture_id} is not admissible: "
                           + e.message,
            }) from e
        blob = self.blob_dir / meta["file"]
        if not blob.exists():
            shutil.copyfile(src, blob)
        return meta

    def delete_sample(self, sid: str) -> bool:
        with self._lock:
            meta = self._index["samples"].pop(sid, None)
            if not meta:
                return False
            self._persist()
            blob = self.blob_dir / meta["file"]
            try:
                if blob.exists():
                    blob.unlink()
            except OSError:
                pass
            return True

    def seed_allowed_fixtures(self) -> list[dict]:
        """Adopt the legal, whitelist-compatible catalog entries on first run."""
        seeded = []
        for e in self.list_fixtures():
            if e.get("library_allowed") and e["verdict"] == "valid":
                try:
                    seeded.append(self.adopt_fixture(e["id"]))
                except AdmissionError:
                    # A shipped legal fixture must pass; skip defensively.
                    pass
        return seeded

    def verify_fixture_bytes(self, fid: str) -> dict:
        return verify_path(str(self.fixture_path(fid)), compute_hash=False)

    # -- BPF .bpf.o fixture catalog (shipped under samples/bpf) ------------

    def bpf_fixtures_manifest(self) -> dict:
        mp = self.fixtures_dir / "bpf" / "manifest.json"
        if mp.exists():
            return json.loads(mp.read_text("utf-8"))
        return {"fixtures": []}

    def list_bpf_fixtures(self) -> list[dict]:
        return self.bpf_fixtures_manifest().get("fixtures", [])

    def get_bpf_fixture(self, fid: str) -> dict:
        for e in self.list_bpf_fixtures():
            if e["id"] == fid:
                return e
        raise KeyError(f"bpf fixture not found: {fid}")

    def bpf_fixture_path(self, fid: str) -> Path:
        entry = self.get_bpf_fixture(fid)
        p = self.fixtures_dir / "bpf" / entry["file"]
        if not p.is_file():
            raise FileNotFoundError(p)
        return p
