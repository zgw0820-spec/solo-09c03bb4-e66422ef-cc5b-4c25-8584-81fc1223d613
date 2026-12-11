"""Minimal merged BTF export for the probes bound to one kernel.

Given a kernel :class:`~btfplatform.btf.BtfIndex` and the resolved access paths
of every bound probe, :func:`build_merged_btf` produces the smallest legal BTF
that still reproduces every relocation:

* only types/members touched by the paths are retained;
* retained STRUCT/UNION records keep their original ``size`` and every kept
  member keeps its raw ``offset`` encoding (bitfields included), so offset
  resolution is bit-for-bit identical after re-import;
* member lists are pruned to the accessed members plus the anonymous ancestor
  members needed to reach them;
* a retained PTR whose named composite target was *not* traversed is rewritten
  to a deduplicated FWD carrying the target name and struct/union kind;
* unrelated types (and unreferenced members) are deleted;
* type ids are renumbered and the string table is rebuilt, with all section
  offsets canonical (header / types / strings, exact EOF).

:func:`check_relocation_consistency` re-parses the export and re-resolves the
same accesses to prove the relocations match.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from .btf import (
    BTF_HEADER_SIZE, BTF_MAGIC, BTF_VERSION, BtfError, BtfIndex, BytesSource,
    KIND_ARRAY, KIND_CONST, KIND_DECL_TAG, KIND_ENUM64, KIND_FWD, KIND_INT,
    KIND_PTR, KIND_STRUCT, KIND_UNION, KIND_TYPEDEF, KIND_VAR, KIND_VOLATILE,
    KIND_RESTRICT, TRANSPARENT_KINDS, make_info,
)
from .resolve import ResolvedPath, resolve_access, PathError
from .validator import verify_bytes


@dataclass
class ExportManifest:
    kernel_id: Optional[str]
    probe_ids: list[str]
    access_count: int
    original_type_count: int
    exported_type_count: int
    retained_type_ids: list[int]
    generated_fwds: list[dict]
    dropped_type_names: list[str]
    member_selections: dict[str, list[int]]
    size: int
    sha256: Optional[str] = None
    consistency: Optional[dict] = None

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        return d


class _StringTable:
    def __init__(self):
        self.buf = bytearray(b"\x00")
        self._off: dict[bytes, int] = {b"": 0}

    def intern(self, raw: bytes) -> int:
        if raw is None:
            raw = b""
        if b"\x00" in raw:
            raw = raw.split(b"\x00", 1)[0]
        off = self._off.get(raw)
        if off is not None:
            return off
        off = len(self.buf)
        self.buf += raw + b"\x00"
        self._off[raw] = off
        return off

    def bytes(self) -> bytes:
        return bytes(self.buf)


@dataclass
class _FwdPlan:
    key: tuple[str, int]
    name: str
    fwd_kind: int
    new_id: int = 0


def _target_named_composite(idx: BtfIndex, tid: int):
    """Follow transparent chains from a PTR target to a named composite/FWD.

    Returns ``(name, fwd_kind, base_id)`` or ``None`` when the ultimate target
    is scalar / void / unknown (caller should retain the closure instead).
    """
    if tid == 0 or not idx.has_id(tid):
        return None
    cur = tid
    seen: set[int] = set()
    while idx.has_id(cur):
        t = idx.type(cur)
        if t.kind in TRANSPARENT_KINDS and cur not in seen:
            seen.add(cur)
            cur = t.third
            continue
        if t.kind in (KIND_STRUCT, KIND_UNION):
            name = idx.string_bytes(t.name_off).decode("utf-8", "replace")
            return name, (1 if t.kind == KIND_UNION else 0), t.id
        if t.kind == KIND_FWD:
            name = idx.string_bytes(t.name_off).decode("utf-8", "replace")
            fk = t.third if t.third in (0, 1, 2) else 0
            return name, fk, t.id
        return None
    return None


def build_merged_btf(idx: BtfIndex, paths: list[ResolvedPath],
                     *, kernel_id: Optional[str] = None,
                     probe_ids: Optional[list[str]] = None,
                     compute_hash: bool = False) -> tuple[bytes, ExportManifest]:
    # -- union of touched types and selected members -----------------------
    retained: set[int] = set()
    selected: dict[int, set[int]] = {}
    for rp in paths:
        retained |= rp.touched_type_ids()
        for cid, midx in rp.retained_members().items():
            selected.setdefault(cid, set()).update(midx)

    # Expand closures for retained PTRs whose pointee is a scalar/chain we must
    # keep; named untraversed composites are handled by FWD rewrite below.
    fwd_plans: dict[tuple[str, int], _FwdPlan] = {}

    def schedule_fwd(name: str, fk: int) -> _FwdPlan:
        key = (name, fk)
        plan = fwd_plans.get(key)
        if plan is None:
            plan = _FwdPlan(key=key, name=name, fwd_kind=fk)
            fwd_plans[key] = plan
        return plan

    # Iterate because adding a scalar target may itself be a modifier chain.
    changed = True
    while changed:
        changed = False
        for tid in list(retained):
            if not idx.has_id(tid):
                continue
            t = idx.type(tid)
            if t.kind != KIND_PTR:
                continue
            target = t.third
            if target == 0:
                continue
            if target in retained:
                continue
            comp = _target_named_composite(idx, target)
            if comp is not None:
                name, fk, _base = comp
                schedule_fwd(name, fk)
            else:
                # Scalar / modifier-chain target: retain the whole chain.
                cur = target
                while cur and idx.has_id(cur) and cur not in retained:
                    retained.add(cur)
                    changed = True
                    ct = idx.type(cur)
                    if ct.kind in TRANSPARENT_KINDS:
                        cur = ct.third
                    else:
                        break

    real_ids = sorted(t for t in retained if idx.has_id(t))
    old_to_new: dict[int, int] = {old: i + 1 for i, old in enumerate(real_ids)}
    fwd_start_id = len(real_ids) + 1
    for k, plan in enumerate(sorted(fwd_plans.values(), key=lambda p: (p.name, p.fwd_kind))):
        plan.new_id = fwd_start_id + k
    fwd_by_key = {p.key: p for p in fwd_plans.values()}

    strtab = _StringTable()
    out_records: list[bytes] = []
    dropped_names: list[str] = []

    def remap_ref(old_tid: int, source_t=None) -> int:
        if old_tid == 0:
            return 0
        if old_tid in old_to_new:
            return old_to_new[old_tid]
        # PTR target escape hatch: rewrite to a generated FWD.
        if source_t is not None and source_t.kind == KIND_PTR:
            comp = _target_named_composite(idx, old_tid)
            if comp is not None:
                name, fk, _base = comp
                return schedule_fwd(name, fk).new_id
        raise BtfError("export_remap_failed",
                       f"cannot remap type id {old_tid} while exporting "
                       f"type #{source_t.id if source_t else '?'}",
                       offset=source_t.start + 8 if source_t else None)

    # -- emit retained real types in ascending original id order -----------
    for old in real_ids:
        t = idx.type(old)
        type_name_raw = idx.string_bytes(t.name_off)
        new_name_off = strtab.intern(type_name_raw)

        if t.kind in (KIND_STRUCT, KIND_UNION):
            keep = sorted(selected.get(old, set()))
            if not keep:
                # A retained composite with no explicit member selection: keep
                # all members (defensive; normal paths always select).
                keep = list(range(t.vlen))
            payload = bytearray()
            orig_members = idx.members(t)
            for mi in keep:
                m = orig_members[mi]
                m_name = strtab.intern(idx.string_bytes(m.name_off))
                new_type = remap_ref(m.type_id)
                payload += struct.pack("<III", m_name, new_type, m.offset_raw)
            info = make_info(t.kind, vlen=len(keep), kflag=t.kflag)
            out_records.append(struct.pack("<III", new_name_off, info, t.third)
                               + bytes(payload))
            continue

        if t.kind == KIND_INT:
            payload = idx.src.read(t.payload, 4)
            out_records.append(struct.pack("<III", new_name_off, t.info, t.third)
                               + payload)
            continue

        if t.kind == KIND_ARRAY:
            elem, index_type, nelems = idx.array(t)
            payload = struct.pack("<III", remap_ref(elem), remap_ref(index_type),
                                  nelems)
            out_records.append(struct.pack("<III", new_name_off, t.info, t.third)
                               + payload)
            continue

        # Common word carries a type reference (PTR / typedef / modifiers /
        # func / var / tags / func_proto return).
        new_third = t.third
        if t.is_ref_kind() or t.kind == 13:
            new_third = remap_ref(t.third, t)
        rec = struct.pack("<III", new_name_off, t.info, new_third)
        # Copy any fixed payload verbatim (VAR linkage, DECL_TAG component).
        if t.kind in (KIND_VAR, KIND_DECL_TAG):
            rec += idx.src.read(t.payload, 4)
        out_records.append(rec)

    # -- emit generated FWD records ----------------------------------------
    for plan in sorted(fwd_plans.values(), key=lambda p: (p.name, p.fwd_kind)):
        no = strtab.intern(plan.name.encode("utf-8"))
        out_records.append(struct.pack("<III", no,
                                       make_info(KIND_FWD), plan.fwd_kind))

    type_sec = b"".join(out_records)
    str_sec = strtab.bytes()
    header = struct.pack("<HBBIIIII", BTF_MAGIC, BTF_VERSION, 0,
                         BTF_HEADER_SIZE, 0, len(type_sec),
                         len(type_sec), len(str_sec))
    data = header + type_sec + str_sec

    # -- bookkeeping: names that disappeared ------------------------------
    kept_name_offsets = {t.name_off for old in real_ids for t in [idx.type(old)]}
    all_type_ids = range(1, idx.type_count + 1)
    kept_set = set(real_ids)
    for tid in all_type_ids:
        if tid not in kept_set:
            t = idx.type(tid)
            nm = idx.name(t.name_off)
            if nm and t.kind in (KIND_STRUCT, KIND_UNION, KIND_INT,
                                 KIND_TYPEDEF, KIND_FWD):
                dropped_names.append(f"{nm}#{tid}:{t.kind_name}")
    dropped_names.sort()

    import hashlib
    manifest = ExportManifest(
        kernel_id=kernel_id,
        probe_ids=probe_ids or [],
        access_count=len(paths),
        original_type_count=idx.type_count,
        exported_type_count=len(out_records),
        retained_type_ids=real_ids,
        generated_fwds=[{"name": p.name, "fwd_kind": p.fwd_kind,
                        "new_type_id": p.new_id}
                       for p in sorted(fwd_plans.values(),
                                       key=lambda p: p.new_id)],
        dropped_type_names=dropped_names[:500],
        member_selections={str(cid): sorted(ids)
                           for cid, ids in sorted(selected.items())},
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest() if compute_hash else None)
    return data, manifest


def check_relocation_consistency(exported: bytes,
                                 specs: list[dict],
                                 ptr_size_bytes: int = 8) -> dict:
    """Validate the export and re-resolve ``specs`` against it.

    Each spec may carry ``_original`` (a :meth:`ResolvedPath.to_dict` result)
    to enable field-by-field relocation comparison.  Returns a per-access match
    report; raises :class:`BtfError` if the export itself is illegal.
    """
    verdict = verify_bytes(exported)
    if not verdict["valid"]:
        raise BtfError(
            "export_invalid",
            "exported BTF failed re-validation: "
            + verdict["error"]["message"],
            offset=verdict["error"].get("offset"),
            details=verdict["error"])

    src = BytesSource(exported)
    try:
        from .btf import read_header
        eidx = BtfIndex(src, read_header(src))

        comparisons = []
        all_match = True
        for spec in specs:
            rec = {"root": spec.get("root"), "path": spec.get("path"),
                   "match": False, "differences": []}
            try:
                rp_new = resolve_access(eidx, spec.get("root"),
                                        spec.get("path", ""),
                                        ptr_size_bytes=ptr_size_bytes)
            except PathError as e:
                rec["error"] = e.to_dict()
                all_match = False
                comparisons.append(rec)
                continue
            orig = spec.get("_original")
            new_t = rp_new.terminal
            if orig is not None:
                ot = orig["terminal"]
                pairs = [
                    ("kind", ot.get("kind"), new_t.get("kind")),
                    ("bit_width", ot.get("bit_width"), new_t.get("bit_width")),
                    ("alignment_bytes", ot.get("alignment_bytes"),
                     new_t.get("alignment_bytes")),
                    ("scope_offset_bits", ot.get("scope_offset_bits"),
                     new_t.get("scope_offset_bits")),
                    ("offset_bits_in_container", ot.get("offset_bits"),
                     new_t.get("offset_bits")),
                    ("is_bitfield", ot.get("is_bitfield"),
                     new_t.get("is_bitfield")),
                    ("bitfield_width", ot.get("bitfield_width"),
                     new_t.get("bitfield_width")),
                ]
                for label, ov, nv in pairs:
                    if ov != nv:
                        rec["differences"].append(
                            {"field": label, "original": ov, "exported": nv})
                # Compare the relocation-relevant hop chain.  Positional member
                # indices intentionally change when member lists are pruned;
                # name + raw offset encoding are the stable relocation data.
                oh = [{"segment": h["segment"],
                       "container": h["container_name"],
                       "member": h["member_name"],
                       "offset_bits": h["offset_bits_in_container"],
                       "offset_raw": h["offset_raw"]}
                      for h in orig.get("hops", [])]
                nh = [{"segment": h["segment"],
                       "container": h["container_name"],
                       "member": h["member_name"],
                       "offset_bits": h["offset_bits_in_container"],
                       "offset_raw": h["offset_raw"]}
                      for h in rp_new.hops]
                if oh != nh:
                    rec["differences"].append(
                        {"field": "hop_chain", "original": oh, "exported": nh})
            rec["exported_terminal"] = rp_new.to_dict()["terminal"]
            rec["match"] = not rec["differences"]
            all_match = all_match and rec["match"]
            comparisons.append(rec)
    finally:
        src.close()

    return {
        "export_valid": True,
        "export_summary": verdict["summary"],
        "all_relocations_consistent": all_match,
        "comparisons": comparisons,
    }


def export_bundle(idx: BtfIndex, paths: list[ResolvedPath],
                  specs: list[dict], **kw) -> tuple[bytes, ExportManifest, dict]:
    """Build export and immediately run re-validation + relocation comparison."""
    data, manifest = build_merged_btf(idx, paths, compute_hash=True, **kw)
    compare_specs = []
    for rp, spec in zip(paths, specs):
        cs = dict(spec)
        cs["_original"] = rp.to_dict()
        compare_specs.append(cs)
    consistency = check_relocation_consistency(data, compare_specs)
    manifest.consistency = {
        "export_valid": consistency["export_valid"],
        "all_relocations_consistent": consistency["all_relocations_consistent"],
        "comparison_count": len(consistency["comparisons"]),
        "mismatches": [c for c in consistency["comparisons"] if not c["match"]],
    }
    return data, manifest, consistency
