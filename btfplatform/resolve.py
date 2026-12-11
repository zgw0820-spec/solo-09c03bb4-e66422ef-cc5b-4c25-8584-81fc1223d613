"""Root-composite field-path resolution for eBPF probe declarations.

Path grammar (whitespace tolerant)::

    path      := root_name (separator member_name)*
    separator := '.' | '->'

Either the root is embedded in ``path`` (``task_struct.mm->pgd``) or supplied
separately (``root="task_struct"``, ``path=".pid"`` / ``"mm->pgd"``).

Semantics
---------
* The root must resolve to exactly one STRUCT/UNION by name; duplicates are
  "ambiguous" and reject the whole order.
* ``.name`` selects a member of the current composite.  Anonymous
  STRUCT/UNION members (``name_off == 0``) are penetrated transparently while
  their bit offsets are accumulated.
* ``->name`` requires the preceding member (after penetrating
  TYPEDEF/CONST/VOLATILE/RESTRICT) to be a PTR; the pointer target is
  penetrated through modifiers/typedefs to a composite and a new offset scope
  begins (a dereference is not an embedding).
* The terminal must resolve (through modifiers) to INT or PTR; its declared
  bit width and byte alignment are reported, together with exact bit/byte
  offsets and BTF file offsets for look-up.

Every failure is a :class:`PathError` carrying a BTF byte ``offset`` (when a
type/member record is locatable) and a ``path_offset`` character position.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .btf import (
    BtfIndex, COMPOSITE_KINDS, DEFAULT_PTR_SIZE_BYTES, KIND_INT, KIND_PTR,
    KIND_UNKN, TRANSPARENT_KINDS, TypeRec, MemberRec, member_bit_offset,
    member_bitfield_size,
)


class PathError(Exception):
    def __init__(self, code: str, message: str, *, offset: Optional[int] = None,
                 path_offset: Optional[int] = None, details: Optional[dict] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset
        self.path_offset = path_offset
        self.details = details or {}

    def to_dict(self) -> dict:
        d = {"code": self.code, "message": self.message,
             "offset": self.offset, "path_offset": self.path_offset}
        d.update(self.details)
        return d


class OrderRejected(Exception):
    def __init__(self, errors: list[dict]):
        self.errors = errors
        super().__init__(f"order rejected with {len(errors)} error(s)")

    def to_dict(self) -> dict:
        return {"rejected": True, "error_count": len(self.errors),
                "errors": self.errors}


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------


@dataclass
class Segment:
    sep: Optional[str]   # separator before this segment: '.', '->', or None(root)
    name: str
    char_index: int      # position in the path string


def tokenize_full(path: str) -> list[Segment]:
    """Tokenize a full ``root.a->b`` path.  First token is the root."""
    if not isinstance(path, str) or not path.strip():
        raise PathError("path_empty", "path must be a non-empty string",
                        path_offset=0)
    s = path.strip()
    segs: list[Segment] = []
    i, n = 0, len(s)
    pending_sep: Optional[str] = None  # separator before the next name
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        while i < n and s[i] != "." and not (
                s[i] == "-" and i + 1 < n and s[i + 1] == ">"):
            i += 1
        name = s[start:i].strip()
        if not name:
            raise PathError("path_syntax",
                            f"empty member name near character {start}",
                            path_offset=start)
        if any(ch.isspace() for ch in name):
            raise PathError("path_syntax",
                            f"member name {name!r} contains whitespace",
                            path_offset=start)
        segs.append(Segment(pending_sep, name, start))
        pending_sep = None
        if i < n:
            if s.startswith("->", i):
                pending_sep = "->"
                i += 2
            elif s[i] == ".":
                pending_sep = "."
                i += 1
            elif s[i] == "-":
                raise PathError("path_syntax",
                                "expected '->' after '-' (pointer dereference)",
                                path_offset=i)
    if not segs:
        raise PathError("path_empty", "path contains no name tokens")
    return segs


def tokenize_tail(path: str) -> list[Segment]:
    """Tokenize the remainder after a separately supplied root."""
    if path is None:
        return []
    s = path.strip()
    if not s:
        return []
    i, n = 0, len(s)
    while i < n and s[i].isspace():
        i += 1
    first_sep: Optional[str] = "."  # bare first member defaults to '.'
    if s.startswith("->", i):
        first_sep = "->"
        i += 2
    elif i < n and s[i] == ".":
        first_sep = "."
        i += 1
    segs: list[Segment] = []
    pending_sep = first_sep
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        while i < n and s[i] != "." and not (
                s[i] == "-" and i + 1 < n and s[i + 1] == ">"):
            i += 1
        name = s[start:i].strip()
        if not name:
            raise PathError("path_syntax",
                            f"empty member name near character {start}",
                            path_offset=start)
        segs.append(Segment(pending_sep, name, start))
        if i < n:
            if s.startswith("->", i):
                pending_sep = "->"
                i += 2
            elif s[i] == ".":
                pending_sep = "."
                i += 1
            elif s[i] == "-":
                raise PathError("path_syntax",
                                "expected '->' after '-' (pointer dereference)",
                                path_offset=i)
        else:
            break
    return segs


def parse_spec(root: Optional[str], path: str) -> tuple[str, list[Segment], str]:
    """Return ``(root_name, member_segments, display_path)``."""
    if root is not None and str(root).strip():
        root_name = str(root).strip()
        segs = tokenize_tail(path or "")
        display = f"{root_name}{path if (path or '').startswith(('.', '->')) else '.' + (path or '')}"
        return root_name, segs, display
    segs = tokenize_full(path or "")
    root_seg = segs[0]
    return root_seg.name, segs[1:], path.strip()


# ---------------------------------------------------------------------------
# Type graph helpers
# ---------------------------------------------------------------------------


def penetrate(idx: BtfIndex, tid: int) -> tuple[int, int, list[int]]:
    """Follow TYPEDEF/CONST/VOLATILE/RESTRICT chains.

    Returns ``(base_type_id, base_kind, chain_ids)`` where ``chain_ids`` are
    the transparent records traversed (excluding the base).  Type id 0 (void)
    yields ``(0, KIND_UNKN, [])``.
    """
    chain: list[int] = []
    seen: set[int] = set()
    cur = tid
    while cur and cur > 0 and idx.has_id(cur):
        t = idx.type(cur)
        if t.kind not in TRANSPARENT_KINDS or cur in seen:
            return cur, t.kind, chain
        seen.add(cur)
        chain.append(cur)
        cur = t.third
    if cur == 0:
        return 0, KIND_UNKN, chain
    return cur, idx.type(cur).kind if idx.has_id(cur) else KIND_UNKN, chain


def member_bit_start(t: TypeRec, m: MemberRec) -> int:
    """Bit position of member storage inside its container."""
    if t.kflag:
        return member_bit_offset(m.offset_raw)
    return m.offset_raw * 8


def member_bitfield_width(t: TypeRec, m: MemberRec) -> int:
    return member_bitfield_size(m.offset_raw) if t.kflag else 0


@dataclass
class Match:
    container_id: int
    member: MemberRec
    anon_chain: list[tuple[int, MemberRec]]
    offset_bits: int  # relative to the search-root composite start


def find_members(idx: BtfIndex, container_id: int, name: str,
                 _acc_bits: int = 0,
                 _anon: Optional[list[tuple[int, MemberRec]]] = None
                 ) -> list[Match]:
    """Find ``name`` in ``container_id``, penetrating anonymous composites.

    Returns every match; callers decide missing vs ambiguous.
    """
    if _anon is None:
        _anon = []
    out: list[Match] = []
    t = idx.type(container_id)
    for m in idx.members(t):
        mname = idx.name(m.name_off)
        if m.name_off != 0 and mname == name:
            out.append(Match(container_id, m, list(_anon),
                             _acc_bits + member_bit_start(t, m)))
        if m.name_off == 0:
            base_tid, base_kind, _chain = penetrate(idx, m.type_id)
            if base_kind in COMPOSITE_KINDS and base_tid:
                anon_bits = member_bit_start(t, m)
                out.extend(find_members(
                    idx, base_tid, name,
                    _acc_bits + anon_bits,
                    _anon + [(container_id, m)]))
    return out


# ---------------------------------------------------------------------------
# Resolution result
# ---------------------------------------------------------------------------


@dataclass
class ResolvedPath:
    root_name: str
    display_path: str
    root_id: int
    root_offset: int
    segments: list[dict]
    terminal: dict
    offset_bits: int
    offset_bytes: int
    hops: list[dict]
    access: dict

    def to_dict(self) -> dict:
        return {
            "ok": True,
            "root": {"name": self.root_name, "type_id": self.root_id,
                     "btf_offset": self.root_offset},
            "path": self.display_path,
            "access": self.access,
            "offset_bits": self.offset_bits,
            "offset_bytes": self.offset_bytes,
            "bit_offset_in_byte": self.offset_bits % 8,
            "terminal": self.terminal,
            "hops": self.hops,
            "segments": self.segments,
        }

    # -- trimming support ---------------------------------------------------

    def touched_type_ids(self) -> set[int]:
        ids: set[int] = {self.root_id}
        for hop in self.hops:
            ids.add(hop["container_type_id"])
            ids.add(hop["member_type_id"])
            ids.update(hop.get("chain_type_ids", []))
            ids.add(hop["base_type_id"])
            for ac in hop.get("anonymous_chain", []):
                ids.add(ac["container_type_id"])
            if "deref" in hop:
                ids.add(hop["deref"]["ptr_type_id"])
                ids.add(hop["deref"]["target_type_id"])
                ids.update(hop["deref"].get("target_chain_ids", []))
        term = self.terminal
        ids.add(term["type_id"])
        ids.update(term.get("chain_type_ids", []))
        if term.get("base_type_id"):
            ids.add(term["base_type_id"])
        return {i for i in ids if i and i > 0}

    def retained_members(self) -> dict[int, set[int]]:
        """``container_type_id -> member indices that must be emitted.

        Includes the named/selected member and every anonymous ancestor member
        needed to keep the path's offsets reachable.
        """
        sel: dict[int, set[int]] = {}

        def keep(cid: int, midx: int) -> None:
            sel.setdefault(cid, set()).add(midx)

        for hop in self.hops:
            keep(hop["container_type_id"], hop["member_index"])
            for ac in hop.get("anonymous_chain", []):
                keep(ac["container_type_id"], ac["member_index"])
            if "deref" in hop:
                # The dereferenced target composite is the next hop's container
                # (recorded there); nothing extra here.
                pass
        return sel


# ---------------------------------------------------------------------------
# Main entry
# ---------------------------------------------------------------------------


def resolve_access(idx: BtfIndex, root: Optional[str], path: str,
                   access: Optional[dict] = None,
                   ptr_size_bytes: int = DEFAULT_PTR_SIZE_BYTES) -> ResolvedPath:
    root_name, segs, display = parse_spec(root, path)
    access = access or {"root": root_name, "path": path}

    composites = idx.composite_by_name().get(root_name, [])
    if not composites:
        raise PathError(
            "root_not_found",
            f"root composite {root_name!r} not found in BTF "
            f"(no STRUCT/UNION with that name; type_count={idx.type_count})",
            offset=idx.hdr.type_start, path_offset=0,
            details={"root": root_name, "type_section_start": idx.hdr.type_start})
    if len(composites) > 1:
        cands = [{"type_id": cid, "kind": idx.type(cid).kind_name,
                  "btf_offset": idx.type(cid).start,
                  "size": idx.type(cid).third} for cid in composites]
        raise PathError(
            "root_ambiguous",
            f"root composite name {root_name!r} is ambiguous: "
            f"{len(composites)} STRUCT/UNION records share it",
            offset=cands[0]["btf_offset"], path_offset=0,
            details={"root": root_name, "candidates": cands})
    root_id = composites[0]
    root_t = idx.type(root_id)

    cur_id = root_id
    scope_origin_bits = 0  # embedding offset of cur within the deref scope
    hops: list[dict] = []
    last_terminal: Optional[dict] = None
    final_scope_bits = 0

    for i, seg in enumerate(segs):
        matches = find_members(idx, cur_id, seg.name)
        if not matches:
            cur_t = idx.type(cur_id)
            raise PathError(
                "member_not_found",
                f"no member named {seg.name!r} in "
                f"{cur_t.kind_name} #{cur_id} "
                f"({idx.name(cur_t.name_off)!r})"
                f"{' (including anonymous members)' if True else ''}",
                offset=cur_t.start, path_offset=seg.char_index,
                details={"segment": seg.name, "container_type_id": cur_id,
                         "container_name": idx.name(cur_t.name_off),
                         "container_btf_offset": cur_t.start,
                         "path": display})
        if len(matches) > 1:
            cands = [{
                "container_type_id": m.container_id,
                "container_name": idx.name(idx.type(m.container_id).name_off),
                "member_index": m.member.index,
                "member_btf_offset": m.member.file_off,
                "offset_bits": m.offset_bits,
            } for m in matches]
            raise PathError(
                "member_ambiguous",
                f"member {seg.name!r} matches {len(matches)} locations via "
                f"direct/anonymous members; refusing to guess",
                offset=matches[0].member.file_off,
                path_offset=seg.char_index,
                details={"segment": seg.name, "candidates": cands,
                         "path": display})

        match = matches[0]
        m = match.member
        imm_t = idx.type(match.container_id)
        bit_in_immediate = member_bit_start(imm_t, m)
        bf_width = member_bitfield_width(imm_t, m)
        scope_bits = scope_origin_bits + match.offset_bits

        base_tid, base_kind, chain_ids = penetrate(idx, m.type_id)
        base_t = idx.type(base_tid) if base_tid and idx.has_id(base_tid) else None

        anon_chain_info = [{
            "container_type_id": cid,
            "container_name": idx.name(idx.type(cid).name_off),
            "member_index": am.index,
            "member_name": idx.name(am.name_off),
            "member_btf_offset": am.file_off,
            "offset_bits": member_bit_start(idx.type(cid), am),
        } for cid, am in match.anon_chain]

        hop: dict = {
            "index": i,
            "segment": seg.name,
            "separator": seg.sep,
            "path_offset": seg.char_index,
            "container_type_id": match.container_id,
            "container_name": idx.name(imm_t.name_off),
            "container_kind": imm_t.kind_name,
            "container_btf_offset": imm_t.start,
            "member_index": m.index,
            "member_name": idx.name(m.name_off),
            "member_btf_offset": m.file_off,
            "member_type_id": m.type_id,
            "offset_raw": m.offset_raw,
            "offset_bits_in_container": bit_in_immediate,
            "offset_bytes_in_container": bit_in_immediate // 8,
            "bit_offset_in_byte": bit_in_immediate % 8,
            "is_bitfield": bf_width > 0,
            "bitfield_width": bf_width or None,
            "anonymous_chain": anon_chain_info,
            "resolved_offset_bits": scope_bits,
            "base_type_id": base_tid,
            "base_kind": (base_t.kind_name if base_t else "UNKNOWN"),
            "chain_type_ids": chain_ids,
        }

        is_last = (i == len(segs) - 1)
        next_sep = segs[i + 1].sep if not is_last else None

        if is_last:
            if base_kind not in (KIND_INT, KIND_PTR):
                raise PathError(
                    "terminal_type_mismatch",
                    f"terminal member {seg.name!r} resolves to "
                    f"{base_t.kind_name if base_t else base_kind} "
                    f"(type #{base_tid}); probe field terminal must be "
                    f"INT or PTR",
                    offset=m.file_off + 4, path_offset=seg.char_index,
                    details={"segment": seg.name, "base_type_id": base_tid,
                             "base_kind": (base_t.kind_name if base_t else None),
                             "member_type_field_offset": m.file_off + 4,
                             "path": display})
            if bf_width > 0:
                bit_width = bf_width
                # Bitfield storage unit alignment follows the base INT type.
                align = base_t.third if base_t is not None and base_kind == KIND_INT \
                    else ptr_size_bytes
                width_basis = "bitfield_declaration"
            elif base_kind == KIND_PTR:
                # The PTR record's third word is the pointee type id, NOT the
                # pointer size; BTF leaves pointer width to the ABI target.
                bit_width = ptr_size_bytes * 8
                align = ptr_size_bytes
                width_basis = "pointer_abi_64bit"
            else:  # KIND_INT (terminal kind was validated above)
                bit_width = base_t.third * 8
                align = base_t.third
                width_basis = "type_size"
            term = {
                "name": idx.name(m.name_off),
                "member_index": m.index,
                "member_btf_offset": m.file_off,
                "type_id": base_tid,
                "kind": base_t.kind_name if base_t else None,
                "kind_code": base_kind,
                "type_btf_offset": base_t.start if base_t else None,
                "bit_width": bit_width,
                "alignment_bytes": align,
                "pointer_size_bytes": ptr_size_bytes if base_kind == KIND_PTR else None,
                "width_basis": width_basis,
                "declared_size_bytes": (base_t.third if base_t and base_kind == KIND_INT
                                        else ptr_size_bytes if base_kind == KIND_PTR
                                        else base_t.third if base_t else None),
                "is_bitfield": bf_width > 0,
                "bitfield_width": bf_width or None,
                "offset_bits": bit_in_immediate,
                "offset_bytes": bit_in_immediate // 8,
                "bit_offset_in_byte": bit_in_immediate % 8,
                "scope_offset_bits": scope_bits,
                "chain_type_ids": chain_ids,
                "direct_member_type_id": m.type_id,
            }
            last_terminal = term
            final_scope_bits = scope_bits
            hops.append(hop)
        else:
            if next_sep == ".":
                if base_kind not in COMPOSITE_KINDS:
                    raise PathError(
                        "member_not_composite",
                        f"path uses '.' after {seg.name!r}, but its resolved "
                        f"type is {base_t.kind_name if base_t else base_kind} "
                        f"(#{base_tid}), not STRUCT/UNION",
                        offset=m.file_off + 4, path_offset=seg.char_index,
                        details={"segment": seg.name, "base_type_id": base_tid,
                                 "base_kind": (base_t.kind_name if base_t else None),
                                 "path": display})
                cur_id = base_tid
                scope_origin_bits = scope_bits
                hops.append(hop)
            elif next_sep == "->":
                if base_kind != KIND_PTR:
                    raise PathError(
                        "deref_non_pointer",
                        f"path uses '->' after {seg.name!r}, but its resolved "
                        f"type is {base_t.kind_name if base_t else base_kind} "
                        f"(#{base_tid}), not PTR",
                        offset=m.file_off + 4, path_offset=seg.char_index,
                        details={"segment": seg.name, "base_type_id": base_tid,
                                 "base_kind": (base_t.kind_name if base_t else None),
                                 "path": display})
                ptr_t = base_t
                target_id = ptr_t.third
                tbase_id, tbase_kind, tchain = penetrate(idx, target_id)
                tbase_t = idx.type(tbase_id) if tbase_id and idx.has_id(tbase_id) else None
                if tbase_kind not in COMPOSITE_KINDS:
                    raise PathError(
                        "deref_target_not_composite",
                        f"pointer {seg.name!r} (#{base_tid}) targets type "
                        f"#{target_id} resolving to "
                        f"{tbase_t.kind_name if tbase_t else tbase_kind}, "
                        f"not STRUCT/UNION; cannot continue with '->'",
                        offset=ptr_t.start + 8, path_offset=seg.char_index,
                        details={"segment": seg.name, "ptr_type_id": base_tid,
                                 "target_type_id": target_id,
                                 "resolved_kind": (tbase_t.kind_name if tbase_t else None),
                                 "path": display})
                hop["deref"] = {
                    "ptr_type_id": base_tid,
                    "ptr_btf_offset": ptr_t.start,
                    "pointer_member_offset_bits": scope_bits,
                    "target_type_id": tbase_id,
                    "target_name": idx.name(tbase_t.name_off),
                    "target_kind": tbase_t.kind_name,
                    "target_chain_ids": tchain,
                }
                hops.append(hop)
                cur_id = tbase_id
                scope_origin_bits = 0
            else:  # pragma: no cover
                raise PathError("path_syntax", "bad separator")

    if last_terminal is None:
        raise PathError("path_no_terminal",
                        "path did not declare a terminal member",
                        offset=root_t.start)

    return ResolvedPath(
        root_name=root_name,
        display_path=display,
        root_id=root_id,
        root_offset=root_t.start,
        segments=[h for h in hops],
        terminal=last_terminal,
        offset_bits=final_scope_bits,
        offset_bytes=final_scope_bits // 8,
        hops=hops,
        access=access or {"root": root_name, "path": path})


def resolve_order(idx: BtfIndex, accesses: list[dict],
                  ptr_size_bytes: int = DEFAULT_PTR_SIZE_BYTES
                  ) -> list[ResolvedPath]:
    """Resolve a whole probe order atomically; collect every error."""
    results: list[ResolvedPath] = []
    errors: list[dict] = []
    for i, acc in enumerate(accesses):
        try:
            rp = resolve_access(idx, acc.get("root"), acc.get("path", ""),
                                access=acc,
                                ptr_size_bytes=acc.get("ptr_size_bytes",
                                                       ptr_size_bytes))
            results.append(rp)
        except PathError as e:
            d = e.to_dict()
            d["access_index"] = i
            d["root"] = acc.get("root")
            d["path"] = acc.get("path")
            errors.append(d)
    if errors:
        raise OrderRejected(errors)
    return results
