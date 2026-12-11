"""eBPF ``.bpf.o`` CO-RE relocation domain.

A registered object is a 64-bit little-endian relocatable ELF (EM_BPF=247)
that contains at least one executable section, a ``.BTF`` type section and a
``.BTF.ext`` section (BTF magic ``0xEB9F`` v1).  ``.BTF.ext`` carries, among
other things, the CO-RE relocation records (16 bytes each, ``relo_rec_size``)
whose ``type_id`` points at a *named composite root* in ``.BTF`` and whose
NUL-terminated ``access_str_off`` string encodes the member walk.

Access strings
--------------
``struct core_reloc_access`` is a sequence of u32 values terminated by the
end-of-record NUL.  The first value is the root slot:

* ``0`` - the conventional libbpf/LLVM slot; the root composite is discovered
  through the ELF symbol referenced by the matching ``Elf64_Rela`` record;
* a non-zero value - the explicit ``.BTF`` type id of the root composite.

The remaining values are 0-based *named* member indexes inside the current
composite.  Anonymous STRUCT/UNION members (``name_off=0``) are penetrated
transparently, and TYPEDEF/CONST/VOLATILE/RESTRICT chains are followed.  A
member whose resolved type is a PTR dereferences into the pointee before the
next index is interpreted (the kernel-side equivalent of a ``->`` hop).

The final member must resolve (through modifiers) to a non-bitfield INT or PTR.

The three relocation kinds handled here mirror ``enum bpf_core_relo_kind``:

* ``0`` BPF_CORE_FIELD_BYTE_OFFSET - patched with the byte offset, which must
  fit a signed 16-bit immediate (the BPF memory-access limit);
* ``1`` BPF_CORE_FIELD_BYTE_SIZE - patched with the field byte width;
* ``2`` BPF_CORE_FIELD_EXISTS - the optional-field existence flag.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from .btf import (
    BTF_MAGIC, BTF_VERSION, BtfError, BtfIndex, COMPOSITE_KINDS,
    DEFAULT_PTR_SIZE_BYTES, KIND_INT, KIND_PTR, KIND_STRUCT, KIND_UNION,
    TRANSPARENT_KINDS, FileSource, read_header,
)
from .elf import (
    BPF_INSN_SIZE, BPF_ILLEGAL_OPCODE, ElfError, ElfObject, ElfSym,
    R_BPF_64_64, R_BPF_64_32, Section, is_ldimm64_pair, pack_insn,
    patch_imm, rebuild_elf,
)
from .resolve import PathError, ResolvedPath, resolve_access
from .trimmer import build_merged_btf, check_relocation_consistency
from .validator import verify_bytes

#: The three CO-RE kinds this platform relocates (libbpf bpf_core_relo_kind).
CORE_KIND_BYTE_OFFSET = 0
CORE_KIND_BYTE_SIZE = 1
CORE_KIND_FIELD_EXISTS = 2
SUPPORTED_CORE_KINDS = frozenset(
    {CORE_KIND_BYTE_OFFSET, CORE_KIND_BYTE_SIZE, CORE_KIND_FIELD_EXISTS})

CORE_RECORD_SIZE = 16
BTF_EXT_MAGIC = BTF_MAGIC

#: BPF relocation types accepted inside the object's SHT_RELA sections.
SUPPORTED_RELA_TYPES = frozenset({R_BPF_64_64, R_BPF_64_32})


class BpfObjectError(BtfError):
    """Byte-precise error while parsing / relocating a .bpf.o object."""


# ---------------------------------------------------------------------------
# BTF.ext model
# ---------------------------------------------------------------------------


@dataclass
class CoreRelo:
    """One parsed 16-byte CO-RE record inside a .BTF.ext core_reloc block."""
    insn_off: int
    type_id: int
    access_str_off: int
    kind: int
    access: list[int]
    section_name: str
    file_off: int          # absolute offset of this 16-byte record


@dataclass
class BtfExtInfo:
    raw: bytes
    hdr_size: int
    func_info: list[tuple[int, int]]   # (section_name_off, num_records)
    line_info: list[tuple[int, int]]
    core_relo: list[tuple[int, int]]
    # byte ranges of each core_reloc descriptor inside the raw image
    core_descriptors: list[tuple[int, int, str]]  # (start,end,sec_name_off)


@dataclass
class WalkStep:
    segment: str           # member name ('' only for an anonymous penetration)
    separator: str         # '.' embed or '->' pointer dereference
    member_index: int      # index inside the immediate composite
    container_type_id: int
    member_type_id: int
    base_type_id: int      # after modifier penetration
    base_kind: int
    is_deref: bool
    offset_bytes: int      # byte offset of this member within its container


@dataclass
class ObjectField:
    """A fully decoded CO-RE field on the *object* side (.BTF)."""
    root_type_id: int
    root_name: str
    steps: list[WalkStep]
    terminal_type_id: int
    terminal_kind: int          # KIND_INT / KIND_PTR
    is_bitfield: bool
    byte_width: int
    kernel_path: str            # name-based path resolvable on a kernel index
    display: str


# ---------------------------------------------------------------------------
# .BTF.ext parsing
# ---------------------------------------------------------------------------


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def parse_btf_ext(raw: bytes) -> BtfExtInfo:
    if len(raw) < 24:
        raise BpfObjectError(
            "btf_ext_truncated",
            f".BTF.ext is {len(raw)} bytes, need at least 24 for its header",
            offset=len(raw), field="btf_ext_header",
            details={"actual_size": len(raw), "required": 24})
    magic = _u32(raw, 0) & 0xFFFF
    version = raw[2]
    flags = raw[3]
    hdr_size = _u32(raw, 4)
    if magic != BTF_EXT_MAGIC:
        raise BpfObjectError(
            "btf_ext_bad_magic",
            f".BTF.ext magic 0x{magic:04X} != 0x{BTF_EXT_MAGIC:04X}",
            offset=0, field="magic",
            details={"actual": f"0x{magic:04X}"})
    if version != BTF_VERSION:
        raise BpfObjectError(
            "btf_ext_bad_version",
            f".BTF.ext version {version} != 1", offset=2, field="version",
            details={"actual": version})
    if flags != 0:
        raise BpfObjectError("btf_ext_bad_flags",
                             f".BTF.ext flags={flags} must be 0",
                             offset=3, field="flags")
    if hdr_size < 24 or hdr_size > len(raw):
        raise BpfObjectError(
            "btf_ext_bad_hdr_len",
            f".BTF.ext hdr_len={hdr_size} invalid for section of {len(raw)} B",
            offset=4, field="hdr_len", details={"hdr_len": hdr_size})

    func_rec_size = _u32(raw, 8)
    func_info_len = _u32(raw, 12)
    line_rec_size = _u32(raw, 16)
    line_info_len = _u32(raw, 20)

    def parse_info_block(pos: int, length: int, rec_size: int,
                         label: str) -> tuple[list[tuple[int, int]], int]:
        if pos + length > len(raw):
            raise BpfObjectError(
                "btf_ext_section_oob",
                f".BTF.ext {label} block [{pos},{pos + length}) exceeds "
                f"section size {len(raw)}",
                offset=pos, field=label,
                details={"block": label, "length": length})
        entries: list[tuple[int, int]] = []
        end = pos + length
        cur = pos
        while cur < end:
            if cur + 8 > end:
                raise BpfObjectError(
                    "btf_ext_descriptor_truncated",
                    f".BTF.ext {label} descriptor header truncated at {cur}",
                    offset=cur, field=label)
            sec_name_off = _u32(raw, cur)
            num = _u32(raw, cur + 4)
            entries.append((sec_name_off, num))
            need = 8 + num * rec_size
            if rec_size == 0 and num:
                raise BpfObjectError(
                    "btf_ext_bad_rec_size",
                    f".BTF.ext {label} has {num} records but rec_size=0",
                    offset=cur + 4)
            if cur + need > end:
                raise BpfObjectError(
                    "btf_ext_records_truncated",
                    f".BTF.ext {label} descriptor at {cur} needs {need} B, "
                    f"{end - cur} remain",
                    offset=cur, field=label,
                    details={"num_records": num, "rec_size": rec_size})
            cur += need
        return entries, cur

    pos = hdr_size
    func_info, pos = parse_info_block(pos, func_info_len, func_rec_size,
                                      "func_info")
    line_info, pos = parse_info_block(pos, line_info_len, line_rec_size,
                                      "line_info")
    core_rec_size = _u32(raw, pos) if pos + 4 <= len(raw) else 0
    core_len = _u32(raw, pos + 4) if pos + 8 <= len(raw) else 0
    if pos + 8 > len(raw):
        # No core_relo header at all: legal, but useless for CO-RE.
        return BtfExtInfo(raw, hdr_size, func_info, line_info, [], [])
    if core_rec_size not in (0, CORE_RECORD_SIZE):
        raise BpfObjectError(
            "btf_ext_bad_core_rec_size",
            f".BTF.ext core_relo_rec_size={core_rec_size}, expected 16",
            offset=pos, field="core_relo_rec_size",
            details={"actual": core_rec_size, "expected": CORE_RECORD_SIZE})
    core_block_start = pos + 8
    if core_block_start + core_len > len(raw):
        raise BpfObjectError(
            "btf_ext_core_oob",
            f".BTF.ext core_reloc block [{core_block_start},"
            f"{core_block_start + core_len}) exceeds section size {len(raw)}",
            offset=core_block_start, field="core_relo")
    core_descriptors: list[tuple[int, int, str]] = []
    core_entries: list[tuple[int, int]] = []
    cur = core_block_start
    end = core_block_start + core_len
    while cur < end:
        sec_name_off = _u32(raw, cur)
        num = _u32(raw, cur + 4)
        need = 8 + num * core_rec_size
        if cur + need > end:
            raise BpfObjectError(
                "btf_ext_core_truncated",
                f"core_reloc descriptor at {cur} needs {need} B, "
                f"{end - cur} remain",
                offset=cur, field="core_relo",
                details={"num_records": num})
        core_entries.append((sec_name_off, num))
        core_descriptors.append((cur, cur + need, sec_name_off))
        cur += need

    return BtfExtInfo(raw, hdr_size, func_info, line_info, core_entries,
                      core_descriptors)


def read_core_relos(elf: ElfObject, ext_off: int,
                    ext: BtfExtInfo,
                    btf_str_base: int, btf_str_len: int,
                    btf_bytes: bytes,
                    btf_index: BtfIndex) -> list[CoreRelo]:
    """Materialize every CO-RE record, decoding its access-string u32 list.

    Both the descriptor section-name offsets and the per-record
    ``access_str_off`` values index into the *main* ``.BTF`` string section
    (the kernel resolves them through ``btf__name_by_offset``).
    """
    raw = ext.raw
    out: list[CoreRelo] = []
    for start, end, sec_name_off in ext.core_descriptors:
        sec_name = _name_from_btf_str(btf_bytes, btf_str_base, btf_str_len,
                                      sec_name_off, elf)
        cur = start + 8
        while cur < end:
            insn_off = _u32(raw, cur)
            type_id = _u32(raw, cur + 4)
            access_str_off = _u32(raw, cur + 8)
            kind = _u32(raw, cur + 12)
            access = _decode_access_str(btf_bytes, btf_str_base, btf_str_len,
                                        access_str_off, ext_off + cur + 8,
                                        btf_index, type_id)
            out.append(CoreRelo(
                insn_off=insn_off, type_id=type_id,
                access_str_off=access_str_off, kind=kind, access=access,
                section_name=sec_name, file_off=ext_off + cur))
            cur += CORE_RECORD_SIZE
    return out


def _name_from_btf_str(btf_bytes: bytes, base: int, str_len: int,
                       off: int, elf: ElfObject) -> str:
    if off >= str_len:
        raise BpfObjectError(
            "btf_ext_name_oob",
            f"BTF.ext name_off={off} beyond .BTF str_len={str_len}",
            offset=None, details={"name_off": off})
    start = base + off
    end = btf_bytes.find(b"\x00", start)
    if end < 0:
        raise BpfObjectError("btf_ext_name_unterminated",
                             "BTF.ext name is not NUL terminated",
                             offset=start)
    return btf_bytes[start:end].decode("utf-8", "replace")


def _walk_access_length(idx: BtfIndex, root_type_id: int,
                        member_indexes: list[int]) -> int:
    """Full access-string word count for an explicit member-index list.

    Walks the BTF type graph following each named-member index (penetrating
    modifiers, anonymous composites and PTR dereferences) until the INT/PTR
    terminal, returning ``1 + number_of_hops``.
    """
    cur = root_type_id
    depth = 0
    for member_index in member_indexes:
        container = idx.type(cur)
        members = idx.members(container)
        if member_index >= len(members):
            raise BpfObjectError(
                "core_member_index_oob",
                f"member index {member_index} out of range for "
                f"{container.kind_name} #{cur} (vlen={len(members)})",
                offset=None, details={"member_index": member_index,
                                      "type_id": cur})
        m = members[member_index]
        base_id, base_kind = penetrate(idx, m.type_id)
        depth += 1
        if base_kind == KIND_PTR:
            ptr_t = idx.type(base_id)
            cur, _k = penetrate(idx, ptr_t.third)
        elif base_kind in COMPOSITE_KINDS:
            cur = base_id
        else:
            cur = base_id
    return 1 + depth  # root slot + one word per member hop


def _decode_access_str(btf_bytes: bytes, base: int, str_len: int,
                       off: int, record_field_abs_off: int,
                       idx: BtfIndex, root_type_id: int) -> list[int]:
    """Decode a CO-RE access string whose root is ``root_type_id``.

    Access strings are packed back-to-back and both the root slot and a
    legitimate member index may be 0 (NUL words), so generic byte scanning
    cannot find the boundary (one string's terminator NUL is immediately
    followed by the next string's zero root slot).  Instead the word count is
    determined *from the type graph*: starting at the root composite, each
    consumed member index either continues into a composite, dereferences a
    PTR, or reaches the INT/PTR terminal that ends the string.
    """
    if off >= str_len:
        raise BpfObjectError(
            "core_access_str_oob",
            f"access_str_off={off} beyond .BTF str_len={str_len}",
            offset=record_field_abs_off, field="access_str_off",
            details={"access_str_off": off, "str_len": str_len})
    start = base + off
    section_end = base + str_len
    available = (section_end - start) // 4
    if available < 2:
        raise BpfObjectError(
            "core_access_str_truncated",
            f"CO-RE access string at str offset {off} has no member word",
            offset=start, field="access_str")

    words = [_u32(btf_bytes, start)]  # root slot
    cur = root_type_id
    while True:
        word_pos = start + len(words) * 4
        if word_pos + 4 > section_end:
            raise BpfObjectError(
                "core_access_str_truncated",
                f"CO-RE access string at str offset {off} ended before its "
                f"terminal member",
                offset=start, field="access_str")
        member_index = _u32(btf_bytes, word_pos)
        container = idx.type(cur)
        members = idx.members(container)
        if member_index >= len(members):
            raise BpfObjectError(
                "core_member_index_oob",
                f"member index {member_index} out of range for "
                f"{container.kind_name} #{cur} (vlen={len(members)})",
                offset=record_field_abs_off,
                details={"member_index": member_index, "type_id": cur})
        words.append(member_index)
        m = members[member_index]
        base_id, base_kind = penetrate(idx, m.type_id)
        if base_kind == KIND_PTR:
            ptr_t = idx.type(base_id)
            cur, _k = penetrate(idx, ptr_t.third)
        elif base_kind in COMPOSITE_KINDS:
            cur = base_id
        else:
            cur = base_id
            break  # INT/PTR terminal: access string complete

    # The byte right after the payload must be the dedicated NUL terminator.
    # Because the next access string may start with a zero root slot, only the
    # single terminator byte (not a full word) is checked here.
    term_pos = start + len(words) * 4
    if term_pos < section_end and btf_bytes[term_pos] != 0:
        raise BpfObjectError(
            "core_access_not_terminated",
            f"CO-RE access string at str offset {off} is not followed by a "
            f"NUL terminator",
            offset=term_pos, field="access_str")
    return words


# ---------------------------------------------------------------------------
# Object-side (.BTF) index walk
# ---------------------------------------------------------------------------


def penetrate(idx: BtfIndex, tid: int) -> tuple[int, int]:
    cur = tid
    seen: set[int] = set()
    while cur and idx.has_id(cur) and cur not in seen:
        t = idx.type(cur)
        if t.kind not in TRANSPARENT_KINDS:
            break
        seen.add(cur)
        cur = t.third
    if not cur or not idx.has_id(cur):
        return cur, 0
    return cur, idx.type(cur).kind


def member_byte_offset(container, m) -> int:
    if container.kflag:
        from .btf import member_bit_offset
        return member_bit_offset(m.offset_raw) // 8
    return m.offset_raw


def member_is_bitfield(container, m) -> bool:
    if not container.kflag:
        return False
    from .btf import member_bitfield_size
    return member_bitfield_size(m.offset_raw) != 0


def resolve_root(idx: BtfIndex, type_id: int, sym_name: Optional[str]
                 ) -> tuple[int, str]:
    """Determine the named composite root type id."""
    if type_id:
        if not idx.has_id(type_id):
            raise BpfObjectError(
                "core_root_type_oob",
                f"CO-RE root type_id={type_id} outside .BTF (type_count="
                f"{idx.type_count})",
                offset=None, details={"type_id": type_id})
        t = idx.type(type_id)
        if t.kind not in COMPOSITE_KINDS:
            raise BpfObjectError(
                "core_root_not_composite",
                f"CO-RE root type #{type_id} is {t.kind_name}, must be "
                f"STRUCT/UNION",
                offset=t.start + 4, details={"type_id": type_id,
                                             "kind": t.kind_name})
        if not idx.name(t.name_off):
            raise BpfObjectError(
                "core_root_anonymous",
                f"CO-RE root type #{type_id} has no name; roots must be "
                f"named composites",
                offset=t.start, details={"type_id": type_id})
        return type_id, idx.name(t.name_off)

    # Slot 0: resolve via the symbol name, else a uniquely-named composite.
    if sym_name:
        candidates = idx.composite_by_name().get(sym_name, [])
        if len(candidates) == 1:
            return candidates[0], sym_name
        if len(candidates) > 1:
            raise BpfObjectError(
                "core_root_ambiguous",
                f"symbol {sym_name!r} matches {len(candidates)} composites",
                offset=None, details={"root": sym_name,
                                      "candidates": candidates})
    named = [(tid, idx.name(idx.type(tid).name_off))
             for tid in range(1, idx.type_count + 1)
             if idx.type(tid).kind in COMPOSITE_KINDS
             and idx.name(idx.type(tid).name_off)]
    unique = {name: tid for tid, name in named}
    if len(unique) == 1:
        name = next(iter(unique))
        return unique[name], name
    raise BpfObjectError(
        "core_root_unresolved",
        "cannot determine the CO-RE root composite for a slot-0 access "
        "string (symbol did not name a unique composite)",
        offset=None, details={"symbol": sym_name})


def walk_object_field(idx: BtfIndex, relo: CoreRelo,
                      sym_name: Optional[str]) -> ObjectField:
    """Walk one CO-RE record's access string against the object's own .BTF."""
    if not relo.access:
        raise BpfObjectError(
            "core_access_empty",
            f"CO-RE record at {relo.file_off} has an empty access string",
            offset=relo.file_off, details={"section": relo.section_name})

    root_slot = relo.access[0]
    root_id, root_name = resolve_root(idx, root_slot if root_slot else 0,
                                      sym_name)
    cur_id = root_id
    steps: list[WalkStep] = []
    path_segments: list[str] = []
    is_bf = False

    for hop, member_index in enumerate(relo.access[1:]):
        container = idx.type(cur_id)
        if container.kind not in COMPOSITE_KINDS:
            raise BpfObjectError(
                "core_index_into_non_composite",
                f"access index {member_index} applied to non-composite "
                f"{container.kind_name} #{cur_id}",
                offset=relo.file_off, details={"type_id": cur_id})
        members = idx.members(container)
        if member_index >= len(members):
            raise BpfObjectError(
                "core_member_index_oob",
                f"member index {member_index} out of range for "
                f"{container.kind_name} #{cur_id} (vlen={len(members)})",
                offset=relo.file_off,
                details={"member_index": member_index, "vlen": len(members),
                         "type_id": cur_id})
        m = members[member_index]
        mname = idx.name(m.name_off)
        if member_is_bitfield(container, m):
            is_bf = True
        base_id, base_kind = penetrate(idx, m.type_id)
        is_deref = base_kind == KIND_PTR
        boff = member_byte_offset(container, m)
        sep = "->" if is_deref else "."
        steps.append(WalkStep(
            segment=mname, separator=sep, member_index=member_index,
            container_type_id=cur_id, member_type_id=m.type_id,
            base_type_id=base_id, base_kind=base_kind, is_deref=is_deref,
            offset_bytes=boff))
        path_segments.append(sep + (mname or f"<anon#{member_index}>"))

        if is_deref:
            # Follow the pointer to its pointee, penetrating modifiers.
            ptr_t = idx.type(base_id)
            pointee_id, pointee_kind = penetrate(idx, ptr_t.third)
            cur_id = pointee_id
        elif base_kind in COMPOSITE_KINDS:
            cur_id = base_id
        else:
            # Scalar terminal (INT/PTR handled below); keep the base id.
            cur_id = base_id

    terminal = idx.type(cur_id) if idx.has_id(cur_id) else None
    if terminal is None or terminal.kind not in (KIND_INT, KIND_PTR):
        raise BpfObjectError(
            "core_terminal_not_scalar",
            f"CO-RE terminal for {root_name}{''.join(path_segments)} is "
            f"{terminal.kind_name if terminal else 'void'}, must be INT/PTR",
            offset=relo.file_off,
            details={"terminal_type_id": cur_id})
    if is_bf:
        raise BpfObjectError(
            "core_bitfield_terminal",
            f"CO-RE field {root_name}{''.join(path_segments)} is a bitfield; "
            f"only non-bitfield INT/PTR terminals are supported",
            offset=relo.file_off,
            details={"root": root_name, "path": "".join(path_segments)})

    byte_width = (terminal.third if terminal.kind == KIND_INT
                  else DEFAULT_PTR_SIZE_BYTES)
    # Build the name-based path for the kernel resolver.  A PTR member is
    # dereferenced before the *following* member is read, so the '->' marker
    # precedes the member after the pointer (net_dev.stats->packets), matching
    # the platform's ".a->b" path grammar.  Anonymous members are skipped.
    kernel_bits: list[str] = []
    for i, s in enumerate(steps):
        if not s.segment:
            continue  # anonymous composite: penetrated, no path token
        if i > 0 and steps[i - 1].is_deref:
            kernel_bits.append("->" + s.segment)
        else:
            kernel_bits.append("." + s.segment)
    kernel_path = root_name + "".join(kernel_bits)
    display = root_name + "".join(
        ("->" if s.is_deref else ".") + (s.segment or f"<anon#{s.member_index}>")
        for s in steps)
    return ObjectField(
        root_type_id=root_id, root_name=root_name, steps=steps,
        terminal_type_id=cur_id, terminal_kind=terminal.kind,
        is_bitfield=is_bf, byte_width=byte_width, kernel_path=kernel_path,
        display=display)


# ---------------------------------------------------------------------------
# Full parsed object
# ---------------------------------------------------------------------------


@dataclass
class ParsedBpfObject:
    elf: ElfObject
    btf_index: BtfIndex
    btf_section: Section
    btf_ext_section: Section
    btf_ext: BtfExtInfo
    core_relos: list[CoreRelo]
    symbols: list[ElfSym]
    fields: dict[int, ObjectField]   # keyed by id(core_relo)

    def close(self) -> None:
        self.elf.close()


def parse_bpf_object(elf: ElfObject) -> ParsedBpfObject:
    # Mandatory sections.
    btf_sec = elf.section(".BTF")
    if btf_sec is None:
        raise ElfError("elf_missing_section",
                       "object has no .BTF section", offset=None,
                       details={"section": ".BTF"})
    ext_sec = elf.section(".BTF.ext")
    if ext_sec is None:
        raise ElfError("elf_missing_section",
                       "object has no .BTF.ext section", offset=None,
                       details={"section": ".BTF.ext"})
    execs = elf.exec_sections()
    if not execs:
        raise BpfObjectError(
            "bpf_no_exec_section",
            "object contains no SHF_EXECINSTR PROGBITS section",
            offset=None)

    # Validate the embedded .BTF through the hard BTF pipeline.
    btf_bytes = elf.section_bytes(btf_sec)
    verdict = verify_bytes(btf_bytes)
    if not verdict["valid"]:
        err = verdict["error"]
        raise BpfObjectError(
            "bpf_btf_invalid",
            "embedded .BTF failed verification: " + err.get("message", ""),
            offset=(btf_sec.offset + err["offset"]) if err.get("offset") is not None
            else btf_sec.offset,
            details={"btf_error": err})
    from .btf import BytesSource
    src = BytesSource(btf_bytes)
    btf_index = BtfIndex(src, read_header(src))

    ext_raw = elf.section_bytes(ext_sec)
    ext = parse_btf_ext(ext_raw)
    if not ext.core_relo:
        raise BpfObjectError(
            "bpf_no_core_relos",
            ".BTF.ext contains no core_reloc records; nothing to relocate",
            offset=ext_sec.offset)
    btf_str_off = _u32(btf_bytes, 16)
    btf_str_len = _u32(btf_bytes, 20)
    btf_str_base = 24 + btf_str_off
    core_relos = read_core_relos(
        elf, ext_sec.offset, ext, btf_str_base, btf_str_len, btf_bytes,
        btf_index)

    # Validate rela sections and CO-RE kinds.
    exec_names = {s.name for s in execs}
    symbols = elf.read_symbols()
    fields: dict[int, ObjectField] = {}
    for relo in core_relos:
        if relo.kind not in SUPPORTED_CORE_KINDS:
            raise BpfObjectError(
                "bpf_unsupported_relo_kind",
                f"CO-RE kind {relo.kind} at offset {relo.file_off} is not "
                f"supported (only 0 byte-offset, 1 byte-size, 2 exists)",
                offset=relo.file_off + 12, field="kind",
                details={"kind": relo.kind})
        if relo.section_name not in exec_names:
            raise BpfObjectError(
                "bpf_relo_bad_section",
                f"CO-RE record targets section {relo.section_name!r}, which is "
                f"not an executable section",
                offset=relo.file_off, details={"section": relo.section_name})
        # The referenced rela must exist and use a supported BPF type.
        target_sec = elf.section(relo.section_name)
        rela_sec = elf.rela_for(target_sec) if target_sec else None
        sym_name = None
        if rela_sec is not None:
            relas = elf.read_relas(rela_sec)
            match = next((r for r in relas
                          if r.offset == relo.insn_off), None)
            if match is None:
                raise BpfObjectError(
                    "bpf_rela_missing",
                    f"no Elf64_Rela for CO-RE insn_off={relo.insn_off} in "
                    f".rela{relo.section_name}",
                    offset=rela.file_off,
                    details={"insn_off": relo.insn_off})
            if match.rtype not in SUPPORTED_RELA_TYPES:
                raise BpfObjectError(
                    "bpf_bad_rela_type",
                    f"relocation type {match.rtype} for {relo.section_name}"
                    f"+{relo.insn_off:#x} is not a supported BPF reloc "
                    f"(R_BPF_64_64=1/R_BPF_64_32=10)",
                    offset=match.file_off + 8, field="r_info",
                    details={"rtype": match.rtype})
            sym_name = (symbols[match.sym].name
                        if match.sym < len(symbols) else None)
        # Bounds-check the instruction offset inside the exec section.
        if relo.insn_off < 0 or relo.insn_off + BPF_INSN_SIZE > target_sec.size:
            raise BpfObjectError(
                "bpf_insn_off_oob",
                f"insn_off={relo.insn_off} in {relo.section_name!r} (size "
                f"{target_sec.size}) does not address a full 8-byte insn",
                offset=relo.file_off, field="insn_off",
                details={"insn_off": relo.insn_off,
                         "section_size": target_sec.size})
        fields[id(relo)] = walk_object_field(btf_index, relo, sym_name)

    return ParsedBpfObject(
        elf=elf, btf_index=btf_index, btf_section=btf_sec,
        btf_ext_section=ext_sec, btf_ext=ext, core_relos=core_relos,
        symbols=symbols, fields=fields)


# ---------------------------------------------------------------------------
# Kernel-side resolution
# ---------------------------------------------------------------------------


@dataclass
class KernelResolution:
    relo_file_off: int
    section: str
    insn_off: int
    kind: int
    path: str
    status: str            # "ok" | "optional_missing"
    value: int             # immediate to patch
    byte_offset: Optional[int]
    byte_width: Optional[int]
    exists: bool
    poisoned: list[int]     # insn offsets written with the illegal opcode
    error: Optional[dict] = None


def _s16(value: int) -> bool:
    return -(1 << 15) <= value < (1 << 15)


def resolve_against_kernel(parsed: ParsedBpfObject, kernel_idx: BtfIndex,
                           kernel_id: str) -> list[KernelResolution]:
    """Resolve every CO-RE record against one kernel BTF.

    Hard failures (missing field without an existence guard, ambiguity,
    out-of-range 16-bit offset, bitfield terminal on the kernel side) raise
    :class:`BpfObjectError` so the whole binding order is rejected.
    """
    # Index existence guards per section+path.
    exists_guards: dict[tuple[str, str], CoreRelo] = {}
    for r in parsed.core_relos:
        if r.kind == CORE_KIND_FIELD_EXISTS:
            f = parsed.fields[id(r)]
            exists_guards[(r.section_name, f.kernel_path)] = r

    results: list[KernelResolution] = []
    # Track, per (section,path) that is optional-missing, the insn offsets of
    # the non-exists relocations to poison (besides patching their own slot).
    missing_paths: dict[tuple[str, str], list[int]] = {}

    for r in parsed.core_relos:
        f = parsed.fields[id(r)]
        key = (r.section_name, f.kernel_path)
        try:
            rp = resolve_access(kernel_idx, f.root_name,
                                _tail_path(f), ptr_size_bytes=8)
        except PathError as e:
            if e.code in ("member_not_found", "root_not_found"):
                guard = exists_guards.get(key)
                if guard is None:
                    raise BpfObjectError(
                        "bpf_field_missing",
                        f"kernel {kernel_id}: field {f.display!r} missing and "
                        f"no FIELD_EXISTS guard in section {r.section_name!r}",
                        offset=e.offset,
                        details={"kernel_id": kernel_id, "path": f.display,
                                 "section": r.section_name,
                                 "inner_error": e.to_dict()})
                missing_paths.setdefault(key, [])
                results.append(KernelResolution(
                    relo_file_off=r.file_off, section=r.section_name,
                    insn_off=r.insn_off, kind=r.kind, path=f.display,
                    status="optional_missing", value=0,
                    byte_offset=None, byte_width=None, exists=False,
                    poisoned=[]))
                continue
            # Ambiguity and other resolution errors are always hard rejects.
            raise BpfObjectError(
                "bpf_field_resolve_failed",
                f"kernel {kernel_id}: field {f.display!r}: {e.message}",
                offset=e.offset,
                details={"kernel_id": kernel_id, "path": f.display,
                         "inner_error": e.to_dict()})

        # Kernel-side terminal must remain a non-bitfield INT/PTR.
        term = rp.terminal
        if term.get("is_bitfield"):
            raise BpfObjectError(
                "bpf_kernel_bitfield_terminal",
                f"kernel {kernel_id}: field {f.display!r} is a bitfield",
                offset=term.get("member_btf_offset"),
                details={"kernel_id": kernel_id, "path": f.display})
        byte_offset = rp.offset_bytes
        byte_width = term["bit_width"] // 8
        if not _s16(byte_offset):
            raise BpfObjectError(
                "bpf_offset_out_of_s16",
                f"kernel {kernel_id}: field {f.display!r} byte offset "
                f"{byte_offset} does not fit a signed 16-bit immediate",
                offset=term.get("member_btf_offset"),
                details={"kernel_id": kernel_id, "path": f.display,
                         "byte_offset": byte_offset})

        if r.kind == CORE_KIND_BYTE_OFFSET:
            value = byte_offset
        elif r.kind == CORE_KIND_BYTE_SIZE:
            value = byte_width
        else:  # FIELD_EXISTS
            value = 1
        results.append(KernelResolution(
            relo_file_off=r.file_off, section=r.section_name,
            insn_off=r.insn_off, kind=r.kind, path=f.display, status="ok",
            value=value, byte_offset=byte_offset, byte_width=byte_width,
            exists=True, poisoned=[]))

    # Poison the companion instructions of optional-missing paths.  For each
    # non-exists relocation on a guarded-missing path we mark the second half
    # of an LD_IMM64 pair (and the primary slot is already patched to 0).
    for key, _offs in missing_paths.items():
        section_name, path = key
        sec = parsed.elf.section(section_name)
        insns = parsed.elf.section_bytes(sec)
        for res in results:
            if res.section != section_name or res.path != path:
                continue
            if res.kind == CORE_KIND_FIELD_EXISTS:
                continue
            idx = res.insn_off // BPF_INSN_SIZE
            if is_ldimm64_pair(insns, idx) and idx + 1 < len(insns) // BPF_INSN_SIZE:
                res.poisoned.append((idx + 1) * BPF_INSN_SIZE)
    return results


def _tail_path(f: ObjectField) -> str:
    """Member-tail string for the kernel resolver (root given separately).

    Derived from the corrected :attr:`ObjectField.kernel_path` so the '->'
    deref marker precedes the member following a PTR hop.
    """
    prefix = f.root_name
    if f.kernel_path.startswith(prefix):
        return f.kernel_path[len(prefix):]
    return f.kernel_path


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


def build_kernel_specs(parsed: ParsedBpfObject) -> list[dict]:
    """Distinct {root,path} specs used to build the merged minimal BTF."""
    seen: set[tuple[str, str]] = set()
    specs: list[dict] = []
    for r in parsed.core_relos:
        f = parsed.fields[id(r)]
        tail = _tail_path(f)
        key = (f.root_name, tail)
        if key not in seen:
            seen.add(key)
            specs.append({"root": f.root_name, "path": tail})
    return specs


def export_object(original_bytes: bytes, parsed: ParsedBpfObject,
                  kernel_idx: BtfIndex,
                  resolutions: list[KernelResolution],
                  *, kernel_id: str) -> tuple[bytes, dict]:
    """Produce the relocated, loader-free ``.bpf.o`` for one kernel.

    * executable sections get patched immediates (and illegal-opcode
      companions for optional missing fields);
    * ``.BTF`` is replaced by the minimal merged BTF for the hit fields;
    * ``.BTF.ext`` is rebuilt with its core_reloc records cleared while
      func_info/line_info bytes are preserved;
    * every other section keeps its original bytes and section offset.
    """
    out = bytearray(original_bytes)

    # 1) patch executable sections.
    section_patches: dict[str, bytearray] = {}
    for res in resolutions:
        sec = parsed.elf.section(res.section)
        if sec.name not in section_patches:
            section_patches[sec.name] = bytearray(
                parsed.elf.section_bytes(sec))
        buf = section_patches[sec.name]
        pos = res.insn_off
        # Rewrite only the immediate field; code/regs/off are preserved.
        buf[pos:pos + BPF_INSN_SIZE] = patch_imm(
            bytes(buf[pos:pos + BPF_INSN_SIZE]), res.value)
        for poison_off in res.poisoned:
            buf[poison_off:poison_off + BPF_INSN_SIZE] = pack_insn(
                BPF_ILLEGAL_OPCODE)

    # 2) merged minimal BTF from the fields that exist on this kernel.
    specs = build_kernel_specs(parsed)
    present_paths = {r.path for r in resolutions if r.exists}
    live_specs = []
    resolved_paths: list[ResolvedPath] = []
    for spec in specs:
        display = spec["root"] + spec["path"]
        if display not in present_paths:
            continue  # entirely-optional missing field: not part of the BTF
        live_specs.append(spec)
        resolved_paths.append(resolve_access(
            kernel_idx, spec["root"], spec["path"], ptr_size_bytes=8))
    if not live_specs:
        raise BpfObjectError(
            "bpf_export_no_fields",
            f"kernel {kernel_id}: no CO-RE field exists; cannot build BTF",
            offset=None)
    merged_btf, manifest = build_merged_btf(
        kernel_idx, resolved_paths, kernel_id=kernel_id,
        probe_ids=None, compute_hash=True)
    consistency = check_relocation_consistency(
        merged_btf, [{**s, "_original": rp.to_dict()}
                     for s, rp in zip(live_specs, resolved_paths)])
    if not consistency["all_relocations_consistent"]:
        raise BpfObjectError(
            "bpf_export_inconsistent",
            "merged BTF failed relocation consistency",
            offset=None, details=consistency)

    # 3) rebuild .BTF.ext with core_relos cleared.
    new_ext = strip_core_relos(parsed.btf_ext.raw)

    replacements: dict[str, bytes] = {
        ".BTF": merged_btf,
        ".BTF.ext": new_ext,
    }
    for name, buf in section_patches.items():
        replacements[name] = bytes(buf)

    exported = rebuild_elf(bytes(out), replacements)
    report = {
        "kernel_id": kernel_id,
        "sections_patched": sorted(section_patches),
        "relocation_count": len(resolutions),
        "optional_missing": [
            {"section": r.section, "path": r.path, "insn_off": r.insn_off}
            for r in resolutions if r.status == "optional_missing"],
        "poisoned_insn_offsets": sorted({
            (r.section, off) for r in resolutions for off in r.poisoned}),
        "merged_btf": manifest.to_dict(),
        "consistency": {
            "all_relocations_consistent":
                consistency["all_relocations_consistent"],
            "comparison_count": len(consistency["comparisons"]),
        },
        "core_relos_cleared": len(parsed.core_relos),
        "size": len(exported),
    }
    return exported, report


def strip_core_relos(ext_raw: bytes) -> bytes:
    """Rebuild a .BTF.ext image with the core_reloc block emptied.

    func_info and line_info descriptor/record bytes are preserved verbatim;
    only the trailing core_reloc length is set to zero and its records removed.
    """
    ext = parse_btf_ext(ext_raw)
    hdr_size = ext.hdr_size
    func_len = _u32(ext_raw, 12)
    line_len = _u32(ext_raw, 20)
    core_header_pos = hdr_size + func_len + line_len
    kept = bytearray(ext_raw[:core_header_pos])
    # core_relo_rec_size (keep 16) + core_relo_len=0
    kept += struct.pack("<II", CORE_RECORD_SIZE, 0)
    return bytes(kept)
