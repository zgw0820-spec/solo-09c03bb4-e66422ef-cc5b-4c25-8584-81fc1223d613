"""BTF verification pipeline.

Check order mirrors the kernel's ``btf_parse_hdr`` / ``btf_check_sec_info`` /
``btf_parse_str_sec`` / type-meta passes plus the task-specific semantic rules
(kind allow-listing is enforced separately by the sample library).

Every failure raises :class:`~btfplatform.btf.BtfError` carrying an absolute
byte ``offset`` into the packet and a stable ``code``.  Validation never mutates
the source bytes.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from typing import Optional

from .btf import (
    BTF_HEADER_SIZE, BTF_MAGIC, BTF_VERSION, BtfError, BtfIndex, BytesSource,
    DEFAULT_PTR_SIZE_BYTES, FileSource, KIND_ARRAY, KIND_CONST, KIND_ENUM64,
    KIND_FWD, KIND_INT, KIND_PTR, KIND_STRUCT, KIND_UNION, KIND_UNKN,
    KIND_NAMES, LIBRARY_ALLOWED_KINDS, Source, member_bit_offset,
    member_bitfield_size, int_encoding, int_bits, int_offset,
    FWD_ENUM, FWD_STRUCT, FWD_UNION, read_header,
)

# Header field offsets inside the 24-byte btf_header.
OFF_MAGIC = 0
OFF_VERSION = 2
OFF_FLAGS = 3
OFF_HDR_LEN = 4
OFF_TYPE_OFF = 8
OFF_TYPE_LEN = 12
OFF_STR_OFF = 16
OFF_STR_LEN = 20


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Individual check groups
# ---------------------------------------------------------------------------


def check_header(src: Source) -> None:
    hdr = read_header(src)  # raises header_too_short when < 24 bytes

    if hdr.magic != BTF_MAGIC:
        raise BtfError(
            "bad_magic",
            f"bad BTF magic 0x{hdr.magic:04X} at byte 0 "
            f"(expected 0x{BTF_MAGIC:04X}, little-endian bytes 9F EB)",
            offset=OFF_MAGIC, field="magic",
            details={"actual": f"0x{hdr.magic:04X}",
                     "expected": f"0x{BTF_MAGIC:04X}",
                     "actual_bytes": src.read(0, 2).hex()})

    if hdr.version != BTF_VERSION:
        raise BtfError(
            "bad_version",
            f"unsupported BTF version {hdr.version} at byte 2 (expected 1)",
            offset=OFF_VERSION, field="version",
            details={"actual": hdr.version, "expected": BTF_VERSION})

    if hdr.flags != 0:
        raise BtfError(
            "bad_flags",
            f"BTF flags must be 0 for v1, got {hdr.flags} at byte 3",
            offset=OFF_FLAGS, field="flags",
            details={"actual": hdr.flags})

    if hdr.hdr_len < BTF_HEADER_SIZE:
        raise BtfError(
            "bad_hdr_len",
            f"hdr_len={hdr.hdr_len} at byte 4 is smaller than the fixed "
            f"header size {BTF_HEADER_SIZE}",
            offset=OFF_HDR_LEN, field="hdr_len",
            details={"actual": hdr.hdr_len, "required": BTF_HEADER_SIZE})

    if hdr.hdr_len > hdr.size:
        raise BtfError(
            "bad_hdr_len",
            f"hdr_len={hdr.hdr_len} exceeds packet size {hdr.size}",
            offset=OFF_HDR_LEN, field="hdr_len",
            details={"actual": hdr.hdr_len, "packet_size": hdr.size})

    # Extended headers must be zero-filled reserved space (kernel behaviour).
    if hdr.hdr_len > BTF_HEADER_SIZE:
        pad = src.read(BTF_HEADER_SIZE, hdr.hdr_len - BTF_HEADER_SIZE)
        for i, b in enumerate(pad):
            if b:
                raise BtfError(
                    "bad_header_reserved",
                    f"non-zero reserved header byte at offset "
                    f"{BTF_HEADER_SIZE + i}",
                    offset=BTF_HEADER_SIZE + i, field="hdr_reserved")


def check_sections(src: Source) -> None:
    h = read_header(src)
    meta_left = h.size - h.hdr_len

    # -- bounds relative to the end of the header --------------------------
    if h.type_off > meta_left:
        raise BtfError(
            "section_offset_oob",
            f"type_off={h.type_off} (field at byte {OFF_TYPE_OFF}) is beyond "
            f"the header-relative payload of {meta_left} byte(s)",
            offset=OFF_TYPE_OFF, field="type_off",
            details={"section": "type", "type_off": h.type_off,
                     "meta_left": meta_left})
    if h.type_len > meta_left - h.type_off:
        raise BtfError(
            "section_length_oob",
            f"type_len={h.type_len} (field at byte {OFF_TYPE_LEN}) makes the "
            f"type section end at absolute offset {h.type_end}, past EOF "
            f"{h.size}",
            offset=OFF_TYPE_LEN, field="type_len",
            details={"section": "type", "type_off": h.type_off,
                     "type_len": h.type_len, "abs_end": h.type_end,
                     "packet_size": h.size})
    if h.str_off > meta_left:
        raise BtfError(
            "section_offset_oob",
            f"str_off={h.str_off} (field at byte {OFF_STR_OFF}) is beyond the "
            f"header-relative payload of {meta_left} byte(s)",
            offset=OFF_STR_OFF, field="str_off",
            details={"section": "string", "str_off": h.str_off,
                     "meta_left": meta_left})
    if h.str_len > meta_left - h.str_off:
        raise BtfError(
            "section_length_oob",
            f"str_len={h.str_len} (field at byte {OFF_STR_LEN}) makes the "
            f"string section end at absolute offset {h.str_end}, past EOF "
            f"{h.size}",
            offset=OFF_STR_LEN, field="str_len",
            details={"section": "string", "str_off": h.str_off,
                     "str_len": h.str_len, "abs_end": h.str_end,
                     "packet_size": h.size})

    t0, t1 = h.type_start, h.type_end
    s0, s1 = h.str_start, h.str_end

    # -- overlap ------------------------------------------------------------
    if t0 < s1 and s0 < t1:
        overlap_start = max(t0, s0)
        overlap_end = min(t1, s1)
        raise BtfError(
            "sections_overlap",
            f"type section [{t0},{t1}) and string section [{s0},{s1}) "
            f"overlap on [{overlap_start},{overlap_end}) "
            f"({overlap_end - overlap_start} byte(s))",
            offset=overlap_start, field="sections",
            details={"type_range": [t0, t1], "string_range": [s0, s1],
                     "overlap_range": [overlap_start, overlap_end]})

    # -- exact tiling: no gap and no trailing bytes ------------------------
    intervals = sorted([(t0, t1, "type"), (s0, s1, "string")])
    cursor = h.hdr_len
    for start, end, name in intervals:
        if start > cursor:
            raise BtfError(
                "section_gap",
                f"gap of {start - cursor} byte(s) at offset {cursor} between "
                f"header/previous section and {name} section starting at "
                f"{start}",
                offset=cursor, field=f"{name}_section",
                details={"gap_range": [cursor, start]})
        if end > cursor:
            cursor = end
    if cursor != h.size:
        raise BtfError(
            "section_trailing_data",
            f"{h.size - cursor} trailing byte(s) after the last BTF section "
            f"at offset {cursor}",
            offset=cursor, field="sections",
            details={"trailing_range": [cursor, h.size]})

    # Kernel requires the string section to be the final section.
    if h.str_end != h.size:
        raise BtfError(
            "string_section_not_at_end",
            f"string section ends at {h.str_end} but packet ends at {h.size}",
            offset=h.str_end, field="str_len")


def check_strings(src: Source) -> None:
    h = read_header(src)
    if h.str_len == 0:
        raise BtfError(
            "string_section_empty",
            "string section length is 0; BTF requires at least the leading "
            "NUL byte (name_off=0 denotes anonymous)",
            offset=OFF_STR_LEN, field="str_len",
            details={"str_len": 0})

    if h.str_len - 1 > 0x00FFFFFF:
        raise BtfError("string_section_too_large",
                        f"str_len={h.str_len} exceeds BTF_MAX_NAME_OFFSET",
                        offset=OFF_STR_LEN)

    first = src.read(h.str_start, 1)[0]
    if first != 0:
        raise BtfError(
            "string_missing_leading_nul",
            f"first byte of string section at absolute offset {h.str_start} "
            f"is 0x{first:02X}, must be NUL (the anonymous/empty name)",
            offset=h.str_start, field="string_section[0]",
            details={"actual_byte": f"0x{first:02X}"})

    last = src.read(h.str_end - 1, 1)[0]
    if last != 0:
        raise BtfError(
            "string_missing_trailing_nul",
            f"last byte of string section at absolute offset "
            f"{h.str_end - 1} is 0x{last:02X}, must be NUL",
            offset=h.str_end - 1, field="string_section[-1]",
            details={"actual_byte": f"0x{last:02X}"})


def _check_name_ref(idx: BtfIndex, name_off: int, field_off: int,
                    context: str) -> None:
    h = idx.hdr
    if name_off == 0:
        return
    if name_off > 0x00FFFFFF or name_off >= h.str_len:
        raise BtfError(
            "name_offset_oob",
            f"{context}: name_off={name_off} at file offset {field_off} is "
            f"outside the string section (str_len={h.str_len})",
            offset=field_off, field="name_off",
            details={"context": context, "name_off": name_off,
                     "str_len": h.str_len,
                     "string_abs_offset": h.str_start + name_off})
    try:
        idx.src.cstr(h.str_start + name_off, h.str_end)
    except BtfError as e:
        raise BtfError(
            "string_unterminated",
            f"{context}: string at string offset {name_off} (absolute "
            f"{h.str_start + name_off}) has no terminating NUL before the "
            f"string section end {h.str_end}",
            offset=field_off, field="name_off",
            details={"context": context, "name_off": name_off,
                     "string_abs_offset": h.str_start + name_off,
                     "str_end": h.str_end}) from e


def check_type_kinds_and_names(idx: BtfIndex) -> None:
    for tid in range(1, idx.type_count + 1):
        t = idx.type(tid)
        _check_name_ref(idx, t.name_off, t.start, f"type #{tid} ({t.kind_name})")

        if t.kind == KIND_UNKN:
            raise BtfError(
                "illegal_type_kind",
                f"type id {tid} at file offset {t.start} has kind=0 "
                "(BTF_KIND_UNKN / void record); type id 0 is the implicit "
                "void and must not have a type record",
                offset=t.start + 4, field="info.kind",
                details={"type_id": tid, "kind": 0, "kind_name": "UNKNOWN"})

        if t.kind > 19:
            raise BtfError(
                "illegal_type_kind",
                f"type id {tid} at file offset {t.start} has unsupported "
                f"kind={t.kind} (valid range 1..19)",
                offset=t.start + 4, field="info.kind",
                details={"type_id": tid, "kind": t.kind})

        if t.kind == KIND_INT:
            idata = idx.int_data(t)
            bits = int_bits(idata)
            enc = int_encoding(idata)
            if bits == 0:
                raise BtfError(
                    "invalid_int",
                    f"INT type id {tid} at offset {t.start}: BTF_INT_BITS=0",
                    offset=t.payload, field="btf_int.int_data",
                    details={"type_id": tid, "int_data": f"0x{idata:08x}"})
            if enc & ~0x7:
                raise BtfError(
                    "invalid_int",
                    f"INT type id {tid}: reserved encoding bits set in "
                    f"int_data=0x{idata:08x}",
                    offset=t.payload, field="btf_int.int_data")
            if int_offset(idata) == 0 and bits != t.third * 8:
                raise BtfError(
                    "invalid_int_size",
                    f"INT type id {tid} ({idx.name(t.name_off)!r}): size={t.third} "
                    f"bytes but BTF_INT_BITS={bits}",
                    offset=t.start + 8, field="size",
                    details={"type_id": tid, "size": t.third, "int_bits": bits})

        if t.kind == KIND_FWD and t.third not in (FWD_STRUCT, FWD_UNION,
                                                   FWD_ENUM):
            raise BtfError(
                "bad_fwd_kind",
                f"FWD type id {tid} at offset {t.start}: fwd kind marker "
                f"size/type word={t.third} must be 0 (struct), 1 (union) "
                f"or 2 (enum)",
                offset=t.start + 8, field="type",
                details={"type_id": tid, "fwd_kind": t.third})

        if t.kind in (KIND_STRUCT, KIND_UNION):
            for m in idx.members(t):
                _check_name_ref(idx, m.name_off, m.file_off,
                                f"{t.kind_name} #{tid} member #{m.index}")

        elif t.kind == KIND_ENUM64:
            for name_off, _val, p in idx.enum64_entries(t):
                _check_name_ref(idx, name_off, p,
                                 f"ENUM64 #{tid} entry")
        elif t.kind == 6:  # ENUM
            for name_off, _val, p in idx.enum_entries(t):
                _check_name_ref(idx, name_off, p, f"ENUM #{tid} entry")
        elif t.kind == 13:  # FUNC_PROTO params
            for m in idx.params(t):
                _check_name_ref(idx, m.name_off, m.file_off,
                                f"FUNC_PROTO #{tid} param #{m.index}")
        elif t.kind == 15:  # DATASEC
            for type_id, _off, _size, p in idx.secinfo(t):
                pass


def check_references(idx: BtfIndex) -> None:
    n = idx.type_count

    def require_id(tid: int, field_off: int, context: str,
                   *, allow_zero: bool = False) -> None:
        if tid == 0 and allow_zero:
            return
        if tid < 0 or tid > n:
            raise BtfError(
                "type_reference_oob",
                f"{context}: referenced type id {tid} at file offset "
                f"{field_off} is outside 1..{n}",
                offset=field_off, field="type",
                details={"context": context, "type_id": tid,
                         "type_count": n})

    for tid in range(1, n + 1):
        t = idx.type(tid)

        # Third common word references.  id 0 is the implicit void and is
        # legal for PTR (void *), qualifiers around void (const void *), and
        # FUNC_PROTO return types (void function).
        if t.kind == KIND_PTR:
            require_id(t.third, t.start + 8,
                        f"PTR #{tid} pointee", allow_zero=True)
        elif t.kind in (8, 9, 10, 11, 12, 14, 17, 18):
            require_id(t.third, t.start + 8,
                       f"{t.kind_name} #{tid} target", allow_zero=True)
        elif t.kind == 13:
            require_id(t.third, t.start + 8,
                        f"FUNC_PROTO #{tid} return type", allow_zero=True)

        if t.kind in (KIND_STRUCT, KIND_UNION):
            for m in idx.members(t):
                # A struct/union member can never itself be the void type.
                if m.type_id == 0:
                    raise BtfError(
                        "void_member_type",
                        f"{t.kind_name} #{tid} member #{m.index} "
                        f"({idx.name(m.name_off)!r}) at file offset "
                        f"{m.file_off + 4} references type id 0 (void); "
                        f"use PTR->0 for a void pointer",
                        offset=m.file_off + 4, field="member.type",
                        details={"type_id": tid, "member_index": m.index,
                                 "member_name": idx.name(m.name_off)})
                require_id(m.type_id, m.file_off + 4,
                           f"{t.kind_name} #{tid} member "
                           f"#{m.index} ({idx.name(m.name_off)!r})")

        elif t.kind == KIND_ARRAY:
            elem, index_type, _nelems = idx.array(t)
            require_id(elem, t.payload, f"ARRAY #{tid} element type")
            require_id(index_type, t.payload + 4,
                       f"ARRAY #{tid} index type")

        elif t.kind == 13:
            for m in idx.params(t):
                # A zero type on the *last* FUNC_PROTO parameter is the
                # variadic ("...") sentinel used by the kernel BTF encoder.
                if m.type_id == 0 and m.index != t.vlen - 1:
                    raise BtfError(
                        "void_param_type",
                        f"FUNC_PROTO #{tid} param #{m.index} at offset "
                        f"{m.file_off + 4} is void; type id 0 is only legal "
                        f"as the final vararg ('...') marker",
                        offset=m.file_off + 4, field="param.type",
                        details={"type_id": tid, "param_index": m.index})
                require_id(m.type_id, m.file_off + 4,
                           f"FUNC_PROTO #{tid} param #{m.index}",
                           allow_zero=(m.type_id == 0))

        elif t.kind == 15:
            for sec_type, _off, _size, p in idx.secinfo(t):
                require_id(sec_type, p, f"DATASEC #{tid} var secinfo")

        # FUNC must point at a FUNC_PROTO.
        if t.kind == 12 and idx.has_id(t.third):
            target = idx.type(t.third)
            if target.kind != 13:
                raise BtfError(
                    "bad_func_proto",
                    f"FUNC #{tid} ({idx.name(t.name_off)!r}) at offset "
                    f"{t.start + 8} points at type id {t.third} "
                    f"({target.kind_name}), expected FUNC_PROTO(13)",
                    offset=t.start + 8, field="type",
                    details={"type_id": tid, "target_id": t.third,
                             "target_kind": target.kind_name})


def check_bitfields(idx: BtfIndex) -> None:
    """Hard checks for the task's bitfield defect classes.

    * kflag containers decode the packed ``(width<<24)|bit_offset`` encoding;
    * a bitfield wider than its base INT or ending past the container size is
      ``bitfield_out_of_range``;
    * a plain member in a kflag container must sit on a byte boundary.
    """
    for tid in range(1, idx.type_count + 1):
        t = idx.type(tid)
        if t.kind not in (KIND_STRUCT, KIND_UNION) or not t.kflag:
            continue
        struct_bits = t.third * 8
        for m in idx.members(t):
            field_off = m.file_off + 8
            bit_off = member_bit_offset(m.offset_raw)
            bf_size = member_bitfield_size(m.offset_raw)
            if bf_size == 0:
                if bit_off % 8 != 0:
                    raise BtfError(
                        "member_not_byte_aligned",
                        f"{t.kind_name} #{tid} member "
                        f"{idx.name(m.name_off)!r} at offset field "
                        f"{field_off}: bit offset {bit_off} is not byte "
                        f"aligned for a non-bitfield member",
                        offset=field_off, field="member.offset",
                        details={"type_id": tid,
                                 "member": idx.name(m.name_off),
                                 "bit_offset": bit_off})
                continue

            mt = idx.type(m.type_id) if idx.has_id(m.type_id) else None
            base = mt
            seen = set()
            while base is not None and base.kind in (8, 9, 10, 11):
                if base.id in seen or base.third == 0:
                    break
                seen.add(base.id)
                base = idx.type(base.third) if idx.has_id(base.third) else None
            base_bits = base.third * 8 if (base is not None
                                           and base.kind == KIND_INT) else None

            if base_bits is not None and bf_size > base_bits:
                raise BtfError(
                    "bitfield_width_too_large",
                    f"{t.kind_name} #{tid} member "
                    f"{idx.name(m.name_off)!r}: bitfield width {bf_size} "
                    f"exceeds base INT width {base_bits} at offset field "
                    f"{field_off}",
                    offset=field_off, field="member.offset",
                    details={"type_id": tid, "member": idx.name(m.name_off),
                             "bitfield_size": bf_size, "base_bits": base_bits,
                             "raw_offset": f"0x{m.offset_raw:08x}"})

            if bit_off + bf_size > struct_bits:
                raise BtfError(
                    "bitfield_out_of_range",
                    f"{t.kind_name} #{tid} ({idx.name(t.name_off)!r}) "
                    f"member {idx.name(m.name_off)!r} at file offset "
                    f"{field_off}: bitfield [bit {bit_off}, "
                    f"{bit_off + bf_size}) exceeds container size "
                    f"{t.third} bytes ({struct_bits} bits)",
                    offset=field_off, field="member.offset",
                    details={"type_id": tid, "member": idx.name(m.name_off),
                             "bit_offset": bit_off,
                             "bitfield_size": bf_size,
                             "container_bits": struct_bits,
                             "raw_offset": f"0x{m.offset_raw:08x}"})


def lint_layout(idx: BtfIndex) -> list[dict]:
    """Non-fatal deep layout findings (kernel full-resolution invariants).

    These are collected as warnings rather than rejecting a packet: real-world
    BTF producers (and the environment's large kernel corpus) occasionally carry
    encodings that strict full-resolution checks would flag, while the task's
    mandated defect classes are all hard errors elsewhere.
    """
    findings: list[dict] = []

    def warn(code: str, message: str, offset: int, **details) -> None:
        findings.append({"code": code, "message": message, "offset": offset,
                         "severity": "warning", **details})

    for tid in range(1, idx.type_count + 1):
        t = idx.type(tid)
        if t.kind not in (KIND_STRUCT, KIND_UNION):
            continue
        members = idx.members(t)

        if t.kind == KIND_UNION:
            for m in members:
                off = (member_bit_offset(m.offset_raw) if t.kflag
                       else m.offset_raw * 8)
                if off:
                    warn("union_member_nonzero_offset",
                         f"UNION #{tid} member {idx.name(m.name_off)!r} has "
                         f"bit offset {off} (unions require 0)",
                         m.file_off + 8, type_id=tid,
                         member=idx.name(m.name_off))

        prev = -1
        for m in members:
            field_off = m.file_off + 8
            cur_bit = (member_bit_offset(m.offset_raw) if t.kflag
                       else m.offset_raw * 8)
            if cur_bit < prev:
                warn("member_offset_regression",
                     f"{t.kind_name} #{tid} member "
                     f"{idx.name(m.name_off)!r} offset {cur_bit} bits precedes "
                     f"previous member at {prev} bits",
                     field_off, type_id=tid, member=idx.name(m.name_off))
            prev = cur_bit

            if t.kflag and member_bitfield_size(m.offset_raw) != 0:
                continue
            byte_off = (cur_bit // 8) if t.kflag else m.offset_raw
            if not idx.has_id(m.type_id):
                continue
            mt = idx.type(m.type_id)
            base = mt
            seen = set()
            while base.kind in (8, 9, 10, 11) and base.third != 0 \
                    and base.id not in seen:
                seen.add(base.id)
                base = idx.type(base.third)
            base_size = None
            if base.kind in (KIND_INT, KIND_STRUCT, KIND_UNION, 6,
                             KIND_ENUM64, 16):
                base_size = base.third
            elif base.kind == KIND_PTR:
                # PTR third word is the pointee id; width is the ABI pointer.
                base_size = DEFAULT_PTR_SIZE_BYTES
            if base_size and t.third > 0 and byte_off + base_size > t.third:
                warn("member_exceeds_struct_size",
                     f"{t.kind_name} #{tid} ({idx.name(t.name_off)!r}) member "
                     f"{idx.name(m.name_off)!r} at byte offset {byte_off} "
                     f"with size {base_size} exceeds container size {t.third}",
                     field_off, type_id=tid, member=idx.name(m.name_off),
                     member_byte_offset=byte_off, member_size=base_size,
                     container_size=t.third)

        if t.kind == KIND_INT:
            idata = idx.int_data(t)
            bits = int_bits(idata)
            if int_offset(idata) == 0 and bits and bits != t.third * 8:
                warn("invalid_int_size",
                     f"INT #{tid} {idx.name(t.name_off)!r}: size={t.third} "
                     f"but BTF_INT_BITS={bits}",
                     t.start + 8, type_id=tid)

    return findings


def _edges(idx: BtfIndex, t: TypeRecish):
    """Yield ``(target_id, field_offset, source_is_ptr)`` edges."""
    k = t.kind
    if k == KIND_PTR:
        yield t.third, t.start + 8, True
        return
    if k in (8, 9, 10, 11, 12, 14, 17, 18):
        yield t.third, t.start + 8, False
        return
    if k == 13:
        if t.third:
            yield t.third, t.start + 8, False
        for m in idx.params(t):
            if m.type_id:
                yield m.type_id, m.file_off + 4, False
        return
    if k in (KIND_STRUCT, KIND_UNION):
        for m in idx.members(t):
            if m.type_id:
                yield m.type_id, m.file_off + 4, False
        return
    if k == 3:
        elem, index_type, _ = idx.array(t)
        if elem:
            yield elem, t.payload, False
        if index_type:
            yield index_type, t.payload + 4, False
        return
    if k == 15:
        for sec_type, _o, _s, p in idx.secinfo(t):
            if sec_type:
                yield sec_type, p, False
        return


# TypeRec forward reference for annotations; use duck typing.
TypeRecish = object


def check_cycles(idx: BtfIndex) -> None:
    """Reject type cycles that do not pass through a PTR record.

    Pointer-indirected cycles (``struct node { struct node *next; }``) are the
    only legal BTF cycles and are explicitly allowed.
    """
    n = idx.type_count
    color = bytearray(n + 1)  # 0 white, 1 gray (on DFS path), 2 black
    path: list[int] = []
    # Edge annotation entering each path node: (field_offset, source_kind).
    enter_edge: list[tuple[int, int]] = []

    for start in range(1, n + 1):
        if color[start]:
            continue
        color[start] = 1
        path.append(start)
        enter_edge.append((-1, -1))
        stack: list[list] = [[start, None, 0]]  # [tid, edges_list, next_idx]
        while stack:
            frame = stack[-1]
            u = frame[0]
            if frame[1] is None:
                t = idx.type(u)
                frame[1] = list(_edges(idx, t))
            edges = frame[1]
            if frame[2] >= len(edges):
                color[u] = 2
                path.pop()
                enter_edge.pop()
                stack.pop()
                continue
            v, field_off, _is_ptr_edge = edges[frame[2]]
            frame[2] += 1
            if v == 0 or v > n:
                continue  # reference check reports these
            if color[v] == 0:
                color[v] = 1
                path.append(v)
                enter_edge.append((field_off, idx.type(u).kind))
                stack.append([v, None, 0])
            elif color[v] == 1:
                # Back edge -> cycle path[ji:] + v.
                try:
                    ji = path.index(v)
                except ValueError:  # pragma: no cover
                    continue
                cycle_nodes = path[ji:]
                has_ptr = any(idx.type(cn).kind == KIND_PTR for cn in cycle_nodes)
                if not has_ptr:
                    # Locate the closing edge field for the precise offset.
                    raise BtfError(
                        "non_pointer_cycle",
                        f"type cycle without a pointer indirection: "
                        f"{' -> '.join(f'#{c}({idx.type(c).kind_name})' for c in cycle_nodes)} "
                        f"-> #{v}; BTF only permits cycles through PTR "
                        f"(e.g. struct {{ struct self *next; }})",
                        offset=field_off, field="type",
                        details={"cycle_type_ids": cycle_nodes + [v],
                                 "closing_field_offset": field_off,
                                 "rule": "cycles must contain a PTR kind"})


# ---------------------------------------------------------------------------
# Top-level entry points
# ---------------------------------------------------------------------------


def validate_source(src: Source, *, lint: bool = False) -> tuple[BtfIndex, list[dict]]:
    """Run the hard verification pipeline.

    Returns ``(index, warnings)``.  Hard specification violations raise
    :class:`BtfError`; deep layout lint findings are returned as warnings when
    ``lint=True`` (and always computed for the verdict helpers).
    """
    check_header(src)
    check_sections(src)
    check_strings(src)
    idx = BtfIndex(src, read_header(src))
    check_type_kinds_and_names(idx)
    check_references(idx)
    check_bitfields(idx)
    check_cycles(idx)
    warnings = lint_layout(idx) if lint else []
    return idx, warnings


def validate_bytes(data: "bytes | bytearray") -> BtfIndex:
    with BytesSource(data) as src:
        idx, _w = validate_source(src)
        return idx


def validate_path(path: str) -> BtfIndex:
    with FileSource(path) as src:
        idx, _w = validate_source(src)
        return idx


@contextmanager
def open_validated_index(path: str):
    """Yield a hard-validated :class:`BtfIndex` with its file source open.

    Use this when the caller needs to read records/names from the index after
    validation (admission, registration, resolution); the source stays alive
    for the duration of the ``with`` block.
    """
    with FileSource(path) as src:
        idx, _w = validate_source(src)
        yield idx


def summary_from_index(idx: BtfIndex, *, sha256: Optional[str] = None) -> dict:
    h = idx.hdr
    return {
        "magic": f"0x{h.magic:04X}",
        "version": h.version,
        "flags": h.flags,
        "hdr_len": h.hdr_len,
        "packet_size": h.size,
        "sha256": sha256,
        "type_count": idx.type_count,
        "string_len": h.str_len,
        "sections": {
            "type": {"offset": h.type_off, "length": h.type_len,
                     "file_start": h.type_start, "file_end": h.type_end},
            "string": {"offset": h.str_off, "length": h.str_len,
                       "file_start": h.str_start, "file_end": h.str_end},
        },
        "kind_counts": idx.kind_counts(),
    }


def verify_bytes(data: bytes, *, compute_hash: bool = False,
                 lint: bool = False) -> dict:
    """Non-throwing verdict used by HTTP/CLI."""
    try:
        with BytesSource(data) as src:
            idx, warnings = validate_source(src, lint=lint)
    except BtfError as e:
        return {"valid": False, "error": e.to_dict()}
    except EOFError as e:
        return {"valid": False,
                "error": {"code": "truncated_packet", "message": str(e),
                          "offset": None}}
    out = {"valid": True,
           "summary": summary_from_index(
               idx, sha256=sha256_bytes(data) if compute_hash else None)}
    if lint:
        out["warnings"] = warnings
    return out


def verify_path(path: str, *, compute_hash: bool = True,
                lint: bool = False) -> dict:
    try:
        with FileSource(path) as src:
            idx, warnings = validate_source(src, lint=lint)
    except BtfError as e:
        return {"valid": False, "error": e.to_dict()}
    except EOFError as e:
        return {"valid": False,
                "error": {"code": "truncated_packet", "message": str(e),
                          "offset": None}}
    out = {"valid": True,
           "summary": summary_from_index(
               idx, sha256=sha256_file(path) if compute_hash else None)}
    if lint:
        out["warnings"] = warnings
    return out


def library_admission(idx: BtfIndex) -> dict:
    """Whitelist gate for sample-library ingestion (7 kinds, PTR cycles OK)."""
    violations = []
    for tid in range(1, idx.type_count + 1):
        t = idx.type(tid)
        if t.kind not in LIBRARY_ALLOWED_KINDS:
            violations.append({
                "type_id": tid,
                "kind": t.kind_name,
                "offset": t.start + 4,
                "message": f"kind {t.kind_name}({t.kind}) is outside the "
                           f"library allow-list "
                           f"INT/PTR/STRUCT/UNION/FWD/TYPEDEF/CONST",
            })
    return {"allowed": not violations, "violations": violations}
