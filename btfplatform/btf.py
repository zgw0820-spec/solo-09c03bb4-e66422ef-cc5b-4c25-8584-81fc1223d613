"""Core BTF v1 binary model: constants, bounded sources, compact index, writer.

All multi-byte integers are little-endian, matching the on-wire BTF format
(``BTF_MAGIC = 0xEB9F`` stored as ``9F EB``).

The parser is deliberately memory-frugal: a :class:`BtfIndex` keeps only compact
``array('I')`` tables (record start / raw info / raw third word / payload
start) instead of a Python object per type.  Field payloads and strings are read
on demand through a :class:`Source`, so a 32 MiB packet never gets duplicated
into a giant ``bytes`` object by the service path.
"""

from __future__ import annotations

import array
import os
import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional, Sequence

# ---------------------------------------------------------------------------
# Constants (include/uapi/linux/btf.h, stable through Linux 7.0)
# ---------------------------------------------------------------------------

BTF_MAGIC = 0xEB9F
BTF_MAGIC_BYTES = b"\x9f\xeb"
BTF_VERSION = 1
BTF_HEADER_SIZE = 24

BTF_MAX_TYPE = 0x000FFFFF
BTF_MAX_NAME_OFFSET = 0x00FFFFFF
BTF_MAX_VLEN = 0xFFFF

KIND_UNKN = 0
KIND_INT = 1
KIND_PTR = 2
KIND_ARRAY = 3
KIND_STRUCT = 4
KIND_UNION = 5
KIND_ENUM = 6
KIND_FWD = 7
KIND_TYPEDEF = 8
KIND_VOLATILE = 9
KIND_CONST = 10
KIND_RESTRICT = 11
KIND_FUNC = 12
KIND_FUNC_PROTO = 13
KIND_VAR = 14
KIND_DATASEC = 15
KIND_FLOAT = 16
KIND_DECL_TAG = 17
KIND_TYPE_TAG = 18
KIND_ENUM64 = 19
KIND_MAX = 19

KIND_NAMES = {
    0: "UNKNOWN",
    1: "INT",
    2: "PTR",
    3: "ARRAY",
    4: "STRUCT",
    5: "UNION",
    6: "ENUM",
    7: "FWD",
    8: "TYPEDEF",
    9: "VOLATILE",
    10: "CONST",
    11: "RESTRICT",
    12: "FUNC",
    13: "FUNC_PROTO",
    14: "VAR",
    15: "DATASEC",
    16: "FLOAT",
    17: "DECL_TAG",
    18: "TYPE_TAG",
    19: "ENUM64",
}

#: Kinds accepted when a sample is uploaded / selected into the sample library.
LIBRARY_ALLOWED_KINDS = frozenset(
    {KIND_INT, KIND_PTR, KIND_STRUCT, KIND_UNION, KIND_FWD,
     KIND_TYPEDEF, KIND_CONST}
)

#: Modifier / alias kinds that path resolution transparently penetrates.
TRANSPARENT_KINDS = frozenset(
    {KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT}
)
COMPOSITE_KINDS = frozenset({KIND_STRUCT, KIND_UNION})
SCALAR_LEAF_KINDS = frozenset({KIND_INT, KIND_PTR})

FWD_STRUCT = 0
FWD_UNION = 1
FWD_ENUM = 2

#: The platform scope of this service is 64-bit little-endian BTF v1; BTF does
#: not store a per-PTR width, so pointer terminals are 8 bytes / 64 bits.
DEFAULT_PTR_SIZE_BYTES = 8

# INT int_data bit layout
INT_ENCODING_SIGNED = 1 << 0
INT_ENCODING_CHAR = 1 << 1
INT_ENCODING_BOOL = 1 << 2


def info_kind(info: int) -> int:
    return (info >> 24) & 0x1F


def info_vlen(info: int) -> int:
    return info & 0xFFFF


def info_kflag(info: int) -> bool:
    return bool(info >> 31)


def make_info(kind: int, vlen: int = 0, kflag: bool = False) -> int:
    return ((1 if kflag else 0) << 31) | ((kind & 0x1F) << 24) | (vlen & 0xFFFF)


def member_bit_offset(raw_offset: int) -> int:
    return raw_offset & 0x00FFFFFF


def member_bitfield_size(raw_offset: int) -> int:
    return raw_offset >> 24


def int_encoding(int_data: int) -> int:
    return (int_data & 0x0F000000) >> 24


def int_offset(int_data: int) -> int:
    return (int_data & 0x00FF0000) >> 16


def int_bits(int_data: int) -> int:
    return int_data & 0x000000FF


def make_int_data(bits: int, encoding: int = 0, offset: int = 0) -> int:
    return ((encoding & 0x0F) << 24) | ((offset & 0xFF) << 16) | (bits & 0xFF)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class BtfError(Exception):
    """A byte-precise BTF verification / parsing error.

    ``offset`` is an absolute byte offset inside the BTF packet whenever the
    failure can be located; ``code`` is a stable machine-readable reason code;
    ``details`` carries structured context (field names, ranges, candidates).
    """

    def __init__(self, code: str, message: str, offset: Optional[int] = None,
                 *, field: Optional[str] = None, details: Optional[dict] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset
        self.field = field
        self.details = details or {}

    def to_dict(self) -> dict:
        d = {
            "code": self.code,
            "message": self.message,
            "offset": self.offset,
        }
        if self.field is not None:
            d["field"] = self.field
        if self.details:
            d.update(self.details)
        return d

    def __str__(self) -> str:  # pragma: no cover - debugging convenience
        loc = f"@offset {self.offset}" if self.offset is not None else ""
        return f"[{self.code}] {self.message} {loc}".rstrip()


# ---------------------------------------------------------------------------
# Bounded byte sources (never duplicate the whole packet in the service path)
# ---------------------------------------------------------------------------


class Source:
    """Random-access read interface over a BTF packet."""

    def u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.read(off, 2))[0]

    def u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.read(off, 4))[0]

    def read(self, off: int, n: int) -> bytes:
        raise NotImplementedError

    def cstr(self, off: int, limit: int) -> bytes:
        """Read a NUL-terminated C string starting at ``off``.

        The search is bounded by ``limit`` bytes (typically the string section
        end).  Raises :class:`BtfError` with ``string_unterminated`` if no NUL
        is found inside the bound.
        """
        raise NotImplementedError

    def close(self) -> None:
        pass

    def __enter__(self) -> "Source":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class BytesSource(Source):
    def __init__(self, data: bytes | bytearray | memoryview):
        if isinstance(data, memoryview):
            self._mv = data
            self._data = None
        else:
            self._data = bytes(data)
            self._mv = memoryview(self._data)
        self.size = len(self._mv)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise EOFError(f"read beyond source: off={off} n={n} size={self.size}")
        return bytes(self._mv[off:off + n])

    def cstr(self, off: int, limit: int) -> bytes:
        end = off
        hard = min(limit, self.size)
        while end < hard and self._mv[end] != 0:
            end += 1
        if end >= hard or end >= self.size:
            raise BtfError("string_unterminated",
                           "string is not NUL-terminated within its section",
                           offset=off)
        return bytes(self._mv[off:end])


class FileSource(Source):
    """File-backed source using ``pread`` (no mmap, so file pages stay out of
    the process RSS accounting and the packet is never copied into heap)."""

    def __init__(self, path: str):
        self.path = path
        self.fd = os.open(path, os.O_RDONLY)
        self.size = os.fstat(self.fd).st_size

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise EOFError(f"read beyond file: off={off} n={n} size={self.size}")
        chunks = []
        remaining = n
        cur = off
        while remaining:
            chunk = os.pread(self.fd, remaining, cur)
            if not chunk:
                raise EOFError("short pread")
            chunks.append(chunk)
            cur += len(chunk)
            remaining -= len(chunk)
        return b"".join(chunks) if len(chunks) > 1 else chunks[0]

    def cstr(self, off: int, limit: int) -> bytes:
        end = off
        hard = min(limit, self.size)
        # Read in small chunks: BTF names are short identifiers and reading a
        # full 64 KiB block per name would amplify I/O ~1000x on big files.
        scan = off
        while scan < hard:
            chunk = os.pread(self.fd, min(256, hard - scan), scan)
            if not chunk:
                break
            nul = chunk.find(b"\x00")
            if nul >= 0:
                end = scan + nul
                if end >= hard:
                    raise BtfError("string_unterminated",
                                   "string is not NUL-terminated within its section",
                                   offset=off)
                return self.read(off, end - off)
            scan += len(chunk)
            if len(chunk) < 256:
                break
        raise BtfError("string_unterminated",
                       "string is not NUL-terminated within its section",
                       offset=off)

    def close(self) -> None:
        if getattr(self, "fd", -1) >= 0:
            os.close(self.fd)
            self.fd = -1


def open_source(data: "bytes | bytearray | memoryview | str | os.PathLike") -> Source:
    if isinstance(data, (str, os.PathLike)):
        return FileSource(os.fspath(data))
    return BytesSource(data)


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BtfHeader:
    magic: int
    version: int
    flags: int
    hdr_len: int
    type_off: int
    type_len: int
    str_off: int
    str_len: int
    size: int

    @property
    def base(self) -> int:
        """Absolute offset of the first byte after the header."""
        return self.hdr_len

    @property
    def type_start(self) -> int:
        return self.hdr_len + self.type_off

    @property
    def type_end(self) -> int:
        return self.type_start + self.type_len

    @property
    def str_start(self) -> int:
        return self.hdr_len + self.str_off

    @property
    def str_end(self) -> int:
        return self.str_start + self.str_len


def read_header(src: Source) -> BtfHeader:
    if src.size < BTF_HEADER_SIZE:
        # Caller (validator) turns this into the precise header_too_short error.
        raise BtfError(
            "header_too_short",
            f"BTF header is {src.size} bytes, need at least {BTF_HEADER_SIZE}",
            offset=src.size, field="btf_header",
            details={"actual_size": src.size, "required": BTF_HEADER_SIZE})
    magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = \
        struct.unpack("<HBBIIIII", src.read(0, BTF_HEADER_SIZE))
    return BtfHeader(magic, version, flags, hdr_len, type_off, type_len,
                     str_off, str_len, src.size)


# ---------------------------------------------------------------------------
# Compact type index + on-demand views
# ---------------------------------------------------------------------------


@dataclass
class MemberRec:
    index: int          # 0-based member index inside its parent
    name_off: int       # offset into string section
    type_id: int
    offset_raw: int     # raw btf_member.offset
    file_off: int       # absolute offset of this 12-byte member record


@dataclass
class TypeRec:
    id: int             # 1-based type id
    kind: int
    name_off: int
    info: int
    vlen: int
    kflag: bool
    third: int          # raw third u32: size OR referenced type id OR fwd kind
    start: int          # absolute offset of the 12-byte common header
    payload: int        # absolute offset of payload (start + 12)
    end: int            # absolute offset one past the whole record

    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, f"KIND_{self.kind}")

    def is_ref_kind(self) -> bool:
        """Third word is a type id rather than a size / fwd kind."""
        return self.kind in _REF_KINDS


# Kinds whose third common word is a type reference.
_REF_KINDS = frozenset({
    KIND_PTR, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT,
    KIND_FUNC, KIND_FUNC_PROTO, KIND_VAR, KIND_DECL_TAG, KIND_TYPE_TAG,
})

# Fixed / variable payload sizes in bytes after the 12-byte common header.
_FIXED_PAYLOAD = {
    KIND_INT: 4,
    KIND_ARRAY: 12,
    KIND_VAR: 4,
    KIND_DECL_TAG: 4,
}
_VLEN_MEMBER_SIZE = {
    KIND_STRUCT: 12,
    KIND_UNION: 12,
    KIND_ENUM: 8,
    KIND_FUNC_PROTO: 8,
    KIND_DATASEC: 12,
    KIND_ENUM64: 12,
}


class BtfIndex:
    """Compact parsed view of a BTF type section.

    The walk is bounds checked against the type section; structural problems
    raise :class:`BtfError` with the offending record's absolute offset.
    """

    def __init__(self, src: Source, hdr: BtfHeader):
        self.src = src
        self.hdr = hdr
        self.start = array.array("I")
        self.nameoff = array.array("I")
        self.info = array.array("I")
        self.third = array.array("I")
        self.payload = array.array("I")
        self._names: dict[int, str] = {}
        self._name_by_id: Optional[dict[int, list[int]]] = None
        self._composite_by_name: Optional[dict[str, list[int]]] = None
        self._walk()

    # -- construction -------------------------------------------------------

    def _walk(self) -> None:
        h = self.hdr
        pos = h.type_start
        end = h.type_end
        src = self.src
        while pos < end:
            if end - pos < 12:
                raise BtfError(
                    "type_record_truncated",
                    f"only {end - pos} byte(s) remain for a 12-byte btf_type "
                    f"at type-section position {pos - h.type_start}",
                    offset=pos, field="btf_type",
                    details={"type_section_offset": pos - h.type_start})
            name_off, info, third = struct.unpack_from("<III", src.read(pos, 12))
            kind = info_kind(info)
            vlen = info_vlen(info)
            rec_start = pos
            payload_start = pos + 12
            rec_end = payload_start

            if kind in _VLEN_MEMBER_SIZE:
                unit = _VLEN_MEMBER_SIZE[kind]
                # Parse members/entries one by one so a cut tail is reported at
                # the exact truncated member offset.
                p = payload_start
                for i in range(vlen):
                    if end - p < unit:
                        raise BtfError(
                            "member_truncated",
                            f"{KIND_NAMES.get(kind, kind)} record id={len(self.start) + 1} "
                            f"declares vlen={vlen} but member/entry #{i} at "
                            f"file offset {p} needs {unit} bytes and only "
                            f"{end - p} remain (broken tail)",
                            offset=p, field=f"vlen_payload[{i}]",
                            details={"type_id": len(self.start) + 1,
                                     "member_index": i, "needed": unit,
                                     "remaining": end - p})
                    p += unit
                rec_end = p
            elif kind in _FIXED_PAYLOAD:
                need = _FIXED_PAYLOAD[kind]
                if end - payload_start < need:
                    raise BtfError(
                        "type_payload_truncated",
                        f"{KIND_NAMES.get(kind, kind)} record id={len(self.start) + 1} "
                        f"at offset {rec_start} needs {need} payload byte(s), "
                        f"only {end - payload_start} remain",
                        offset=payload_start, field="payload",
                        details={"type_id": len(self.start) + 1, "needed": need,
                                 "remaining": end - payload_start})
                rec_end = payload_start + need
            elif kind in (KIND_UNKN, KIND_PTR, KIND_FWD, KIND_TYPEDEF,
                         KIND_VOLATILE, KIND_CONST, KIND_RESTRICT, KIND_FUNC,
                         KIND_FLOAT, KIND_TYPE_TAG):
                rec_end = payload_start
            else:
                # Unknown kind: do not guess payload; the validator rejects it.
                rec_end = payload_start

            if rec_end > end:  # defensive (individual checks above cover it)
                raise BtfError(
                    "type_section_overrun",
                    f"type record at offset {rec_start} overruns type section",
                    offset=rec_start)

            self.start.append(rec_start)
            self.nameoff.append(name_off)
            self.info.append(info)
            self.third.append(third)
            self.payload.append(payload_start)
            pos = rec_end

        if pos != end:
            raise BtfError(
                "type_walk_misaligned",
                f"type walk ended at {pos}, type section ends at {end}",
                offset=end)

    # -- basic access -------------------------------------------------------

    @property
    def type_count(self) -> int:
        return len(self.start)

    def has_id(self, tid: int) -> bool:
        return 1 <= tid <= self.type_count

    def type(self, tid: int) -> TypeRec:
        if not self.has_id(tid):
            raise BtfError("type_id_out_of_range",
                           f"type id {tid} is outside 1..{self.type_count}",
                           offset=None, details={"type_id": tid,
                                                  "type_count": self.type_count})
        i = tid - 1
        start = self.start[i]
        info = self.info[i]
        third = self.third[i]
        kind = info_kind(info)
        return TypeRec(
            id=tid, kind=kind,
            name_off=self.nameoff[i],
            info=info, vlen=info_vlen(info), kflag=info_kflag(info),
            third=third, start=start, payload=self.payload[i],
            end=self._record_end(tid, kind, info))

    def _record_end(self, tid: int, kind: int, info: int) -> int:
        i = tid - 1
        payload_start = self.payload[i]
        vlen = info_vlen(info)
        if kind in _VLEN_MEMBER_SIZE:
            return payload_start + _VLEN_MEMBER_SIZE[kind] * vlen
        if kind in _FIXED_PAYLOAD:
            return payload_start + _FIXED_PAYLOAD[kind]
        return payload_start

    def record_bytes(self, tid: int) -> bytes:
        t = self.type(tid)
        return self.src.read(t.start, t.end - t.start)

    # -- strings ------------------------------------------------------------

    def string_bytes(self, name_off: int) -> bytes:
        """Return the NUL-stripped string at string-section offset."""
        if name_off == 0:
            return b""
        if name_off >= self.hdr.str_len:
            raise BtfError(
                "name_offset_oob",
                f"name_off={name_off} is outside string section "
                f"(str_len={self.hdr.str_len})",
                offset=self.hdr.str_start + name_off,
                field="name_off",
                details={"name_off": name_off, "str_len": self.hdr.str_len})
        return self.src.cstr(self.hdr.str_start + name_off, self.hdr.str_end)

    def name(self, name_off: int) -> str:
        if name_off not in self._names:
            self._names[name_off] = self.string_bytes(name_off).decode(
                "utf-8", errors="replace")
        return self._names[name_off]

    def type_name(self, tid: int) -> str:
        return self.name(self.type(tid).name_off)

    # -- structured payload access -----------------------------------------

    def int_data(self, t: TypeRec) -> int:
        return struct.unpack_from("<I", self.src.read(t.payload, 4))[0]

    def array(self, t: TypeRec) -> tuple[int, int, int]:
        return struct.unpack_from("<III", self.src.read(t.payload, 12))

    def var_linkage(self, t: TypeRec) -> int:
        return struct.unpack_from("<I", self.src.read(t.payload, 4))[0]

    def decl_component_idx(self, t: TypeRec) -> int:
        return struct.unpack_from("<i", self.src.read(t.payload, 4))[0]

    def members(self, t: TypeRec) -> list[MemberRec]:
        """STRUCT/UNION members (also works for any vlen-12 layout callers
        treat as members).  One bulk read per record."""
        if t.kind not in (KIND_STRUCT, KIND_UNION) or t.vlen == 0:
            return []
        raw = self.src.read(t.payload, 12 * t.vlen)
        out: list[MemberRec] = []
        for i, (name_off, type_id, raw_off) in enumerate(
                struct.iter_unpack("<III", raw)):
            out.append(MemberRec(i, name_off, type_id, raw_off,
                                 t.payload + 12 * i))
        return out

    def enum_entries(self, t: TypeRec) -> list[tuple[int, int, int]]:
        if t.vlen == 0:
            return []
        raw = self.src.read(t.payload, 8 * t.vlen)
        out = []
        for i, (name_off, val) in enumerate(struct.iter_unpack("<Ii", raw)):
            out.append((name_off, val, t.payload + 8 * i))
        return out

    def enum64_entries(self, t: TypeRec) -> list[tuple[int, int, int, int]]:
        if t.vlen == 0:
            return []
        raw = self.src.read(t.payload, 12 * t.vlen)
        out = []
        for i, (name_off, lo, hi) in enumerate(struct.iter_unpack("<III", raw)):
            out.append((name_off, lo | (hi << 32), t.payload + 12 * i))
        return out

    def params(self, t: TypeRec) -> list[MemberRec]:
        if t.vlen == 0:
            return []
        raw = self.src.read(t.payload, 8 * t.vlen)
        out: list[MemberRec] = []
        for i, (name_off, type_id) in enumerate(struct.iter_unpack("<II", raw)):
            out.append(MemberRec(i, name_off, type_id, 0,
                                 t.payload + 8 * i))
        return out

    def secinfo(self, t: TypeRec) -> list[tuple[int, int, int, int]]:
        if t.vlen == 0:
            return []
        raw = self.src.read(t.payload, 12 * t.vlen)
        out = []
        for i, (type_id, off, size) in enumerate(
                struct.iter_unpack("<III", raw)):
            out.append((type_id, off, size, t.payload + 12 * i))
        return out

    # -- name indexes -------------------------------------------------------

    def composite_by_name(self) -> dict[str, list[int]]:
        if self._composite_by_name is None:
            idx: dict[str, list[int]] = {}
            for tid in range(1, self.type_count + 1):
                t = self.type(tid)
                if t.kind in COMPOSITE_KINDS:
                    idx.setdefault(self.name(t.name_off), []).append(tid)
            self._composite_by_name = idx
        return self._composite_by_name

    def types_by_name(self) -> dict[str, list[int]]:
        if self._name_by_id is None:
            idx: dict[str, list[int]] = {}
            for tid in range(1, self.type_count + 1):
                t = self.type(tid)
                idx.setdefault(self.name(t.name_off), []).append(tid)
            self._name_by_id = idx
        return self._name_by_id

    def kind_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for i in range(self.type_count):
            k = info_kind(self.info[i])
            name = KIND_NAMES.get(k, f"KIND_{k}")
            counts[name] = counts.get(name, 0) + 1
        return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# Writer / builder (used by the sample generator and the trimmer)
# ---------------------------------------------------------------------------


class BtfWriter:
    """Build a BTF v1 image from high-level type descriptions.

    String offsets are interned automatically.  The produced layout is the
    canonical one: 24-byte header, type section (``type_off=0``), string
    section immediately after it (``str_off=type_len``), exact EOF.
    """

    def __init__(self):
        self.strings = bytearray(b"\x00")
        self._str_off: dict[bytes, int] = {b"": 0}
        self._raw_off: dict[bytes, int] = {}
        self.records: list[bytes] = []  # fully encoded type records

    def add_string(self, name: "str | bytes") -> int:
        if isinstance(name, str):
            raw = name.encode("utf-8")
        else:
            raw = bytes(name)
        if b"\x00" in raw:
            raise ValueError("BTF names must not contain NUL bytes")
        off = self._str_off.get(raw)
        if off is not None:
            return off
        off = len(self.strings)
        self.strings += raw + b"\x00"
        self._str_off[raw] = off
        return off

    def add_raw_string(self, raw: bytes) -> int:
        """Store a binary CO-RE access string in the string table.

        Unlike :meth:`add_string`, the blob may contain embedded NUL bytes
        (the root slot and member indexes are raw u32 words).  The blob is
        stored verbatim and a *dedicated* NUL terminator is always appended,
        even when the payload itself ends in NUL, so back-to-back access
        strings stay delimited and decodable.  Each call allocates its own
        slot and never interns against ordinary C names.
        """
        raw = bytes(raw)
        off = len(self.strings)
        self.strings += raw + b"\x00"
        self._raw_off[raw] = off
        return off

    def _append(self, name_off: int, info: int, third: int,
                payload: bytes = b"") -> int:
        rec = struct.pack("<III", name_off, info, third) + payload
        self.records.append(rec)
        return len(self.records)

    def patch_third(self, type_id: int, new_third: int) -> None:
        """Rewrite the third word (size / target id) of an already appended
        record.  Used to close PTR cycles after forward id planning."""
        i = type_id - 1
        rec = self.records[i]
        name_off, info, _old = struct.unpack_from("<III", rec, 0)
        self.records[i] = struct.pack("<III", name_off, info, new_third) + rec[12:]

    def add_int(self, name: str, bits: int = 32, encoding: int = 0,
                size: Optional[int] = None) -> int:
        no = self.add_string(name)
        if size is None:
            size = (bits + 7) // 8
        return self._append(no, make_info(KIND_INT), size,
                            struct.pack("<I", make_int_data(bits, encoding)))

    def add_ptr(self, target_id: int, name: str = "") -> int:
        no = self.add_string(name) if name else 0
        return self._append(no, make_info(KIND_PTR), target_id)

    def add_fwd(self, name: str, fwd_kind: int = FWD_STRUCT) -> int:
        no = self.add_string(name)
        return self._append(no, make_info(KIND_FWD), fwd_kind)

    def add_typedef(self, name: str, target_id: int) -> int:
        no = self.add_string(name)
        return self._append(no, make_info(KIND_TYPEDEF), target_id)

    def add_modifier(self, kind: int, target_id: int, name: str = "") -> int:
        if kind not in (KIND_CONST, KIND_VOLATILE, KIND_RESTRICT):
            raise ValueError("not a modifier kind")
        no = self.add_string(name) if name else 0
        return self._append(no, make_info(kind), target_id)

    def add_const(self, target_id: int, name: str = "") -> int:
        return self.add_modifier(KIND_CONST, target_id, name)

    def add_struct(self, name: str,
                   members: Sequence[tuple[str, int, int]],
                   size: int, *, union: bool = False,
                   bitfields: bool = False) -> int:
        """Add STRUCT/UNION.

        ``members`` is a list of ``(member_name, type_id, offset_encoding)``.
        When ``bitfields`` is true the container ``kind_flag`` is set and
        ``offset_encoding`` follows the packed
        ``(bitfield_width << 24) | bit_offset`` convention; otherwise it is a
        plain byte offset.  An empty member name means an anonymous member.
        """
        kind = KIND_UNION if union else KIND_STRUCT
        no = self.add_string(name) if name else 0
        payload = bytearray()
        for mname, type_id, off_enc in members:
            mno = self.add_string(mname) if mname else 0
            payload += struct.pack("<III", mno, type_id, off_enc)
        info = make_info(kind, vlen=len(members), kflag=bitfields)
        return self._append(no, info, size, bytes(payload))

    def add_array(self, elem_id: int, index_id: int, nelems: int,
                  name: str = "") -> int:
        no = self.add_string(name) if name else 0
        return self._append(no, make_info(KIND_ARRAY), 0,
                            struct.pack("<III", elem_id, index_id, nelems))

    def add_enum(self, name: str, entries: Sequence[tuple[str, int]],
                 size: int = 4) -> int:
        no = self.add_string(name)
        payload = b"".join(
            struct.pack("<Ii", self.add_string(en), val) for en, val in entries)
        return self._append(no, make_info(KIND_ENUM, vlen=len(entries)),
                            size, payload)

    def add_func(self, name: str, proto_id: int) -> int:
        no = self.add_string(name)
        return self._append(no, make_info(KIND_FUNC), proto_id)

    def add_func_proto(self, params: Sequence[tuple[str, int]]) -> int:
        payload = b"".join(
            struct.pack("<II", self.add_string(pn) if pn else 0, tid)
            for pn, tid in params)
        return self._append(0, make_info(KIND_FUNC_PROTO, vlen=len(params)),
                           0, payload)

    def serialize(self) -> bytes:
        type_sec = b"".join(self.records)
        str_sec = bytes(self.strings)
        hdr = struct.pack(
            "<HBBIIIII", BTF_MAGIC, BTF_VERSION, 0, BTF_HEADER_SIZE,
            0, len(type_sec), len(type_sec), len(str_sec))
        return hdr + type_sec + str_sec

    def write(self, path: str) -> str:
        data = self.serialize()
        with open(path, "wb") as f:
            f.write(data)
        return path


def is_whitelisted_library_index(index: BtfIndex) -> tuple[bool, list[dict]]:
    """Return ``(ok, violations)`` for the 7-kind library admission gate."""
    violations = []
    for tid in range(1, index.type_count + 1):
        t = index.type(tid)
        if t.kind not in LIBRARY_ALLOWED_KINDS:
            violations.append({
                "type_id": tid,
                "kind": t.kind_name,
                "offset": t.start + 4,
                "message": f"kind {t.kind_name}({t.kind}) is not in the "
                            f"library allow-list "
                            f"INT/PTR/STRUCT/UNION/FWD/TYPEDEF/CONST",
            })
    return (not violations), violations
