"""Deterministic BTF sample corpus.

Produces ``samples/*.btf`` plus ``samples/manifest.json`` covering every
defect class named in the task:

* legal baseline and the 7-kind library set (PTR cycle allowed);
* bad magic (including byte-swapped ``9F EB``);
* section out-of-bounds (type / string lengths) and overlap;
* string section missing leading / trailing NUL and name-offset OOB;
* illegal kind and a literal void (kind=0) record plus void member ref;
* non-pointer cycles (direct self recursion and typedef ring);
* bitfield out-of-range / width overflow and a cut tail (broken member);
* a rich ``task_struct`` demo kernel (two layout variants) for path
  resolution / binding / export tests;
* a ~32 MiB packet for the memory/streaming acceptance.

Every defective fixture carries the exact expected ``code`` / ``offset``;
:func:`selfcheck` runs the real validator against the generated files so the
manifest can never drift from the engine.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass, asdict
from typing import Callable, Optional

from .btf import (
    BTF_HEADER_SIZE, BTF_MAGIC, BTF_VERSION, BtfWriter, KIND_CONST, KIND_FWD,
    KIND_INT, KIND_PTR, KIND_STRUCT, KIND_TYPEDEF, make_info,
    make_int_data, member_bit_offset,
)
from .validator import verify_bytes

SAMPLES_DIR = os.environ.get(
    "BTF_SAMPLES_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                  "samples"))

MI_B = 1024 * 1024


# ---------------------------------------------------------------------------
# Small builders
# ---------------------------------------------------------------------------


def minimal_int_writer() -> BtfWriter:
    w = BtfWriter()
    w.add_int("int", bits=32, encoding=1)  # signed int, size 4
    return w


def build_valid_minimal() -> bytes:
    return minimal_int_writer().serialize()


def build_valid_whitelist() -> bytes:
    """All seven library kinds in one legal, PTR-cycle-carrying image."""
    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)            # 1
    i_ulong = w.add_int("unsigned long", 64, 0, size=8)  # 2
    i_char = w.add_int("char", 8, encoding=2, size=1)     # 3
    fwd = w.add_fwd("wl_fwd", 0)                         # 4 FWD struct
    const_int = w.add_const(i_int)                       # 5 CONST -> int
    td_pid = w.add_typedef("wl_pid", i_int)             # 6 TYPEDEF -> int
    # PTR cycle placeholder, patched after wl_node is appended.
    p_node = w.add_ptr(0)                                # 7 PTR -> ?
    node = w.add_struct(
        "wl_node",
        [("id", td_pid, 0),        # typedef int @0
         ("flags", const_int, 4),  # const int @4
         ("ch", i_char, 8),        # char @8
         ("next", p_node, 16)],    # PTR (8 bytes) @16, closes cycle
        size=24)                                             # 8 STRUCT
    w.patch_third(p_node, node)
    p_fwd = w.add_ptr(fwd)                               # 9 PTR -> FWD
    holder = w.add_struct(
        "wl_holder",
        [("node", node, 0),
         ("fp", p_fwd, 24)],
        size=32)                                             # 10 STRUCT
    union = w.add_struct(
        "wl_union", [("i", i_int, 0), ("l", i_ulong, 0)],
        size=8, union=True)                                  # 11 UNION
    return w.serialize()


def build_valid_ptr_cycle() -> bytes:
    """INT + STRUCT + PTR only: the canonical allowed PTR ring."""
    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)   # 1
    p_next = w.add_ptr(0)                        # 2 placeholder
    node = w.add_struct(
        "node",
        [("value", i_int, 0), ("next", p_next, 8)],
        size=16)                                 # 3
    w.patch_third(p_next, node)
    return w.serialize()


def build_valid_ambiguous_root() -> bytes:
    """Two distinct STRUCT records sharing the root name ``dup_name``."""
    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)
    w.add_struct("dup_name", [("a", i_int, 0)], size=4)   # 2
    w.add_struct("dup_name", [("b", i_int, 0)], size=4)   # 3
    return w.serialize()


# ---------------------------------------------------------------------------
# Rich probe scenario kernel (two layout variants)
# ---------------------------------------------------------------------------


def build_demo_kernel(variant: str = "a") -> bytes:
    """Synthetic ``task_struct`` kernel used by binding/resolution/export.

    Variant ``a`` is the reference layout used by the acceptance expectations;
    variant ``b`` shifts several offsets to prove per-kernel relocation.
    """
    if variant == "a":
        # root-relative bit offsets for kflag=True root (high byte 0 => plain)
        off_pid, off_tgid, off_comm, off_anon = 0, 32, 64, 128
        bf_spin, bf_mode, bf_enabled = (3, 192), (5, 195), (1, 200)
        off_mm, off_cred, off_parent, off_ctx = 256, 320, 384, 448
        root_size = 64
        inner_state, inner_flags = 0, 4
        mm_pgd, mm_count = 0, 8
        cred_uid, cred_gid, cred_usage = 0, 4, 8
    elif variant == "b":
        # Shifted layout: same names/types, different offsets/sizes.
        off_pid, off_tgid, off_comm, off_anon = 0, 64, 96, 160
        bf_spin, bf_mode, bf_enabled = (3, 256), (5, 259), (1, 264)
        off_mm, off_cred, off_parent, off_ctx = 320, 448, 512, 576
        root_size = 80
        inner_state, inner_flags = 0, 8
        mm_pgd, mm_count = 0, 16
        cred_uid, cred_gid, cred_usage = 0, 8, 16
    else:
        raise ValueError(variant)

    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)            # 1 signed int
    i_char = w.add_int("char", 8, encoding=2, size=1)   # 2
    i_u32 = w.add_int("unsigned int", 32, 0)            # 3
    i_ulong = w.add_int("unsigned long", 64, 0, size=8) # 4
    i_short = w.add_int("short", 16, encoding=1, size=2)  # 5
    i_bool = w.add_int("_Bool", 8, encoding=4, size=1)  # 6 (BTF_INT_BOOL)

    td_pid = w.add_typedef("pid_t", i_int)              # 7

    # Anonymous inner container reached implicitly through the anonymous member.
    inner = w.add_struct(
        "",  # anonymous container name
        [("state", i_int, inner_state),
         ("flags", i_u32, inner_flags)],
        size=max(inner_state + 4, inner_flags + 4))     # 8

    # pgd chain: struct pgd { unsigned long pgd; }
    pgd = w.add_struct("pgd_struct", [("pgd", i_ulong, 0)], size=8)  # 9
    p_pgd = w.add_ptr(pgd)                               # 10

    mm = w.add_struct(
        "mm_struct",
        [("pgd", p_pgd, mm_pgd),
         ("mm_count", i_int, mm_count),
         ("owner", td_pid, mm_count + 4)],
        size=mm_count + 12)                              # 11
    p_mm = w.add_ptr(mm)                                # 12

    cred = w.add_struct(
        "cred_struct",
        [("uid", i_u32, cred_uid),
         ("gid", i_u32, cred_gid),
         ("usage", i_int, cred_usage)],
        size=max(cred_usage + 4, cred_gid + 4))          # 13
    p_cred = w.add_ptr(cred)                             # 14

    # Back-pointer to the root, patched once the root exists (PTR cycle).
    p_parent = w.add_ptr(0)                              # 15

    # Un-traversed named target: a full struct that trimming must turn into FWD.
    ctx = w.add_struct(
        "ctx_struct",
        [("data", i_ulong, 0), ("len", i_int, 8)],
        size=16)                                         # 16
    p_ctx = w.add_ptr(ctx)                               # 17

    # Unrelated marker types that must be deleted by the trimmer.
    zz_int = w.add_int("zz_secret_int", 32, 0)          # 18
    zz = w.add_struct(
        "zz_unrelated_marker", [("tag", zz_int, 0)], size=4)  # 19

    def bf_enc(width: int, bit_off: int) -> int:
        return (width << 24) | (bit_off & 0xFFFFFF)

    root_members = [
        ("pid", td_pid, off_pid),
        ("tgid", i_int, off_tgid),
        ("comm", i_char, off_comm),
        ("", inner, off_anon),                    # anonymous outer member
        ("spin", i_u32, bf_enc(*bf_spin)),
        ("mode", i_u32, bf_enc(*bf_mode)),
        ("enabled", i_u32, bf_enc(*bf_enabled)),
        ("mm", p_mm, off_mm),
        ("cred", p_cred, off_cred),
        ("real_parent", p_parent, off_parent),
        ("bpf_ctx", p_ctx, off_ctx),
    ]
    root = w.add_struct("task_struct", root_members, size=root_size,
                        bitfields=True)                 # 20
    w.patch_third(p_parent, root)

    return w.serialize()


def build_large_packet(target_bytes: int = 32 * MI_B) -> bytes:
    """A *fully legal* ~32 MiB packet that stays inside BTF limits.

    Shape (chosen so the total is exactly ``target_bytes``):

    * id 1: signed INT ``int`` (16-byte record);
    * N=107,546 STRUCT records, each with 12 INT members at byte offsets
      0..44 in a 48-byte container -> type section exactly 16,777,192 B;
    * string section exactly 16 MiB (the BTF 24-bit name-offset ceiling
      ``str_len <= 0x1000000``), carrying ``\\0int\\0`` followed by NUL
      padding (every name offset is 0).

    Total = 24 + 16,777,192 + 16,777,216 = 33,554,432 = 32 MiB exactly;
    type count 107,547 < BTF_MAX_TYPE (1,048,575).  The service streams this
    to disk and keeps only compact index tables, so RSS growth stays small.
    """
    members_per_struct = 12
    struct_size = members_per_struct * 4
    per_struct_record = 12 + members_per_struct * 12  # 156
    type_sec_target = target_bytes - BTF_HEADER_SIZE - (16 * MI_B)
    n_structs = (type_sec_target - 16) // per_struct_record
    assert (16 + n_structs * per_struct_record) == type_sec_target

    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)  # id 1, 16-byte record
    member_spec = [( "", i_int, i * 4) for i in range(members_per_struct)]
    for _ in range(n_structs):
        w.add_struct("", member_spec, size=struct_size)

    type_sec = b"".join(w.records)
    assert len(type_sec) == type_sec_target
    base_str = bytes(w.strings)  # b"\x00int\x00"
    str_len = 16 * MI_B
    assert len(base_str) <= str_len
    str_sec = base_str + b"\x00" * (str_len - len(base_str))
    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, BTF_VERSION, 0,
                      BTF_HEADER_SIZE, 0, len(type_sec),
                      len(type_sec), len(str_sec))
    return hdr + type_sec + str_sec


# ---------------------------------------------------------------------------
# Defective fixtures (byte-level mutations with documented offsets)
# ---------------------------------------------------------------------------


def _patch_u16(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<H", buf, off, value)


def _patch_u32(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<I", buf, off, value)


def build_bad_magic_swapped() -> bytes:
    d = bytearray(build_valid_minimal())
    # Correct LE magic 0xEB9F is bytes 9F EB; write the swapped value 0x9FEB
    # as LE bytes EB 9F so the parser reads magic=0x9FEB.
    _patch_u16(d, 0, 0x9FEB)
    return bytes(d)


def build_bad_version() -> bytes:
    d = bytearray(build_valid_minimal())
    d[2] = 2
    return bytes(d)


def build_bad_section_type_oob() -> bytes:
    d = bytearray(build_valid_minimal())
    _patch_u32(d, 12, struct.unpack_from("<I", d, 12)[0] + 128)  # type_len
    return bytes(d)


def build_bad_section_str_oob() -> bytes:
    d = bytearray(build_valid_minimal())
    _patch_u32(d, 20, struct.unpack_from("<I", d, 20)[0] + 128)  # str_len
    return bytes(d)


def build_bad_section_overlap() -> bytes:
    d = bytearray(build_valid_minimal())
    # Canonical minimal: type section [24,40), string [40,45).
    # Move str_off to 8 (relative to hdr end 24) -> string abs start 32,
    # inside the type section [24,40): overlap begins at 32.
    _patch_u32(d, 16, 8)  # str_off
    return bytes(d)


def build_bad_string_leading_nul() -> bytes:
    d = bytearray(build_valid_minimal())
    str_start = 24 + struct.unpack_from("<I", d, 16)[0]
    d[str_start] = ord("Z")  # was the leading NUL
    return bytes(d)


def build_bad_string_trailing_nul() -> bytes:
    d = bytearray(build_valid_minimal())
    d[-1] = ord("Q")  # final NUL of the string section
    return bytes(d)


def build_bad_string_name_oob() -> bytes:
    d = bytearray(build_valid_minimal())
    # First type record starts at 24; its name_off is the first u32.
    _patch_u32(d, 24, 1000)
    return bytes(d)


def build_bad_void_record() -> bytes:
    """A 12-byte type record with kind=0 (BTF_KIND_UNKN / void record)."""
    str_sec = b"\x00"
    rec = struct.pack("<III", 0, make_info(0), 0)
    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, 1, 0, 24,
                       0, len(rec), len(rec), len(str_sec))
    return hdr + rec + str_sec


def build_bad_illegal_kind() -> bytes:
    str_sec = b"\x00"
    rec = struct.pack("<III", 0, make_info(20), 0)  # kind 20 > 19
    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, 1, 0, 24,
                       0, len(rec), len(rec), len(str_sec))
    return hdr + rec + str_sec


def build_bad_void_member() -> bytes:
    w = BtfWriter()
    # STRUCT id 1 with a single member whose type id is the implicit void 0.
    w.add_struct("bad_void_member", [("x", 0, 0)], size=4)
    return w.serialize()


def build_bad_nonpointer_cycle_direct() -> bytes:
    w = BtfWriter()
    # The struct is id 1 and its own member refers to id 1 with no PTR.
    w.add_struct("self_rec", [("self", 1, 0)], size=8)
    return w.serialize()


def build_bad_nonpointer_cycle_typedef() -> bytes:
    w = BtfWriter()
    a_no = w.add_string("a_alias")
    w._append(a_no, make_info(KIND_TYPEDEF), 2)   # id 1 -> id 2
    b_no = w.add_string("b_alias")
    w._append(b_no, make_info(KIND_TYPEDEF), 1)   # id 2 -> id 1
    return w.serialize()


def build_bad_bitfield_out_of_range() -> bytes:
    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)  # id 1
    # size=4 container (32 bits); member at bit offset 28 with width 8 ends 36.
    enc = (8 << 24) | 28
    w.add_struct("bf_bad_range", [("badbf", i_int, enc)], size=4,
                 bitfields=True)  # id 2
    return w.serialize()


def build_bad_bitfield_width() -> bytes:
    w = BtfWriter()
    i_int = w.add_int("int", 32, encoding=1)
    enc = (64 << 24) | 0  # width 64 > base INT bits 32
    w.add_struct("bf_bad_width", [("wide", i_int, enc)], size=8,
                 bitfields=True)
    return w.serialize()


def build_bad_bitfield_tail() -> bytes:
    """STRUCT declares vlen=2; only one member plus 4 bytes of the second
    are present before the type section ends (broken tail)."""
    names = BtfWriter()
    n_int = names.add_string("int")            # 1
    n_bf = names.add_string("bf_tail")          #
    n_ok = names.add_string("ok")
    n_cut = names.add_string("cut")
    str_sec = bytes(names.strings)

    int_rec = struct.pack("<III", n_int, make_info(KIND_INT), 4) + \
        struct.pack("<I", make_int_data(32, encoding=1))  # 16 bytes
    struct_hdr = struct.pack("<III", n_bf,
                             make_info(KIND_STRUCT, vlen=2, kflag=True), 8)
    member_ok = struct.pack("<III", n_ok, 1, 0)          # 12 bytes
    member_cut_partial = struct.pack("<I", n_cut)          # only 4 bytes
    type_sec = int_rec + struct_hdr + member_ok + member_cut_partial
    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, 1, 0, 24,
                       0, len(type_sec), len(type_sec), len(str_sec))
    return hdr + type_sec + str_sec


def build_bad_type_header_tail() -> bytes:
    """Type section ends with a 6-byte fragment of a 12-byte type header."""
    str_sec = b"\x00" + b"x\x00"
    int_rec = struct.pack("<III", 1, make_info(KIND_INT), 4) + \
        struct.pack("<I", make_int_data(32, encoding=1))
    fragment = b"\x00\x00\x00\x00\x01\x00"  # 6 bytes
    type_sec = int_rec + fragment
    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, 1, 0, 24,
                       0, len(type_sec), len(type_sec), len(str_sec))
    return hdr + type_sec + str_sec


# ---------------------------------------------------------------------------
# Catalog / manifest
# ---------------------------------------------------------------------------


@dataclass
class FixtureSpec:
    id: str
    file: str
    category: str
    verdict: str            # "valid" | "invalid"
    builder: Callable[[], bytes]
    expect_code: Optional[str] = None
    expect_offset: Optional[int] = None
    description: str = ""
    library_allowed: bool = False   # passes the 7-kind admission gate


FIXTURES: list[FixtureSpec] = [
    FixtureSpec("valid_minimal", "valid_minimal.btf", "legal", "valid",
                build_valid_minimal,
                description="Smallest legal 64-bit LE BTF v1: one signed INT.",
                library_allowed=True),
    FixtureSpec("valid_whitelist", "valid_whitelist.btf", "legal-whitelist",
                "valid", build_valid_whitelist,
                description="All seven library kinds INT/PTR/STRUCT/UNION/FWD/"
                            "TYPEDEF/CONST with an allowed PTR ring.",
                library_allowed=True),
    FixtureSpec("valid_ptr_cycle", "valid_ptr_cycle.btf", "legal-ptr-cycle",
                "valid", build_valid_ptr_cycle,
                description="struct node { int value; struct node *next; } "
                            "PTR-only cycle.",
                library_allowed=True),
    FixtureSpec("valid_ambiguous_root", "valid_ambiguous_root.btf",
                "legal-ambiguous-name", "valid", build_valid_ambiguous_root,
                description="Two STRUCT records named dup_name (root ambiguity "
                            "scenario)."),
    FixtureSpec("valid_probe_demo_a", "valid_probe_demo_a.btf",
                "probe-scenario", "valid", lambda: build_demo_kernel("a"),
                description="Rich task_struct kernel variant A: anonymous "
                            "container, packed bitfields, modifiers/typedef, "
                            "PTR deref chains, PTR cycle, un-traversed named "
                            "PTR target (ctx_struct) and unrelated markers."),
    FixtureSpec("valid_probe_demo_b", "valid_probe_demo_b.btf",
                "probe-scenario", "valid", lambda: build_demo_kernel("b"),
                description="Same names/types as variant A with shifted "
                            "offsets for multi-kernel relocation tests."),
    FixtureSpec("valid_32mb", "valid_32mb.btf", "large-packet", "valid",
                build_large_packet,
                description="~32 MiB legal packet (compact PTR records plus "
                            "NUL-padded string section) for memory/streaming "
                            "acceptance."),
    FixtureSpec("bad_magic_swapped", "bad_magic_swapped.btf", "bad-magic",
                "invalid", build_bad_magic_swapped, "bad_magic", 0,
                "Magic word bytes are EB 9F (u16 0x9FEB), not the LE "
                "0xEB9F (9F EB)."),
    FixtureSpec("bad_version", "bad_version.btf", "bad-version", "invalid",
                build_bad_version, "bad_version", 2,
                "BTF version byte set to 2."),
    FixtureSpec("bad_section_type_oob", "bad_section_type_oob.btf",
                "section-oob", "invalid", build_bad_section_type_oob,
                "section_length_oob", 12,
                "type_len extends the type section past end of packet."),
    FixtureSpec("bad_section_str_oob", "bad_section_str_oob.btf",
                "section-oob", "invalid", build_bad_section_str_oob,
                "section_length_oob", 20,
                "str_len extends the string section past end of packet."),
    FixtureSpec("bad_section_overlap", "bad_section_overlap.btf",
                "section-overlap", "invalid", build_bad_section_overlap,
                "sections_overlap", 32,
                "str_off=8 places the string section inside the type section; "
                "first overlap byte is absolute offset 32."),
    FixtureSpec("bad_string_leading_nul", "bad_string_leading_nul.btf",
                "string-nul", "invalid", build_bad_string_leading_nul,
                "string_missing_leading_nul", 40,
                "String section first byte (absolute 40) is 'Z' not NUL."),
    FixtureSpec("bad_string_trailing_nul", "bad_string_trailing_nul.btf",
                "string-nul", "invalid", build_bad_string_trailing_nul,
                "string_missing_trailing_nul", None,
                "Final string-section byte is 'Q' not NUL; offset is "
                "file_size-1 (recorded at generation)."),
    FixtureSpec("bad_string_name_oob", "bad_string_name_oob.btf",
                "string-oob", "invalid", build_bad_string_name_oob,
                "name_offset_oob", 24,
                "First type name_off=1000 beyond str_len=5; field at 24."),
    FixtureSpec("bad_void_record", "bad_void_record.btf", "illegal-void",
                "invalid", build_bad_void_record, "illegal_type_kind", 28,
                "Type record with kind=0 (BTF_KIND_UNKN/void record) at "
                "info field offset 28."),
    FixtureSpec("bad_illegal_kind", "bad_illegal_kind.btf", "illegal-type",
                "invalid", build_bad_illegal_kind, "illegal_type_kind", 28,
                "Type record with kind=20 (> BTF_KIND_MAX=19)."),
    FixtureSpec("bad_void_member", "bad_void_member.btf", "illegal-void",
                "invalid", build_bad_void_member, "void_member_type", 40,
                "STRUCT member references type id 0 (void) directly; member "
                "type field at offset 40."),
    FixtureSpec("bad_nonpointer_cycle_direct",
                "bad_nonpointer_cycle_direct.btf", "non-pointer-cycle",
                "invalid", build_bad_nonpointer_cycle_direct,
                "non_pointer_cycle", 40,
                "struct self_rec { self_rec self; } direct value recursion "
                "with no PTR; closing member.type field at 40."),
    FixtureSpec("bad_nonpointer_cycle_typedef",
                "bad_nonpointer_cycle_typedef.btf", "non-pointer-cycle",
                "invalid", build_bad_nonpointer_cycle_typedef,
                "non_pointer_cycle", 44,
                "Two TYPEDEF records ring A->B->A without a PTR; closing "
                "third word of id 2 at offset 44."),
    FixtureSpec("bad_bitfield_out_of_range",
                "bad_bitfield_out_of_range.btf", "bitfield-oob",
                "invalid", build_bad_bitfield_out_of_range,
                "bitfield_out_of_range", 60,
                "Bitfield width 8 at bit offset 28 in a 32-bit container "
                "(ends at 36); member.offset field at 60."),
    FixtureSpec("bad_bitfield_width", "bad_bitfield_width.btf",
                "bitfield-oob", "invalid", build_bad_bitfield_width,
                "bitfield_width_too_large", None,
                "Bitfield width 64 exceeds base INT width 32."),
    FixtureSpec("bad_bitfield_tail", "bad_bitfield_tail.btf",
                "broken-tail", "invalid", build_bad_bitfield_tail,
                "member_truncated", 64,
                "STRUCT vlen=2 but the second member is cut after 4 bytes; "
                "incomplete member starts at 64."),
    FixtureSpec("bad_type_header_tail", "bad_type_header_tail.btf",
                "broken-tail", "invalid", build_bad_type_header_tail,
                "type_record_truncated", None,
                "Final 12-byte type header is truncated to 6 bytes."),
]


def generate_all(outdir: str = SAMPLES_DIR, *, self_check: bool = True,
                 include_large: bool = True) -> dict:
    os.makedirs(outdir, exist_ok=True)
    manifest = {"format": "btf-platform-samples/v1",
                "magic": f"0x{BTF_MAGIC:04X}", "endian": "little",
                "version": 1, "fixtures": []}
    for spec in FIXTURES:
        if spec.id == "valid_32mb" and not include_large:
            continue
        data = spec.builder()
        path = os.path.join(outdir, spec.file)
        with open(path, "wb") as f:
            f.write(data)
        expect_offset = spec.expect_offset
        if spec.id == "bad_string_trailing_nul":
            expect_offset = len(data) - 1
        if spec.id == "bad_bitfield_width":
            # member.offset field location: header24 + INT rec16 + struct hdr12
            # + member name/type 8 -> offset field at 24+16+12+8 = 60
            expect_offset = 60
        if spec.id == "bad_type_header_tail":
            expect_offset = 24 + 16  # fragment starts after INT record
        entry = {
            "id": spec.id,
            "file": spec.file,
            "category": spec.category,
            "verdict": spec.verdict,
            "size": len(data),
            "sha256": __import__("hashlib").sha256(data).hexdigest(),
            "description": spec.description,
            "library_allowed": spec.library_allowed,
            "expect": {"code": spec.expect_code, "offset": expect_offset},
        }
        if self_check and spec.verdict == "invalid":
            verdict = verify_bytes(data)
            if verdict["valid"]:
                raise AssertionError(
                    f"fixture {spec.id} expected invalid but validator passed")
            err = verdict["error"]
            if spec.expect_code and err["code"] != spec.expect_code:
                raise AssertionError(
                    f"fixture {spec.id}: expected code {spec.expect_code}, "
                    f"got {err['code']}: {err['message']}")
            if expect_offset is not None and err.get("offset") != expect_offset:
                raise AssertionError(
                    f"fixture {spec.id}: expected offset {expect_offset}, "
                    f"got {err.get('offset')} (code {err['code']})")
            entry["observed"] = {"code": err["code"], "offset": err.get("offset")}
        elif self_check and spec.verdict == "valid":
            verdict = verify_bytes(data)
            if not verdict["valid"]:
                raise AssertionError(
                    f"fixture {spec.id} expected valid but got "
                    f"{verdict['error']}")
            entry["type_count"] = verdict["summary"]["type_count"]
            entry["kind_counts"] = verdict["summary"]["kind_counts"]
        manifest["fixtures"].append(entry)

    with open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return manifest


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Generate BTF sample corpus")
    p.add_argument("--out", default=SAMPLES_DIR)
    p.add_argument("--no-large", action="store_true")
    args = p.parse_args()
    m = generate_all(args.out, include_large=not args.no_large)
    print(f"generated {len(m['fixtures'])} fixtures in {args.out}")
    for e in m["fixtures"]:
        obs = e.get("observed")
        print(f"  {e['id']:38s} {e['verdict']:7s} {e['size']:>9d} "
              f"{obs['code'] if obs else e.get('type_count','')} "
              f"@{obs['offset'] if obs else ''}")
