"""Deterministic eBPF ``.bpf.o`` object corpus.

Builds 64-bit little-endian relocatable ELF objects (``ET_REL``,
``EM_BPF=247``) that contain executable sections, a legal embedded ``.BTF``
and a ``.BTF.ext`` section whose 16-byte ``core_relo`` records exercise the
platform's CO-RE relocation semantics:

* named composite roots reached through the ELF symbol (access slot ``0``);
* nested ``->`` dereferences, anonymous STRUCT members and optional fields;
* the three handled kinds (byte-offset 0, byte-size 1, field-exists 2);
* two layout-divergent "kernels" (one lacking the optional field) used by the
  multi-kernel binding / export tests.

A set of deliberately broken objects covers the mandated defect classes:
bad machine/header architecture, section overlap/OOB, bad relocation type and
a truncated section-header table.  Every broken object is self-checked with
the real parser, so the manifest's expected code/offset never drifts.
"""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass
from typing import Callable, Optional

from .btf import (
    BTF_HEADER_SIZE, BTF_MAGIC, BTF_VERSION, BtfWriter, KIND_INT, KIND_PTR,
    KIND_STRUCT,
)
from .elf import (
    BPF_LD_IMM64_CODE, ELF64_HDR_SIZE, ELF64_SHDR_SIZE, EM_BPF, ET_REL,
    SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_NULL, SHT_PROGBITS,
    SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
)
from .bpfobj import (
    CORE_KIND_BYTE_OFFSET, CORE_KIND_BYTE_SIZE, CORE_KIND_FIELD_EXISTS,
    CORE_RECORD_SIZE,
)

BPF_SAMPLES_DIR = os.environ.get(
    "BTF_BPF_SAMPLES_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "samples", "bpf"))

# ---------------------------------------------------------------------------
# BTF layouts (object BTF + two kernel variants)
# ---------------------------------------------------------------------------


def _kernel_btf(variant: str) -> bytes:
    """Kernel BTF for the net_dev scenario.

    Variant ``a`` has no optional ``feature`` field (32-byte root); variant
    ``b`` adds ``feature`` and shifts the trailing members (40-byte root).
    Both include an anonymous inner STRUCT and a PTR-deref chain.
    """
    w = BtfWriter()
    i_u32 = w.add_int("unsigned int", 32, 0)             # 1
    i_u64 = w.add_int("unsigned long", 64, 0, size=8)    # 2
    i_char = w.add_int("char", 8, encoding=2, size=1)    # 3

    # struct stats { unsigned int packets; unsigned int drops; }
    stats = w.add_struct(
        "stats", [("packets", i_u32, 0), ("drops", i_u32, 4)], size=8)  # 4
    p_stats = w.add_ptr(stats)                                          # 5

    if variant == "a":
        # Anonymous inner { unsigned int inner_a; }
        inner = w.add_struct("", [("inner_a", i_u32, 0)], size=4)      # 6
        root_members = [
            ("ifindex", i_u32, 0),     # 0
            ("mtu", i_u32, 4),        # 1
            ("", inner, 8),           # 2 anonymous member
            ("stats", p_stats, 16),   # 3 PTR -> stats
            ("name", i_char, 24),     # 4
        ]
        root_size = 32
    elif variant == "b":
        inner = w.add_struct("", [("inner_a", i_u32, 0),
                                  ("inner_b", i_u32, 4)], size=8)      # 6
        root_members = [
            ("ifindex", i_u32, 0),     # 0
            ("mtu", i_u32, 4),        # 1
            ("", inner, 8),           # 2 anonymous member
            ("stats", p_stats, 16),   # 3 PTR -> stats
            ("feature", i_u64, 24),   # 4 optional field, only on kernel b
            ("name", i_char, 32),     # 5
        ]
        root_size = 40
    else:
        raise ValueError(variant)

    w.add_struct("net_dev", root_members, size=root_size)              # 7
    return w.serialize()


def build_kernel_a() -> bytes:
    return _kernel_btf("a")


def build_kernel_b() -> bytes:
    return _kernel_btf("b")


def _object_btf() -> tuple[dict[str, int], int, BtfWriter]:
    """Build the (open) BTF writer embedded in the .bpf.o object.

    The object describes the *superset* layout it wants to access; member
    indexes in the access strings refer to these records.  The writer is left
    open so the caller can intern additional BTF/access/section strings and
    serialize exactly once at the end (keeping every name offset valid).
    Returns the name-offset table, the root type id and the writer.
    """
    w = BtfWriter()
    i_u32 = w.add_int("unsigned int", 32, 0)
    i_u64 = w.add_int("unsigned long", 64, 0, size=8)
    i_char = w.add_int("char", 8, encoding=2, size=1)
    stats = w.add_struct(
        "stats", [("packets", i_u32, 0), ("drops", i_u32, 4)], size=8)
    p_stats = w.add_ptr(stats)
    inner = w.add_struct("", [("inner_a", i_u32, 0),
                              ("inner_b", i_u32, 4)], size=8)
    # Object root carries the optional feature it probes for.
    root_members = [
        ("ifindex", i_u32, 0),     # index 0
        ("mtu", i_u32, 4),        # 1
        ("", inner, 8),           # 2 anonymous
        ("stats", p_stats, 16),   # 3 PTR
        ("feature", i_u64, 24),   # 4 optional
        ("name", i_char, 32),     # 5
    ]
    root_id = w.add_struct("net_dev", root_members, size=40)
    names = {
        "net_dev": w.add_string("net_dev"),
        "socket_prog": w.add_string("socket_prog"),
        "xdp_prog": w.add_string("xdp_prog"),
    }
    return names, root_id, w


# ---------------------------------------------------------------------------
# ELF builder
# ---------------------------------------------------------------------------


@dataclass
class _Sec:
    name: str
    sh_type: int
    flags: int
    data: bytes
    link: int = 0
    info: int = 0
    align: int = 1
    entsize: int = 0


def _ldimm64() -> bytes:
    # BPF_LD|BPF_IMM|BPF_DW r0 = 0 : the first half carries opcode 0x18 and
    # the second (high-32) half is a bare word whose opcode field is 0.  A
    # bpf_insn is 8 bytes: code(1) jt(1) jf(1) off(2) imm(4).
    first = struct.pack("<BBhi", BPF_LD_IMM64_CODE, 0, 0, 0)
    second = struct.pack("<BBhi", 0, 0, 0, 0)
    return first + second


def _build_elf(sections: list[_Sec], *, e_machine: int = EM_BPF,
               e_type: int = ET_REL) -> bytes:
    """Assemble an ELF64 LE relocatable object from named sections.

    A null section is prepended and a .shstrtab is appended automatically.
    Section payloads are laid out in declaration order after the ELF header.
    """
    # Build .shstrtab.
    shstr = bytearray(b"\x00")
    name_offsets: dict[str, int] = {}
    for s in sections:
        name_offsets[s.name] = len(shstr)
        shstr += s.name.encode() + b"\x00"
    shstr_name_off = len(shstr)
    shstr += b".shstrtab\x00"

    all_secs = [None] + sections + [
        _Sec(".shstrtab", SHT_STRTAB, 0, bytes(shstr), align=1)]
    shstrndx = len(all_secs) - 1

    # Layout payloads after the 64-byte ELF header.
    cursor = ELF64_HDR_SIZE
    offsets: list[int] = [0]
    for s in all_secs[1:]:
        if s.sh_type == SHT_NOBITS:
            offsets.append(cursor)  # occupies no file space
            continue
        if s.align > 1:
            cursor = (cursor + s.align - 1) // s.align * s.align
        offsets.append(cursor)
        cursor += len(s.data)
    e_shoff = cursor

    # ELF header.
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident
    ehdr += struct.pack("<H", e_type)
    ehdr += struct.pack("<H", e_machine)
    ehdr += struct.pack("<I", 1)                 # e_version
    ehdr += struct.pack("<Q", 0)                 # e_entry
    ehdr += struct.pack("<Q", 0)                 # e_phoff
    ehdr += struct.pack("<Q", e_shoff)           # e_shoff
    ehdr += struct.pack("<I", 0)                 # e_flags
    ehdr += struct.pack("<H", ELF64_HDR_SIZE)    # e_ehsize
    ehdr += struct.pack("<H", 0)                 # e_phentsize
    ehdr += struct.pack("<H", 0)                 # e_phnum
    ehdr += struct.pack("<H", ELF64_SHDR_SIZE)   # e_shentsize
    ehdr += struct.pack("<H", len(all_secs))     # e_shnum
    ehdr += struct.pack("<H", shstrndx)          # e_shstrndx
    assert len(ehdr) == ELF64_HDR_SIZE

    out = bytearray(ehdr)
    # Payload bytes.
    for i, s in enumerate(all_secs[1:], start=1):
        if s.sh_type == SHT_NOBITS:
            continue
        off = offsets[i]
        if len(out) < off:
            out += b"\x00" * (off - len(out))
        out += s.data

    # Section header table.
    for i, s in enumerate(all_secs):
        if i == 0:
            out += b"\x00" * ELF64_SHDR_SIZE
            continue
        sh = struct.pack("<I", name_offsets.get(s.name, shstr_name_off))
        sh += struct.pack("<I", s.sh_type)
        sh += struct.pack("<Q", s.flags)
        sh += struct.pack("<Q", 0)               # sh_addr
        sh += struct.pack("<Q", offsets[i])      # sh_offset
        sh += struct.pack("<Q", s.size if s.sh_type == SHT_NOBITS
                          else len(s.data))      # sh_size
        sh += struct.pack("<I", s.link)
        sh += struct.pack("<I", s.info)
        sh += struct.pack("<Q", s.align)
        sh += struct.pack("<Q", s.entsize)
        out += sh
    return bytes(out)


def _symtab_sections(sym_name: str = "net_dev") -> tuple[_Sec, _Sec, int, int]:
    """Build .strtab + .symtab with a single global object symbol."""
    strtab = bytearray(b"\x00")
    name_off = len(strtab)
    strtab += sym_name.encode() + b"\x00"

    # Null symbol (24 zero bytes) + one GLOBAL NOTYPE symbol (st_shndx set by
    # caller via info; here placeholder section index 1).
    null_sym = b"\x00" * 24
    st_info = (1 << 4) | 0  # STB_GLOBAL, STT_NOTYPE
    sym = struct.pack("<I", name_off)
    sym += struct.pack("<B", st_info)
    sym += struct.pack("<B", 0)                  # st_other
    sym += struct.pack("<H", 1)                  # st_shndx -> first PROGBITS
    sym += struct.pack("<Q", 0)                  # st_value
    sym += struct.pack("<Q", 0)                  # st_size
    symtab = null_sym + sym
    return (_Sec(".strtab", SHT_STRTAB, 0, bytes(strtab), align=1),
            _Sec(".symtab", SHT_SYMTAB, 0, symtab, align=8, entsize=24),
            name_off, 2)


def _access_string(w: BtfWriter, indexes: list[int]) -> int:
    # Pass the raw u32 payload (no terminator); add_raw_string appends the
    # single NUL terminator that delimits the access string.
    raw = b"".join(struct.pack("<I", x) for x in indexes)
    return w.add_raw_string(raw)


def build_valid_bpf_object() -> bytes:
    """A legal .bpf.o with two exec sections and a guarded optional field."""
    names, root_id, w = _object_btf()

    # Access strings (root slot 0 -> symbol-driven root).
    acc_ifindex = _access_string(w, [0, 0])                 # .ifindex
    acc_mtu = _access_string(w, [0, 1])                     # .mtu
    acc_inner = _access_string(w, [0, 2, 0])               # .(anon).inner_a
    acc_packets = _access_string(w, [0, 3, 0])             # .stats->packets
    acc_feature_exists = _access_string(w, [0, 4])         # .feature
    acc_name = _access_string(w, [0, 5])                   # .name

    # Executable section bytes: LD_IMM64 pairs (one per CO-RE relocation).
    # socket_prog: ifindex(off0), mtu(size1), anon inner(off0), stats->packets
    # (off0), feature exists(2), feature byte-offset(0).
    sock_insns = _ldimm64() * 6
    sock_rela_entries = [
        (0, 1, CORE_KIND_BYTE_OFFSET, acc_ifindex),
        (16, 1, CORE_KIND_BYTE_SIZE, acc_mtu),
        (32, 1, CORE_KIND_BYTE_OFFSET, acc_inner),
        (48, 1, CORE_KIND_BYTE_OFFSET, acc_packets),
        (64, 1, CORE_KIND_FIELD_EXISTS, acc_feature_exists),
        (80, 1, CORE_KIND_BYTE_OFFSET, acc_feature_exists),
    ]
    # xdp_prog: feature exists + offset (optional), name offset.
    xdp_insns = _ldimm64() * 3
    xdp_rela_entries = [
        (0, 1, CORE_KIND_FIELD_EXISTS, acc_feature_exists),
        (16, 1, CORE_KIND_BYTE_OFFSET, acc_feature_exists),
        (32, 1, CORE_KIND_BYTE_OFFSET, acc_name),
    ]

    # Rela sections (Elf64_Rela: r_offset, r_info=sym<<32|type, r_addend).
    def rela_buf(entries, symidx: int) -> bytes:
        out = bytearray()
        for insn_off, _kind_unused, _core_kind, _acc in entries:
            r_info = (symidx << 32) | 1  # R_BPF_64_64
            out += struct.pack("<QQq", insn_off, r_info, 0)
        return bytes(out)

    # func_info / line_info / core_relo per section, then BTF.ext assembly.
    btf_ext = _build_btf_ext(
        w, names, root_id,
        {"socket_prog": sock_rela_entries, "xdp_prog": xdp_rela_entries})

    # Serialize the BTF exactly once, after every string has been interned.
    btf_final = w.serialize()

    # Null symbol occupies index 0; the single global object symbol is index 1.
    symidx = 1
    strtab, symtab, name_off, _symidx = _symtab_sections()
    sock = _Sec("socket_prog", SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR, sock_insns, align=8)
    xdp = _Sec("xdp_prog", SHT_PROGBITS,
               SHF_ALLOC | SHF_EXECINSTR, xdp_insns, align=8)
    idx_sock = 1
    idx_xdp = 2
    idx_strtab = 7  # final order (null=0): sock,xdp,rela,rela,BTF,BTF.ext,
    idx_symtab = 8  # .strtab=7, .symtab=8
    symtab.link = idx_strtab  # .symtab.sh_link -> .strtab
    rela_sock = _Sec(
        ".relasocket_prog", SHT_RELA, 0,
        rela_buf(sock_rela_entries, symidx), link=idx_symtab, info=idx_sock,
        align=8, entsize=24)
    rela_xdp = _Sec(
        ".relaxdp_prog", SHT_RELA, 0,
        rela_buf(xdp_rela_entries, symidx), link=idx_symtab, info=idx_xdp,
        align=8, entsize=24)
    sections = [
        sock, xdp, rela_sock, rela_xdp,
        _Sec(".BTF", SHT_PROGBITS, 0, btf_final, align=4),
        _Sec(".BTF.ext", SHT_PROGBITS, 0, btf_ext, align=4),
        strtab, symtab,
    ]
    return _build_elf(sections)


def _build_btf_ext(w: BtfWriter, names: dict[str, int], root_id: int,
                   relo_map: dict[str, list[tuple[int, int, int, int]]]
                   ) -> bytes:
    """Assemble a .BTF.ext image (func_info + line_info + core_reloc)."""
    # func_info rec size 8, one record per section: [insn_off, type_id].
    func_rec_size = 8
    func_block = bytearray()
    for sec_name in relo_map:
        func_block += struct.pack("<II", names[sec_name], 1)
        func_block += struct.pack("<II", 0, root_id)
    func_len = len(func_block)

    # line_info rec size 16, one record per section:
    # [insn_off, file_name_off, line_off, line_col].
    line_rec_size = 16
    line_block = bytearray()
    file_name_off = w.add_string("probe.c")
    line_off = w.add_string("line")
    for sec_name in relo_map:
        line_block += struct.pack("<II", names[sec_name], 1)
        line_block += struct.pack("<IIII", 0, file_name_off, line_off, 1)
    line_len = len(line_block)

    hdr = struct.pack("<HBBIIIII", BTF_MAGIC, BTF_VERSION, 0,
                      BTF_HEADER_SIZE, func_rec_size, func_len,
                      line_rec_size, line_len)
    assert len(hdr) == 24

    core_block = bytearray()
    for sec_name, entries in relo_map.items():
        core_block += struct.pack("<II", names[sec_name], len(entries))
        for insn_off, _sym, kind, acc_off in entries:
            core_block += struct.pack(
                "<IIII", insn_off, root_id, acc_off, kind)
    core_rec_size = CORE_RECORD_SIZE
    out = hdr + bytes(func_block) + bytes(line_block)
    out += struct.pack("<I", core_rec_size)
    out += struct.pack("<I", len(core_block))
    out += bytes(core_block)
    return out


# ---------------------------------------------------------------------------
# Defective objects
# ---------------------------------------------------------------------------


def build_bad_machine() -> bytes:
    obj = bytearray(build_valid_bpf_object())
    struct.pack_into("<H", obj, 18, 62)  # e_machine = EM_X86_64, not EM_BPF
    return bytes(obj)


def build_bad_class() -> bytes:
    obj = bytearray(build_valid_bpf_object())
    obj[4] = 1  # EI_CLASS = ELFCLASS32
    return bytes(obj)


def build_bad_section_overlap() -> bytes:
    """Force two PROGBITS sections to claim the same file range."""
    obj = bytearray(build_valid_bpf_object())
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize = struct.unpack_from("<H", obj, 58)[0]
    # Section #1 (socket_prog) and #2 (xdp_prog): make #2 offset equal #1.
    off1 = struct.unpack_from("<Q", obj, e_shoff + 1 * e_shentsize + 24)[0]
    struct.pack_into("<Q", obj, e_shoff + 2 * e_shentsize + 24, off1)
    return bytes(obj)


def build_bad_section_oob() -> bytes:
    """Declare a section size that runs past the end of the object."""
    obj = bytearray(build_valid_bpf_object())
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize = struct.unpack_from("<H", obj, 58)[0]
    # Inflate sh_size of section #1.
    size_pos = e_shoff + 1 * e_shentsize + 32
    struct.pack_into("<Q", obj, size_pos, len(obj) + 4096)
    return bytes(obj)


def build_bad_rela_type() -> bytes:
    """Use an unsupported relocation type in a SHT_RELA record."""
    obj = bytearray(build_valid_bpf_object())
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize = struct.unpack_from("<H", obj, 58)[0]
    e_shnum = struct.unpack_from("<H", obj, 60)[0]
    # Find the first SHT_RELA section and corrupt its first r_info type.
    for i in range(1, e_shnum):
        base = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", obj, base + 4)[0]
        if sh_type == SHT_RELA:
            sh_off = struct.unpack_from("<Q", obj, base + 24)[0]
            r_info_pos = sh_off + 8
            struct.pack_into("<Q", obj, r_info_pos, (1 << 32) | 999)
            return bytes(obj)
    raise AssertionError("no rela section found")


def build_bad_truncated() -> bytes:
    """Truncate the file in the middle of the section-header table."""
    obj = build_valid_bpf_object()
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    # Keep the ELF header + payloads and only the first one-and-a-bit shdrs.
    cut = e_shoff + ELF64_SHDR_SIZE + 32
    return obj[:cut]


def build_bad_btf_ext_oob() -> bytes:
    """Inflate the core_relo length so its descriptor block runs past the
    end of .BTF.ext (and the object)."""
    obj = bytearray(build_valid_bpf_object())
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize = struct.unpack_from("<H", obj, 58)[0]
    e_shnum = struct.unpack_from("<H", obj, 60)[0]
    e_shstrndx = struct.unpack_from("<H", obj, 62)[0]
    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off = struct.unpack_from("<Q", obj, shstr_hdr + 24)[0]
    for i in range(1, e_shnum):
        base = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", obj, base)[0]
        end = obj.index(b"\x00", shstr_off + name_off)
        name = bytes(obj[shstr_off + name_off:end]).decode()
        if name == ".BTF.ext":
            sec_off = struct.unpack_from("<Q", obj, base + 24)[0]
            # BTF.ext header: func_rec_size(8) func_len(12) line_rec_size(16)
            # line_len(20); the core header follows after those two blocks.
            func_len = struct.unpack_from("<I", obj, sec_off + 12)[0]
            line_len = struct.unpack_from("<I", obj, sec_off + 20)[0]
            core_len_pos = sec_off + 24 + func_len + line_len + 4
            struct.pack_into("<I", obj, core_len_pos, 0x7FFFFFFF)
            return bytes(obj)
    raise AssertionError("no .BTF.ext section")


# ---------------------------------------------------------------------------
# Catalog / manifest
# ---------------------------------------------------------------------------


@dataclass
class BpfFixtureSpec:
    id: str
    file: str
    category: str
    verdict: str
    builder: Callable[[], bytes]
    expect_code: Optional[str] = None
    description: str = ""


BPF_FIXTURES: list[BpfFixtureSpec] = [
    BpfFixtureSpec("bpf_valid_probe", "bpf_valid_prog.bpf.o", "legal",
                   "valid", build_valid_bpf_object,
                   description="Legal EM_BPF ET_REL object: two exec sections, "
                               ".BTF + .BTF.ext with 16-byte core_relos, "
                               "anonymous member, PTR deref and an optional "
                               "feature field guarded by FIELD_EXISTS."),
    BpfFixtureSpec("bpf_bad_machine", "bpf_bad_machine.bpf.o",
                   "bad-header", "invalid", build_bad_machine,
                   "elf_bad_machine",
                   "e_machine rewritten to EM_X86_64(62) instead of EM_BPF."),
    BpfFixtureSpec("bpf_bad_class", "bpf_bad_class.bpf.o", "bad-header",
                   "invalid", build_bad_class, "elf_bad_class",
                   "EI_CLASS rewritten to ELFCLASS32(1)."),
    BpfFixtureSpec("bpf_bad_section_overlap",
                   "bpf_bad_section_overlap.bpf.o", "section-overlap",
                   "invalid", build_bad_section_overlap,
                   "elf_sections_overlap",
                   "Two executable sections claim overlapping file ranges."),
    BpfFixtureSpec("bpf_bad_section_oob", "bpf_bad_section_oob.bpf.o",
                   "section-oob", "invalid", build_bad_section_oob,
                   "elf_section_oob",
                   "A section sh_size is inflated past end of object."),
    BpfFixtureSpec("bpf_bad_rela_type", "bpf_bad_rela_type.bpf.o",
                   "bad-relo", "invalid", build_bad_rela_type,
                   "bpf_bad_rela_type",
                   "An Elf64_Rela uses an unsupported BPF relocation type."),
    BpfFixtureSpec("bpf_bad_truncated", "bpf_bad_truncated.bpf.o",
                   "truncated", "invalid", build_bad_truncated,
                   "elf_shtable_truncated",
                   "File truncated inside the section-header table."),
    BpfFixtureSpec("bpf_bad_btf_ext_oob", "bpf_bad_btf_ext_oob.bpf.o",
                   "bad-btf-ext", "invalid", build_bad_btf_ext_oob,
                   "btf_ext_core_oob",
                   "BTF.ext core_relo length inflated beyond the section."),
]


def generate_bpf_samples(outdir: str = BPF_SAMPLES_DIR,
                         *, self_check: bool = True) -> dict:
    from .elf import FileSource as ElfFileSource
    from .elf import ElfObject
    from .bpfobj import parse_bpf_object

    os.makedirs(outdir, exist_ok=True)
    manifest = {"format": "btf-platform-bpf-samples/v1",
                "e_machine": EM_BPF, "e_type": ET_REL, "fixtures": []}
    for spec in BPF_FIXTURES:
        data = spec.builder()
        path = os.path.join(outdir, spec.file)
        with open(path, "wb") as f:
            f.write(data)
        entry = {
            "id": spec.id, "file": spec.file, "category": spec.category,
            "verdict": spec.verdict, "size": len(data),
            "sha256": __import__("hashlib").sha256(data).hexdigest(),
            "description": spec.description,
            "expect": {"code": spec.expect_code, "offset": None},
        }
        if self_check:
            from .elf import open_elf
            if spec.verdict == "valid":
                with open_elf(path) as elf:
                    parsed = parse_bpf_object(elf)
                    entry["core_relo_count"] = len(parsed.core_relos)
                    entry["exec_sections"] = [
                        s.name for s in parsed.elf.exec_sections()]
            else:
                observed = _expect_error(path)
                if observed[0] != spec.expect_code:
                    raise AssertionError(
                        f"bpf fixture {spec.id}: expected {spec.expect_code}, "
                        f"got {observed[0]}")
                entry["expect"]["offset"] = observed[1]
                entry["observed"] = {"code": observed[0],
                                     "offset": observed[1]}
        manifest["fixtures"].append(entry)

    with open(os.path.join(outdir, "manifest.json"), "w",
              encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return manifest


def _expect_error(path: str) -> tuple[str, Optional[int]]:
    from .elf import open_elf
    from .bpfobj import parse_bpf_object, BpfObjectError
    try:
        with open_elf(path) as elf:
            parse_bpf_object(elf)
    except BpfObjectError as e:
        return e.code, e.offset
    except Exception as e:  # ElfError is a BtfError subclass
        return getattr(e, "code", type(e).__name__), getattr(e, "offset", None)
    raise AssertionError("expected a parse error but object was accepted")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Generate eBPF .bpf.o corpus")
    p.add_argument("--out", default=BPF_SAMPLES_DIR)
    args = p.parse_args()
    m = generate_bpf_samples(args.out)
    print(f"generated {len(m['fixtures'])} BPF fixtures in {args.out}")
    for e in m["fixtures"]:
        print(f"  {e['id']:28s} {e['verdict']:7s} {e['size']:>7d} "
              f"{e['expect']['code']}")
