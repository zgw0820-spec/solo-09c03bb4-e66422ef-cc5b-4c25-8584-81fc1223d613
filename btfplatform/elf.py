"""Minimal, memory-frugal ELF64 little-endian (eBPF ``.bpf.o``) model.

The target object is a 64-bit little-endian relocatable ELF
(``EI_CLASS=ELFCLASS64``, ``EI_DATA=ELFDATA2LSB``, ``e_type=ET_REL``,
``e_machine=EM_BPF=247``).  This module implements just enough of the ELF
specification to:

* walk the ELF header and the section-header table with hard bounds checks;
* map section names through ``.shstrtab`` and locate the BTF/BTF.ext/relocation
  and executable sections the platform needs;
* read/write BPF instruction words and the 16-byte ELF64 ``Elf64_Rela``
  relocation records;
* rebuild an object after section replacement while keeping every untouched
  section's *bytes and file offset identical*.

Every structural defect raises :class:`ElfError` carrying the absolute byte
``offset`` (inside the whole object) and a stable reason code, mirroring the
byte-precise error contract of the BTF validator.  The parser works on a
:class:`~btfplatform.btf.Source` (file-backed via ``pread`` for the service
path), so a large object is never duplicated into the heap.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Optional

from .btf import BtfError, FileSource, Source

# ---------------------------------------------------------------------------
# ELF constants (include/uapi/linux/elf.h, elf-em.h)
# ---------------------------------------------------------------------------

ELFMAG = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1

ET_REL = 1
EM_BPF = 247

# Section header sh_type values.
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8

# Section header sh_flags bits.
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# Special section indexes.
SHN_UNDEF = 0

ELF64_HDR_SIZE = 64
ELF64_SHDR_SIZE = 64
ELF64_RELA_SIZE = 24
ELF64_SYM_SIZE = 24

# BPF instruction is 8 bytes (struct bpf_insn).
BPF_INSN_SIZE = 8

# Relocation type used by libbpf/LLVM for BPF CO-RE and most BPF relocations.
R_BPF_64_64 = 1
R_BPF_64_32 = 10


class ElfError(BtfError):
    """A byte-precise ELF / BPF-object parse error."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Section:
    index: int
    name: str
    sh_type: int
    flags: int
    addr: int
    offset: int          # absolute file offset of section data (sh_offset)
    size: int            # sh_size
    link: int
    info: int
    addralign: int
    entsize: int

    @property
    def is_executable(self) -> bool:
        return bool(self.flags & SHF_EXECINSTR)

    @property
    def is_nobits(self) -> bool:
        return self.sh_type == SHT_NOBITS

    @property
    def end(self) -> int:
        return self.offset + self.size


@dataclass
class Rela:
    """One 24-byte ``Elf64_Rela`` record."""
    offset: int          # r_offset (section-relative)
    sym: int             # r_info >> 32
    rtype: int           # r_info & 0xffffffff
    addend: int          # signed r_addend
    file_off: int        # absolute offset of this record in the file


@dataclass
class ElfSym:
    index: int
    name: str
    info: int
    other: int
    shndx: int
    value: int
    size: int


def _read_cstr_at(src: Source, off: int, hard_limit: int) -> bytes:
    end = off
    hard = min(hard_limit, src.size)
    while end < hard:
        if src.read(end, 1) == b"\x00":
            return src.read(off, end - off)
        end += 1
    raise ElfError("shstrtab_unterminated",
                   "section name is not NUL-terminated inside .shstrtab",
                   offset=off)


class ElfObject:
    """Parsed view of an ELF64 little-endian relocatable object."""

    def __init__(self, src: Source):
        self.src = src
        self.sections: list[Section] = []
        self._by_name: dict[str, Section] = {}
        self._parse()

    # -- parsing ------------------------------------------------------------

    def _u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.src.read(off, 2))[0]

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.src.read(off, 4))[0]

    def _u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self.src.read(off, 8))[0]

    def _parse(self) -> None:
        src = self.src
        if src.size < ELF64_HDR_SIZE:
            raise ElfError(
                "elf_header_truncated",
                f"object is {src.size} bytes, need at least {ELF64_HDR_SIZE} "
                f"for an ELF64 header",
                offset=src.size, field="e_ident",
                details={"actual_size": src.size, "required": ELF64_HDR_SIZE})

        ident = src.read(0, 16)
        if ident[:4] != ELFMAG:
            raise ElfError(
                "elf_bad_magic",
                f"bad ELF magic {ident[:4].hex()} at byte 0 (expected 7f454c46)",
                offset=0, field="e_ident[EI_MAG]",
                details={"actual": ident[:4].hex(), "expected": ELFMAG.hex()})
        if ident[4] != ELFCLASS64:
            raise ElfError(
                "elf_bad_class",
                f"EI_CLASS={ident[4]} at byte 4: only ELFCLASS64 (2) is "
                f"supported (got {'32-bit' if ident[4] == 1 else ident[4]})",
                offset=4, field="e_ident[EI_CLASS]",
                details={"ei_class": ident[4], "expected": ELFCLASS64})
        if ident[5] != ELFDATA2LSB:
            raise ElfError(
                "elf_bad_endian",
                f"EI_DATA={ident[5]} at byte 5: only little-endian (1) is "
                f"supported",
                offset=5, field="e_ident[EI_DATA]",
                details={"ei_data": ident[5], "expected": ELFDATA2LSB})
        if ident[6] != EV_CURRENT:
            raise ElfError(
                "elf_bad_version",
                f"EI_VERSION={ident[6]} at byte 6 must be EV_CURRENT(1)",
                offset=6, field="e_ident[EI_VERSION]",
                details={"ei_version": ident[6]})

        e_type = self._u16(16)
        e_machine = self._u16(18)
        e_version = self._u32(20)
        e_shoff = self._u64(40)
        e_ehsize = self._u16(52)
        e_shentsize = self._u16(58)
        e_shnum = self._u16(60)
        e_shstrndx = self._u16(62)

        if e_type != ET_REL:
            raise ElfError(
                "elf_bad_type",
                f"e_type={e_type} at byte 16: eBPF objects must be ET_REL(1)",
                offset=16, field="e_type",
                details={"e_type": e_type, "expected": ET_REL})
        if e_machine != EM_BPF:
            raise ElfError(
                "elf_bad_machine",
                f"e_machine={e_machine} at byte 18: expected EM_BPF(247)",
                offset=18, field="e_machine",
                details={"e_machine": e_machine, "expected": EM_BPF})
        if e_version != EV_CURRENT:
            raise ElfError("elf_bad_e_version",
                           f"e_version={e_version} at byte 20 must be 1",
                           offset=20, field="e_version",
                           details={"e_version": e_version})
        if e_ehsize != ELF64_HDR_SIZE:
            raise ElfError("elf_bad_ehsize",
                           f"e_ehsize={e_ehsize} at byte 52 must be 64",
                           offset=52, field="e_ehsize",
                           details={"e_ehsize": e_ehsize})
        if e_shentsize != ELF64_SHDR_SIZE:
            raise ElfError(
                "elf_bad_shentsize",
                f"e_shentsize={e_shentsize} at byte 58 must be 64 for ELF64",
                offset=58, field="e_shentsize",
                details={"e_shentsize": e_shentsize})
        if e_shnum == 0:
            raise ElfError("elf_no_sections",
                           "e_shnum=0: object has no section headers",
                           offset=60, field="e_shnum")
        if e_shoff == 0 or e_shoff >= src.size:
            raise ElfError(
                "elf_shoff_oob",
                f"e_shoff={e_shoff} at byte 40 is outside the object "
                f"(size={src.size})",
                offset=40, field="e_shoff",
                details={"e_shoff": e_shoff, "object_size": src.size})
        table_end = e_shoff + e_shentsize * e_shnum
        if table_end > src.size:
            raise ElfError(
                "elf_shtable_truncated",
                f"section header table [{e_shoff},{table_end}) exceeds object "
                f"size {src.size}",
                offset=e_shoff, field="e_shoff",
                details={"table_end": table_end, "object_size": src.size})
        if e_shstrndx == 0 or e_shstrndx >= e_shnum:
            raise ElfError(
                "elf_bad_shstrndx",
                f"e_shstrndx={e_shstrndx} at byte 62 is not a valid section "
                f"index (e_shnum={e_shnum})",
                offset=62, field="e_shstrndx",
                details={"e_shstrndx": e_shstrndx, "e_shnum": e_shnum})

        raw_sections: list[Optional[Section]] = [None] * e_shnum
        for i in range(e_shnum):
            base = e_shoff + i * e_shentsize
            name_off = self._u32(base)
            sh_type = self._u32(base + 4)
            flags = self._u64(base + 8)
            addr = self._u64(base + 16)
            sh_offset = self._u64(base + 24)
            sh_size = self._u64(base + 32)
            link = self._u32(base + 40)
            info = self._u32(base + 44)
            addralign = self._u64(base + 48)
            entsize = self._u64(base + 56)

            if i != 0 and sh_type != SHT_NOBITS:
                if sh_offset > src.size or sh_offset + sh_size > src.size:
                    raise ElfError(
                        "elf_section_oob",
                        f"section #{i} data [{sh_offset},"
                        f"{sh_offset + sh_size}) exceeds object size "
                        f"{src.size}",
                        offset=base + 24, field="sh_offset",
                        details={"section_index": i, "sh_offset": sh_offset,
                                 "sh_size": sh_size, "object_size": src.size})
            raw_sections[i] = Section(
                index=i, name="", sh_type=sh_type, flags=flags, addr=addr,
                offset=sh_offset, size=sh_size, link=link, info=info,
                addralign=addralign, entsize=entsize)

        # Resolve names through .shstrtab.
        shstr = raw_sections[e_shstrndx]
        if shstr.sh_type != SHT_STRTAB:
            raise ElfError(
                "elf_shstrtab_bad_type",
                f"e_shstrndx points at section #{e_shstrndx} of type "
                f"{shstr.sh_type}, expected SHT_STRTAB(3)",
                offset=e_shoff + e_shstrndx * e_shentsize + 4,
                field="sh_type")
        for i, sec in enumerate(raw_sections):
            if i == 0:
                continue
            no = self._u32(e_shoff + i * e_shentsize)
            if no >= shstr.size:
                raise ElfError(
                    "elf_shname_oob",
                    f"section #{i} sh_name={no} beyond .shstrtab size "
                    f"{shstr.size}",
                    offset=e_shoff + i * e_shentsize, field="sh_name",
                    details={"section_index": i, "sh_name": no,
                             "shstrtab_size": shstr.size})
            name = _read_cstr_at(
                src, shstr.offset + no, shstr.offset + shstr.size).decode(
                "utf-8", "replace")
            sec.name = name
            if name and name not in self._by_name:
                self._by_name[name] = sec

        self.sections = raw_sections  # type: ignore[assignment]
        self.e_shoff = e_shoff
        self.e_shnum = e_shnum
        self.e_shstrndx = e_shstrndx

        self._check_overlaps()

    def _check_overlaps(self) -> None:
        """PROGBITS/relocation/string sections must not overlap each other."""
        spans = [(s.offset, s.end, s.index, s.name)
                 for s in self.sections
                 if s.index != 0 and not s.is_nobits and s.size > 0]
        spans.sort()
        for (o1, e1, i1, n1), (o2, e2, i2, n2) in zip(spans, spans[1:]):
            if o2 < e1:
                raise ElfError(
                    "elf_sections_overlap",
                    f"section #{i1} ({n1 or '?'}) [{o1},{e1}) overlaps "
                    f"section #{i2} ({n2 or '?'}) [{o2},{e2}); first "
                    f"overlap byte {o2}",
                    offset=o2, field="sh_offset",
                    details={"sections": [i1, i2],
                             "ranges": [[o1, e1], [o2, e2]]})

    # -- access -------------------------------------------------------------

    def section(self, name: str) -> Optional[Section]:
        return self._by_name.get(name)

    def require(self, name: str) -> Section:
        sec = self._by_name.get(name)
        if sec is None:
            raise ElfError("elf_missing_section",
                           f"required section {name!r} not found in object",
                           offset=None, details={"section": name})
        return sec

    def section_bytes(self, sec: Section) -> bytes:
        if sec.is_nobits:
            return b"\x00" * sec.size
        return self.src.read(sec.offset, sec.size)

    def rela_for(self, sec: Section) -> Optional[Section]:
        """Return the SHT_RELA section that relocates ``sec`` (``.rela<name>``
        or via the ``sh_info`` back-reference)."""
        candidate = self._by_name.get(".rela" + sec.name)
        if candidate is not None and candidate.sh_type == SHT_RELA \
                and candidate.info == sec.index:
            return candidate
        for s in self.sections:
            if s and s.sh_type == SHT_RELA and s.info == sec.index:
                return s
        return None

    def read_relas(self, rela_sec: Section) -> list[Rela]:
        if rela_sec.entsize not in (0, ELF64_RELA_SIZE):
            raise ElfError(
                "elf_rela_bad_entsize",
                f"rela section {rela_sec.name!r} sh_entsize="
                f"{rela_sec.entsize}, expected 24",
                offset=rela_sec.index * 0 + self.e_shoff
                + rela_sec.index * ELF64_SHDR_SIZE + 56,
                details={"section": rela_sec.name})
        if rela_sec.size % ELF64_RELA_SIZE != 0:
            raise ElfError(
                "elf_rela_truncated",
                f"rela section {rela_sec.name!r} size {rela_sec.size} is not "
                f"a multiple of 24",
                offset=rela_sec.offset, field="rela.records",
                details={"section": rela_sec.name, "size": rela_sec.size})
        out: list[Rela] = []
        count = rela_sec.size // ELF64_RELA_SIZE
        for i in range(count):
            off = rela_sec.offset + i * ELF64_RELA_SIZE
            r_offset, r_info, r_addend = struct.unpack(
                "<QQq", self.src.read(off, ELF64_RELA_SIZE))
            out.append(Rela(offset=r_offset, sym=r_info >> 32,
                            rtype=r_info & 0xFFFFFFFF, addend=r_addend,
                            file_off=off))
        return out

    def exec_sections(self) -> list[Section]:
        return [s for s in self.sections
                if s and s.is_executable and s.sh_type == SHT_PROGBITS]

    def read_symbols(self) -> list[ElfSym]:
        """Read the ``.symtab`` (SHT_SYMTAB) entries with names resolved."""
        symtab = next((s for s in self.sections
                       if s and s.sh_type == SHT_SYMTAB), None)
        if symtab is None:
            return []
        if symtab.entsize not in (0, ELF64_SYM_SIZE):
            raise ElfError(
                "elf_sym_bad_entsize",
                f".symtab sh_entsize={symtab.entsize}, expected 24",
                offset=self.e_shoff + symtab.index * ELF64_SHDR_SIZE + 56)
        if symtab.size % ELF64_SYM_SIZE != 0:
            raise ElfError(
                "elf_sym_truncated",
                f".symtab size {symtab.size} is not a multiple of 24",
                offset=symtab.offset)
        strtab = self.sections[symtab.link] if symtab.link < len(self.sections) \
            else None
        count = symtab.size // ELF64_SYM_SIZE
        out: list[ElfSym] = []
        for i in range(count):
            base = symtab.offset + i * ELF64_SYM_SIZE
            st_name = self._u32(base)
            st_info = self.src.read(base + 4, 1)[0]
            st_other = self.src.read(base + 5, 1)[0]
            st_shndx = self._u16(base + 6)
            st_value = self._u64(base + 8)
            st_size = self._u64(base + 16)
            name = ""
            if st_name and strtab is not None and st_name < strtab.size:
                name = _read_cstr_at(
                    self.src, strtab.offset + st_name,
                    strtab.offset + strtab.size).decode("utf-8", "replace")
            out.append(ElfSym(i, name, st_info, st_other, st_shndx,
                              st_value, st_size))
        return out

    def close(self) -> None:
        self.src.close()

    def __enter__(self) -> "ElfObject":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def open_elf(path: str) -> ElfObject:
    return ElfObject(FileSource(path))


# ---------------------------------------------------------------------------
# Instruction helpers
# ---------------------------------------------------------------------------


def parse_insn(word: bytes) -> dict:
    code, regs, off, imm = struct.unpack_from("<BBh i".replace(" ", ""), word, 0)
    return {"code": code, "jt": regs & 0x0F, "jf": regs >> 4,
            "off": off, "imm": imm}


def pack_insn(code: int, regs: int = 0, off: int = 0, imm: int = 0) -> bytes:
    """Pack a full 8-byte ``struct bpf_insn`` (code, regs byte, s16 off, imm)."""
    return struct.pack("<BBhi", code & 0xFF, regs & 0xFF,
                       off & 0xFFFF, imm & 0xFFFFFFFF)


def patch_imm(word: bytes, imm: int) -> bytes:
    """Rewrite only the signed-32 ``imm`` field, preserving code/regs/off."""
    code, regs, off, _old = struct.unpack_from("<BBhi", word, 0)
    return struct.pack("<BBhi", code, regs, off, imm & 0xFFFFFFFF)


#: An opcode that no BPF program may legitimately use.  Written into
#: companion instructions of a guarded (optional) missing field so the dead
#: branch cannot execute if the verifier ever reaches it.
BPF_ILLEGAL_OPCODE = 0xFF

#: ``BPF_LD | BPF_IMM | BPF_DW`` opens a two-instruction 64-bit immediate.
BPF_LD_IMM64_CODE = 0x18


def is_ldimm64_pair(insns: bytes, idx: int) -> bool:
    """True if instruction ``idx`` is the first half of an LD_IMM64 pair."""
    if idx < 0 or (idx + 1) * BPF_INSN_SIZE > len(insns):
        return False
    code = insns[idx * BPF_INSN_SIZE]
    return code == BPF_LD_IMM64_CODE


# ---------------------------------------------------------------------------
# Object rebuild
# ---------------------------------------------------------------------------


@dataclass
class SectionReplacement:
    name: str
    data: bytes


def rebuild_elf(original: bytes, replacements: dict[str, bytes]) -> bytes:
    """Rebuild an ELF64 object, replacing named sections' bytes.

    Every section *not* in ``replacements`` keeps its exact original bytes and
    its original ``sh_offset`` whenever it still fits; replaced sections are
    re-laid-out in the freed/new space.  The ELF header (except nothing
    structural), section count, section order and the section-header table
    stay identical in meaning.  The returned object passes the same parser.
    """
    if len(original) < ELF64_HDR_SIZE:
        raise ElfError("elf_header_truncated", "original object too short",
                       offset=len(original))
    e_shoff = struct.unpack_from("<Q", original, 40)[0]
    e_shentsize = struct.unpack_from("<H", original, 58)[0]
    e_shnum = struct.unpack_from("<H", original, 60)[0]
    e_shstrndx = struct.unpack_from("<H", original, 62)[0]

    def sh_field(i: int, rel: int) -> int:
        return e_shoff + i * e_shentsize + rel

    # Snapshot original section metadata.
    metas = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        metas.append({
            "name_off": struct.unpack_from("<I", original, base)[0],
            "type": struct.unpack_from("<I", original, base + 4)[0],
            "flags": struct.unpack_from("<Q", original, base + 8)[0],
            "addr": struct.unpack_from("<Q", original, base + 16)[0],
            "offset": struct.unpack_from("<Q", original, base + 24)[0],
            "size": struct.unpack_from("<Q", original, base + 32)[0],
            "link": struct.unpack_from("<I", original, base + 40)[0],
            "info": struct.unpack_from("<I", original, base + 44)[0],
            "align": struct.unpack_from("<Q", original, base + 48)[0],
            "entsize": struct.unpack_from("<Q", original, base + 56)[0],
        })

    # Section names for replacement lookup.
    shstr = metas[e_shstrndx]
    def sec_name(i: int) -> str:
        no = metas[i]["name_off"]
        start = shstr["offset"] + no
        end = original.index(b"\x00", start)
        return original[start:end].decode("utf-8", "replace")

    name_to_idx = {sec_name(i): i for i in range(1, e_shnum)}

    # Compute the new size/offset of every section.  Untouched PROGBITS/RELA/
    # STRTAB sections keep their original offset (and therefore bytes); only
    # replaced (and any displaced) sections are re-placed.
    new_sizes: dict[int, int] = {}
    for name, data in replacements.items():
        if name not in name_to_idx:
            raise ElfError("elf_replace_unknown_section",
                           f"cannot replace missing section {name!r}",
                           offset=None, details={"section": name})
        new_sizes[name_to_idx[name]] = len(data)

    # The region available for section payload data is everything before the
    # section-header table.
    data_ceiling = e_shoff

    # Reserve original offsets for untouched, non-nobits sections.
    reserved: list[tuple[int, int, int]] = []  # (start,end,index)
    plan: dict[int, tuple[int, int]] = {}      # index -> (offset,size)
    for i, m in enumerate(metas):
        if i == 0 or m["type"] == SHT_NOBITS:
            continue
        if i in new_sizes:
            continue  # laid out below
        if m["offset"] + m["size"] <= data_ceiling:
            reserved.append((m["offset"], m["offset"] + m["size"], i))
            plan[i] = (m["offset"], m["size"])
    reserved.sort()

    def fits(start: int, size: int) -> bool:
        end = start + size
        if end > data_ceiling:
            return False
        for r0, r1, _ri in reserved:
            if start < r1 and r0 < end:
                return False
        return True

    # Place replaced sections into free gaps; grow the file if none fits.
    append_cursor = max(
        (r1 for r0, r1, _ri in reserved), default=ELF64_HDR_SIZE)
    # Honour original alignment when appending.
    for i in sorted(new_sizes):
        size = new_sizes[i]
        align = max(1, metas[i]["align"])
        placed = False
        # Search gaps between reserved spans.
        cursor = ELF64_HDR_SIZE
        for r0, r1, _ri in reserved:
            aligned = (cursor + align - 1) // align * align
            if aligned + size <= r0:
                plan[i] = (aligned, size)
                reserved.append((aligned, aligned + size, i))
                reserved.sort()
                placed = True
                break
            cursor = max(cursor, r1)
        if not placed:
            aligned = (max(cursor, append_cursor) + align - 1) // align * align
            plan[i] = (aligned, size)
            append_cursor = aligned + size
            reserved.append((aligned, append_cursor, i))
            reserved.sort()

    file_size_needed = max(
        [e_shoff + e_shentsize * e_shnum]
        + [off + size for off, size in plan.values()])

    out = bytearray(file_size_needed)
    out[:len(original[:file_size_needed])] = original[:file_size_needed]
    # If we grew beyond the original, the tail is already zero-filled.

    # Copy untouched section bytes (they remain at their original offsets).
    for i, m in enumerate(metas):
        if i == 0 or m["type"] == SHT_NOBITS or i in new_sizes:
            continue
        off, size = plan[i]
        out[off:off + size] = original[m["offset"]:m["offset"] + size]

    # Write replaced section bytes.
    for name, data in replacements.items():
        i = name_to_idx[name]
        off, _size = plan[i]
        out[off:off + len(data)] = data

    # Rewrite section headers with the new offsets/sizes.
    for i, m in enumerate(metas):
        if i == 0:
            continue
        base = e_shoff + i * e_shentsize
        if m["type"] == SHT_NOBITS:
            continue
        off, size = plan[i]
        struct.pack_into("<Q", out, base + 24, off)
        struct.pack_into("<Q", out, base + 32, size)

    return bytes(out)
