"""BTF verification, sample library, probe binding and minimal export platform.

Pure Python standard library implementation of a 64-bit little-endian BTF v1
(``0xEB9F``)核验 / 裁剪 service.

Modules
-------
btf        - binary layout constants, bounded sources, compact type index, writer
validator  - structural + semantic BTF verification with byte-precise errors
samplegen  - deterministic corpus of legal and defective BTF fixtures
resolve    - root-composite field path resolution (``.`` / ``->``, bit offsets)
trimmer    - merged minimal legal BTF export with FWD rewriting
library    - persisted sample library with the 7-kind admission gate
store      - kernels / probes / bindings persistence and domain operations
elf        - bounded ELF64 little-endian (EM_BPF=247) object parser/rebuilder
bpfobj     - .bpf.o CO-RE relocation engine (16-byte core_relo, three kinds)
bpfstore   - .bpf.o registry, atomic multi-kernel bind/unbind and export
bpfsample  - deterministic legal and defective .bpf.o object corpus
server     - stdlib HTTP/JSON service
cli        - command line interface
"""

__version__ = "1.0.0"
