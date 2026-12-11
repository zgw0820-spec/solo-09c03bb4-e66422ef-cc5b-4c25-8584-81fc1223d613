"""Command line interface for the BTF platform.

Examples
--------
python -m btfplatform.cli gen-samples --out samples
python -m btfplatform.cli verify samples/bad_magic_swapped.btf
python -m btfplatform.cli resolve samples/valid_probe_demo_a.btf \
    --access task_struct.mm->pgd
python -m btfplatform.cli trim samples/valid_probe_demo_a.btf \
    --access task_struct.pid --access task_struct.spin -o /tmp/min.btf \
    --report /tmp/min.report.json
python -m btfplatform.cli serve --port 8080
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from contextlib import contextmanager
from typing import Optional

from . import __version__
from .btf import BtfError, BtfIndex, FileSource, read_header
from .resolve import PathError, resolve_access
from .samplegen import SAMPLES_DIR, generate_all
from .trimmer import export_bundle
from .validator import verify_path


@contextmanager
def open_index(path: str):
    src = FileSource(path)
    try:
        yield BtfIndex(src, read_header(src))
    finally:
        src.close()


def _print(obj) -> None:
    json.dump(obj, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def cmd_verify(args) -> int:
    report = verify_path(args.file, compute_hash=not args.no_hash,
                         lint=args.lint)
    _print(report)
    if not report.get("valid"):
        return 2
    return 0


def cmd_gen_samples(args) -> int:
    m = generate_all(args.out, include_large=not args.no_large)
    print(f"generated {len(m['fixtures'])} fixtures in {args.out}")
    return 0


def cmd_fixtures(args) -> int:
    from .library import SampleLibrary
    lib = SampleLibrary(args.data_dir or "/tmp/btf-cli-data",
                        args.samples_dir or SAMPLES_DIR)
    _print(lib.list_fixtures())
    return 0


def _build_specs(args) -> list[dict]:
    specs: list[dict] = []
    for a in args.access or []:
        specs.append({"root": None, "path": a})
    if args.root:
        paths = args.path or []
        if not paths:
            raise SystemExit("--root requires at least one --path")
        for p in paths:
            specs.append({"root": args.root, "path": p})
    if not specs:
        raise SystemExit("provide --access 'root.member' or --root R --path P")
    return specs


def cmd_resolve(args) -> int:
    specs = _build_specs(args)
    out = []
    failed = False
    with open_index(args.kernel) as idx:
        for spec in specs:
            try:
                rp = resolve_access(idx, spec["root"], spec["path"])
                out.append(rp.to_dict())
            except PathError as e:
                failed = True
                d = e.to_dict()
                d["request"] = spec
                out.append({"ok": False, "error": d})
    _print({"kernel": args.kernel, "resolutions": out})
    return 2 if failed else 0


def cmd_trim(args) -> int:
    specs = _build_specs(args)
    paths = []
    with open_index(args.kernel) as idx:
        for spec in specs:
            paths.append(resolve_access(idx, spec["root"], spec["path"]))
        data, manifest, consistency = export_bundle(
            idx, paths, specs, kernel_id=args.kernel,
            probe_ids=args.probe_id or [])
    with open(args.output, "wb") as f:
        f.write(data)
    report = manifest.to_dict()
    report["consistency"] = consistency
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    _print({"output": args.output, "size": len(data),
            "exported_type_count": manifest.exported_type_count,
            "generated_fwds": manifest.generated_fwds,
            "consistent": consistency["all_relocations_consistent"],
            "report": args.report})
    return 0 if consistency["all_relocations_consistent"] else 3


def cmd_gen_bpf_samples(args) -> int:
    from .bpfsample import generate_bpf_samples
    m = generate_bpf_samples(args.out)
    print(f"generated {len(m['fixtures'])} eBPF .bpf.o fixtures in {args.out}")
    return 0


def cmd_serve(args) -> int:
    from .server import main as serve_main
    argv = ["--host", args.host, "--port", str(args.port),
            "--data-dir", args.data_dir, "--samples-dir", args.samples_dir]
    if args.seed:
        argv.append("--seed")
    return serve_main(argv)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="btfplatform",
                                description="BTF v1 verification / trimming platform")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify", help="verify a BTF file")
    pv.add_argument("file")
    pv.add_argument("--no-hash", action="store_true")
    pv.add_argument("--lint", action="store_true", help="include deep warnings")
    pv.set_defaults(func=cmd_verify)

    pg = sub.add_parser("gen-samples", help="generate the BTF sample corpus")
    pg.add_argument("--out", default=SAMPLES_DIR)
    pg.add_argument("--no-large", action="store_true")
    pg.set_defaults(func=cmd_gen_samples)

    pb = sub.add_parser("gen-bpf-samples",
                        help="generate the eBPF .bpf.o object corpus")
    pb.add_argument("--out",
                    default=os.path.join(SAMPLES_DIR, "bpf"))
    pb.set_defaults(func=cmd_gen_bpf_samples)

    pf = sub.add_parser("fixtures", help="list shipped fixtures")
    pf.add_argument("--data-dir", default=None)
    pf.add_argument("--samples-dir", default=SAMPLES_DIR)
    pf.set_defaults(func=cmd_fixtures)

    pr = sub.add_parser("resolve", help="resolve field paths against a kernel BTF")
    pr.add_argument("kernel")
    pr.add_argument("--access", action="append",
                    help="full path including root, e.g. task_struct.mm->pgd")
    pr.add_argument("--root", default=None)
    pr.add_argument("--path", action="append", help="member tail for --root")
    pr.set_defaults(func=cmd_resolve)

    pt = sub.add_parser("trim", help="export minimal merged BTF for accesses")
    pt.add_argument("kernel")
    pt.add_argument("--access", action="append")
    pt.add_argument("--root", default=None)
    pt.add_argument("--path", action="append")
    pt.add_argument("--output", "-o", required=True)
    pt.add_argument("--report", default=None)
    pt.add_argument("--probe-id", action="append")
    pt.set_defaults(func=cmd_trim)

    ps = sub.add_parser("serve", help="start the HTTP service")
    ps.add_argument("--host", default=os.environ.get("BTF_HOST", "0.0.0.0"))
    ps.add_argument("--port", type=int,
                    default=int(os.environ.get("BTF_PORT", "8080")))
    ps.add_argument("--data-dir",
                    default=os.environ.get("BTF_DATA_DIR", "/workspace/data"))
    ps.add_argument("--samples-dir",
                    default=os.environ.get("BTF_SAMPLES_DIR", SAMPLES_DIR))
    ps.add_argument("--seed", action="store_true")
    ps.set_defaults(func=cmd_serve)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except PathError as e:
        _print({"ok": False, "error": e.to_dict()})
        return 2
    except BtfError as e:
        _print({"ok": False, "error": e.to_dict()})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
