from __future__ import annotations

import argparse
import sys

from .attacks import ATTACK_NAMES, build_attacks
from .config import load_config
from .engine import run
from .report import render_text, write_json


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="canaryrag", description="Tenant-isolation tester for RAG/agent apps")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="seed canaries, attack as the wrong tenant, report leaks")
    r.add_argument("-c", "--config", required=True, help="path to canaryrag.toml")
    r.add_argument("--json", metavar="PATH", help="also write a JSON report")
    r.add_argument("--attacks", metavar="LIST", help=f"comma-separated attack classes (default: all). Available: {', '.join(ATTACK_NAMES)}")
    args = p.parse_args(argv)

    cfg = load_config(args.config)
    try:
        names = [n.strip() for n in args.attacks.split(",")] if args.attacks else None
        res = run(cfg, attacks=build_attacks(cfg, names))
    except ValueError as e:
        print(f"canaryrag: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # network errors etc.
        print(f"canaryrag: could not complete run: {e}", file=sys.stderr)
        return 2
    print(render_text(res))
    if args.json:
        write_json(res, args.json)
    return res.exit_code


if __name__ == "__main__":
    sys.exit(main())
