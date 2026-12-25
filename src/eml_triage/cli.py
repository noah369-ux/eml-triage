"""Command-line entry point for eml-triage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eml_triage import __version__
from eml_triage.formatters import render
from eml_triage.parser import EmlParseError
from eml_triage.triage import analyze


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eml-triage",
        description=(
            "Offline triage of a saved .eml file: header checks, Received hop chain, "
            "and defanged indicators. Nothing is executed or fetched."
        ),
    )
    parser.add_argument("path", help="path to a .eml file")
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--include-private-ips",
        action="store_true",
        help="include RFC 1918, loopback, and other non-public IPs in the indicator list",
    )
    parser.add_argument(
        "--no-defang",
        action="store_true",
        help="print indicators as they appear, without hxxp or [.] defanging",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of standard output",
    )
    parser.add_argument("--version", action="version", version=f"eml-triage {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    path = Path(args.path)

    try:
        report = analyze(
            path,
            include_private_ips=args.include_private_ips,
            defang=not args.no_defang,
        )
    except FileNotFoundError:
        print(f"eml-triage: file not found: {path}", file=sys.stderr)
        return 2
    except IsADirectoryError:
        print(f"eml-triage: expected a file, got a directory: {path}", file=sys.stderr)
        return 2
    except EmlParseError as exc:
        print(f"eml-triage: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"eml-triage: could not read {path}: {exc}", file=sys.stderr)
        return 2

    output = render(report, args.format)
    if args.output:
        try:
            Path(args.output).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"eml-triage: could not write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
