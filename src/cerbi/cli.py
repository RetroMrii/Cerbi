"""Cerbi command-line interface."""

import argparse
from importlib.metadata import version


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbi",
        description=(
            "Evidence-driven security analytics and decision support framework."
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {version('cerbi')}",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)

    parser.print_help()

    return 0
