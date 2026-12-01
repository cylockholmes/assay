"""Console entry point: `assay mission ...` is handled here, everything else
falls through to assay.cli untouched.

Kept separate from cli.py so the mission command is added without editing the
main parser. `assay mission --help` shows mission's own options.
"""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args and args[0] == "mission":
        from assay import mission
        return mission.main(args[1:])
    from assay.cli import main as cli_main
    return cli_main()
