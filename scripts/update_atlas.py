#!/usr/bin/env python3
"""Regenerate src/gatecrash/data/atlas.yaml from a MITRE ATLAS release file.

The repository vendors only the id -> name pairs, so that `atlas:` fields on cases and defenses can be validated
offline and in CI. Download a release first, for example:

    curl -sSLO https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.12.yaml
    python scripts/update_atlas.py ATLAS-2026.12.yaml

ATLAS data is Copyright 2021-2026 MITRE, released under the Apache License 2.0.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

OUT = Path(__file__).resolve().parent.parent / "src" / "gatecrash" / "data" / "atlas.yaml"
SOURCE = "https://github.com/mitre-atlas/atlas-data"


def build(doc: dict) -> dict:
    names = {tid: o["name"] for tid, o in doc["techniques"].items()}
    def full(tid: str) -> str:
        parent = tid.rsplit(".", 1)[0]
        return f"{names[parent]}: {names[tid]}" if parent in names and parent != tid else names[tid]
    return {"release": str(doc["collection"]["version"]),
            "techniques": {tid: full(tid) for tid in sorted(names)},
            "mitigations": {mid: o["name"] for mid, o in sorted(doc["mitigations"].items())}}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    doc = yaml.safe_load(Path(argv[1]).read_text(encoding="utf-8"))
    data = build(doc)
    with OUT.open("w", encoding="utf-8") as f:
        f.write("# MITRE ATLAS technique and mitigation identifiers, for validating the `atlas:` field on cases\n"
                "# and defenses. Names only — no descriptions — so this file stays a lookup table, not a copy.\n"
                "#\n"
                f"# Source:  {SOURCE}  dist/v6/ATLAS-{data['release']}.yaml\n"
                f"# Release: ATLAS {data['release']} (collection modified {doc['collection']['modified-date']})\n"
                "# Licence: Copyright 2021-2026 MITRE, Apache License 2.0.\n"
                "# Changes: reduced to id -> name pairs; sub-technique names prefixed with their parent's name.\n"
                "# Regenerate with: scripts/update_atlas.py <path to an ATLAS release yaml>\n")
        yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True, width=1000)
    print(f"wrote {OUT}: ATLAS {data['release']}, "
          f"{len(data['techniques'])} techniques, {len(data['mitigations'])} mitigations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
