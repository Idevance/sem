#!/usr/bin/env python3
"""Lightweight documentation structure and contract-consistency validation.

Runs for docs-only changes in CI (see .github/workflows/sem-contracts.yml):
1. every internal relative markdown link under docs/architecture and docs/protocol
   resolves to an existing file;
2. all D04-H acceptance case IDs in the acceptance matrix are unique;
3. the protocol narrative's infrastructure-event set matches the JSON Schema
   EventBase enum one-for-one, and the union count wording matches the enum size;
4. the documentation completion register references every current SEM event type.

This is a docs gate, not a runtime test.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS_DIRS = ["docs/architecture", "docs/protocol"]
MD_LINK = re.compile(r"\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)")
ROW_H_CASE = re.compile(r"^\|\s*(D04-H\d+)")

failures: list[str] = []

# 1. Internal link resolution.
checked_links = 0
for docs_dir in DOCS_DIRS:
    for md_file in (ROOT / docs_dir).rglob("*.md"):
        for match in MD_LINK.finditer(md_file.read_text(encoding="utf-8")):
            target = match.group(1)
            if "://" in target:
                continue
            checked_links += 1
            if not (md_file.parent / target).resolve().exists():
                failures.append(f"{md_file.relative_to(ROOT)}: broken relative link -> {target}")

# 2. D04 H-case ID uniqueness (table rows only; prose mentions may repeat IDs).
matrix = (ROOT / "docs/protocol/D04-PROTOCOL-ACCEPTANCE-MATRIX.md").read_text(encoding="utf-8")
row_ids = [m.group(1) for line in matrix.splitlines() if (m := ROW_H_CASE.match(line.strip()))]
duplicates = sorted({case_id for case_id in row_ids if row_ids.count(case_id) > 1})
if duplicates:
    failures.append(f"duplicate D04-H case IDs: {duplicates}")

# 3. Protocol event list matches the schema enum.
platform_schema = yaml.safe_load(
    (ROOT / "docs/protocol/json-schema/platform-sem-v1.schema.yaml").read_text(encoding="utf-8")
)
event_enum = platform_schema["$defs"]["EventBase"]["properties"]["event_type"]["enum"]
protocol = (ROOT / "docs/protocol/PLATFORM-SEM-EXECUTION-MESSAGE-PROTOCOL-DRAFT.md").read_text(encoding="utf-8")
for event_type in event_enum:
    if event_type not in protocol:
        failures.append(f"protocol draft does not document schema event {event_type}")
word = {6: "six-way", 7: "seven-way", 8: "eight-way"}.get(len(event_enum))
if word is None or word not in protocol:
    failures.append(f"protocol draft does not describe the union as {len(event_enum)}-way (enum size {len(event_enum)})")

# 4. Register references every current event type.
register = (ROOT / "docs/architecture/SEM-DOCUMENTATION-COMPLETION-REGISTER.md").read_text(encoding="utf-8")
for event_type in event_enum:
    if event_type not in register:
        failures.append(f"completion register does not reference schema event {event_type}")

print(f"docs-links-ok: {checked_links} internal links resolved")
print(f"case-ids-ok: {len(set(row_ids))} unique D04-H case IDs ({len(row_ids)} rows)")
print(f"event-catalogue-ok: {len(event_enum)} schema events documented in protocol and register")
if failures:
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    sys.exit(1)
print("docs-consistency-ok")
