"""Check local implementation links and exact Go test names in the matrix."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "protocol.md"
STATUSES = {"Verified", "Partial", "Difference", "Review", "Mismatch", "Out of scope"}


def check():
    rows = 0
    for number, line in enumerate(MATRIX.read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("| ") or line.startswith(("| Section ", "| --- ")):
            continue
        rows += 1
        fields = [cell.strip() for cell in line.strip("|").split("|")]
        where = f"{MATRIX.name} line {number}"
        if len(fields) != 5 or not all(fields) or fields[2] not in STATUSES:
            raise SystemExit(f"{where} has a malformed row or unknown status")
        if not re.fullmatch(r"\[\d+(?:\.\d+)*\]\(https://learn\.microsoft\.com/[^)]+\)", fields[0]):
            raise SystemExit(f"{where} needs a Microsoft specification link")
        links = re.findall(r"\[([^]]+)\]\(\.\./([\w./-]+\.go)\)", fields[3])
        tested = False
        for label, path in links:
            source = (ROOT / path).resolve()
            if not source.is_relative_to(ROOT) or not source.is_file():
                raise SystemExit(f"{where} cannot find {path}")
            if path.endswith("_test.go"):
                pattern = rf"^func {re.escape(label)}\("
                if not re.search(pattern, source.read_text(encoding="utf-8"), re.MULTILINE):
                    raise SystemExit(f"{where} cannot find {label} in {path}")
                tested = True
        if fields[2] == "Verified" and (not tested or not any(not p.endswith("_test.go") for _, p in links)):
            raise SystemExit(f"{where} needs both implementation and test links")
    if not rows:
        raise SystemExit("No protocol rows found")
    print(f"Checked {rows} protocol rows")


if __name__ == "__main__":
    check()
