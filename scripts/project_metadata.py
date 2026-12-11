import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
METADATA_PATH = ROOT / "project-metadata.json"
EXPECTED_FIELDS = ("version", "release_notes")
VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
PLACEHOLDER_PATTERN = re.compile(r"\{\{([^{}]*)\}\}")


class MetadataError(Exception):
    pass


def load_metadata(path=METADATA_PATH):
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as error:
        raise MetadataError(f"cannot read {path}: {error}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise MetadataError(f"{path} is not valid JSON: {error}")
    if not isinstance(data, dict):
        raise MetadataError(f"{path} must contain a JSON object")
    missing = [field for field in EXPECTED_FIELDS if field not in data]
    if missing:
        raise MetadataError(f"{path} is missing required field(s): {', '.join(missing)}")
    unexpected = sorted(set(data) - set(EXPECTED_FIELDS))
    if unexpected:
        raise MetadataError(f"{path} contains unexpected field(s): {', '.join(unexpected)}")
    version = data["version"]
    if not isinstance(version, str) or not VERSION_PATTERN.match(version):
        raise MetadataError(f"version must be a string like 1.2.3, got {version!r}")
    notes = data["release_notes"]
    if not isinstance(notes, str) or not notes.strip():
        raise MetadataError("release_notes must be a non-empty string")
    for number, line in enumerate(notes.split("\n"), start=1):
        if not line.startswith("- ") or not line[2:].strip():
            raise MetadataError(f"release_notes line {number} must be a bullet starting with '- '")
    return {"version": version, "release_notes": notes}


def render_template(template, values, required=()):
    names = [match.strip() for match in PLACEHOLDER_PATTERN.findall(template)]
    unknown = sorted({name for name in names if name not in values})
    if unknown:
        raise MetadataError(f"unexpected placeholder(s): {', '.join(unknown)}")
    absent = [name for name in required if name not in names]
    if absent:
        raise MetadataError(f"missing required placeholder(s): {', '.join(absent)}")
    return PLACEHOLDER_PATTERN.sub(lambda match: values[match.group(1).strip()], template)


def read_exact(path):
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write_exact(path, text):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def main(argv):
    if len(argv) != 2 or argv[1] not in ("version", "release-notes"):
        print("usage: project_metadata.py version|release-notes", file=sys.stderr)
        return 2
    try:
        metadata = load_metadata()
    except MetadataError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(metadata["version" if argv[1] == "version" else "release_notes"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
