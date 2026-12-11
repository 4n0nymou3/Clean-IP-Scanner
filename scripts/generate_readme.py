import argparse
import sys

from project_metadata import ROOT, MetadataError, METADATA_PATH, load_metadata, read_exact, render_template, write_exact

TEMPLATE_PATH = ROOT / "README.template.md"
OUTPUT_PATH = ROOT / "README.md"
REQUIRED_PLACEHOLDERS = ("PROJECT_VERSION",)


def build_readme(metadata_path=METADATA_PATH, template_path=TEMPLATE_PATH):
    metadata = load_metadata(metadata_path)
    try:
        template = read_exact(template_path)
    except OSError as error:
        raise MetadataError(f"cannot read {template_path}: {error}")
    return render_template(template, {"PROJECT_VERSION": metadata["version"]}, REQUIRED_PLACEHOLDERS)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Generate README.md from README.template.md and project-metadata.json")
    parser.add_argument("--check", action="store_true", help="verify README.md is up to date without modifying it")
    parser.add_argument("--metadata", default=str(METADATA_PATH))
    parser.add_argument("--template", default=str(TEMPLATE_PATH))
    parser.add_argument("--output", default=str(OUTPUT_PATH))
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        generated = build_readme(arguments.metadata, arguments.template)
    except MetadataError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if arguments.check:
        try:
            current = read_exact(arguments.output)
        except OSError as error:
            print(f"error: cannot read {arguments.output}: {error}", file=sys.stderr)
            return 1
        if current != generated:
            print(f"error: {arguments.output} is out of date. Run: python scripts/generate_readme.py", file=sys.stderr)
            return 1
        print(f"{arguments.output} is up to date")
        return 0
    write_exact(arguments.output, generated)
    print(f"generated {arguments.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
