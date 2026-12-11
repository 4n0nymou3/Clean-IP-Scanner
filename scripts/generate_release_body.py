import argparse
import os
import sys

from project_metadata import ROOT, MetadataError, METADATA_PATH, load_metadata, read_exact, render_template, write_exact

TEMPLATE_PATH = ROOT / ".github" / "release-body.template.md"
REQUIRED_PLACEHOLDERS = ("PROJECT_VERSION", "RELEASE_NOTES", "GITHUB_REPOSITORY")


def build_release_body(repository, metadata_path=METADATA_PATH, template_path=TEMPLATE_PATH):
    if not repository:
        raise MetadataError("repository is required (use --repository or set GITHUB_REPOSITORY)")
    metadata = load_metadata(metadata_path)
    try:
        template = read_exact(template_path)
    except OSError as error:
        raise MetadataError(f"cannot read {template_path}: {error}")
    values = {
        "PROJECT_VERSION": metadata["version"],
        "RELEASE_NOTES": metadata["release_notes"],
        "GITHUB_REPOSITORY": repository,
    }
    return render_template(template, values, REQUIRED_PLACEHOLDERS)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(description="Generate the GitHub Release body from project-metadata.json")
    parser.add_argument("--output", required=True)
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--metadata", default=str(METADATA_PATH))
    parser.add_argument("--template", default=str(TEMPLATE_PATH))
    return parser.parse_args(argv)


def main(argv=None):
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        body = build_release_body(arguments.repository, arguments.metadata, arguments.template)
    except MetadataError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    write_exact(arguments.output, body)
    print(f"generated {arguments.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
