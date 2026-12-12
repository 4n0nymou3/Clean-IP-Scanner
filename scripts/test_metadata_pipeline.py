import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import generate_readme
import generate_release_body
import project_metadata
from project_metadata import MetadataError, ROOT, load_metadata, render_template

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "release.yml"
SCANNED_SUFFIXES = {".go", ".sh", ".yml", ".yaml", ".py"}
SCANNED_NAMES = {"README.template.md", "release-body.template.md"}
SKIPPED_DIRECTORIES = {".git", "node_modules", "__pycache__"}

VALID_NOTES = "- first change\n- second change"


def write_metadata(directory, payload):
    path = Path(directory) / "project-metadata.json"
    text = payload if isinstance(payload, str) else json.dumps(payload)
    path.write_text(text, encoding="utf-8")
    return path


def valid_payload(**overrides):
    payload = {"version": "1.2.3", "release_notes": VALID_NOTES}
    payload.update(overrides)
    return payload


def run_script(name, *arguments):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / name), *arguments],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )


def literal_version_pattern(version):
    return re.compile(r"(?<![\w.])" + re.escape(version) + r"(?![\w.])")


def scanned_files():
    for current, directories, names in os.walk(ROOT):
        directories[:] = [name for name in directories if name not in SKIPPED_DIRECTORIES]
        for name in names:
            path = Path(current) / name
            if path.suffix in SCANNED_SUFFIXES or name in SCANNED_NAMES:
                yield path


class MetadataFileTests(unittest.TestCase):
    def test_file_is_valid_json_with_exactly_two_fields(self):
        data = json.loads((ROOT / "project-metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(list(data), ["version", "release_notes"])

    def test_loader_accepts_the_real_metadata(self):
        metadata = load_metadata()
        self.assertRegex(metadata["version"], r"^\d+\.\d+\.\d+$")
        lines = metadata["release_notes"].split("\n")
        self.assertTrue(lines)
        self.assertTrue(all(line.startswith("- ") for line in lines))

    def test_version_command_prints_the_metadata_version(self):
        result = run_script("project_metadata.py", "version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), load_metadata()["version"])

    def test_release_notes_command_prints_the_metadata_notes(self):
        result = run_script("project_metadata.py", "release-notes")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.rstrip("\n"), load_metadata()["release_notes"])


class MetadataValidationTests(unittest.TestCase):
    def assert_rejected(self, payload, fragment):
        with tempfile.TemporaryDirectory() as directory:
            path = write_metadata(directory, payload)
            with self.assertRaises(MetadataError) as context:
                load_metadata(path)
            self.assertIn(fragment, str(context.exception))

    def test_valid_metadata_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_metadata(directory, valid_payload())
            self.assertEqual(load_metadata(path), valid_payload())

    def test_invalid_json_is_rejected_clearly(self):
        self.assert_rejected("{not json", "not valid JSON")

    def test_non_object_is_rejected(self):
        self.assert_rejected("[1, 2]", "must contain a JSON object")

    def test_missing_version_is_rejected(self):
        self.assert_rejected({"release_notes": VALID_NOTES}, "missing required field(s): version")

    def test_missing_release_notes_is_rejected(self):
        self.assert_rejected({"version": "1.2.3"}, "missing required field(s): release_notes")

    def test_extra_fields_are_rejected(self):
        self.assert_rejected(valid_payload(extra="x"), "unexpected field(s): extra")

    def test_malformed_versions_are_rejected(self):
        for version in ["1.2", "v1.2.3", "1.2.3-beta", "01.2.3", "1.2.3.4", "", " 1.2.3", "1.2.x"]:
            with self.subTest(version=version):
                self.assert_rejected(valid_payload(version=version), "version must be a string like 1.2.3")

    def test_non_string_version_is_rejected(self):
        self.assert_rejected(valid_payload(version=5), "version must be a string like 1.2.3")

    def test_empty_notes_are_rejected(self):
        self.assert_rejected(valid_payload(release_notes="  "), "release_notes must be a non-empty string")

    def test_non_string_notes_are_rejected(self):
        self.assert_rejected(valid_payload(release_notes=["- a"]), "release_notes must be a non-empty string")

    def test_notes_that_are_not_bullets_are_rejected(self):
        self.assert_rejected(valid_payload(release_notes="- ok\nplain line"), "line 2 must be a bullet")

    def test_blank_lines_inside_notes_are_rejected(self):
        self.assert_rejected(valid_payload(release_notes="- ok\n\n- again"), "line 2 must be a bullet")

    def test_missing_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(MetadataError) as context:
                load_metadata(Path(directory) / "absent.json")
            self.assertIn("cannot read", str(context.exception))

    def test_command_line_fails_clearly_on_invalid_metadata(self):
        result = run_script("generate_readme.py", "--metadata", str(ROOT / "README.template.md"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("error:", result.stderr)


class TemplateRenderingTests(unittest.TestCase):
    def test_every_occurrence_is_replaced(self):
        rendered = render_template("a {{X}} b {{X}} c", {"X": "1"}, ("X",))
        self.assertEqual(rendered, "a 1 b 1 c")

    def test_unknown_placeholder_is_rejected(self):
        with self.assertRaises(MetadataError) as context:
            render_template("{{X}} {{Y}}", {"X": "1"})
        self.assertIn("unexpected placeholder(s): Y", str(context.exception))

    def test_missing_required_placeholder_is_rejected(self):
        with self.assertRaises(MetadataError) as context:
            render_template("no placeholders", {"X": "1"}, ("X",))
        self.assertIn("missing required placeholder(s): X", str(context.exception))

    def test_substituted_text_is_not_expanded_again(self):
        self.assertEqual(render_template("{{X}}", {"X": "{{X}}"}), "{{X}}")

    def test_text_without_placeholders_is_unchanged(self):
        text = "line one\r\n  {single}\n\n"
        self.assertEqual(render_template(text, {"X": "1"}), text)


class ReadmeGenerationTests(unittest.TestCase):
    def test_committed_readme_matches_the_generated_content(self):
        generated = generate_readme.build_readme()
        self.assertEqual(project_metadata.read_exact(ROOT / "README.md"), generated)

    def test_check_mode_succeeds_on_the_repository(self):
        result = run_script("generate_readme.py", "--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_template_contains_the_version_placeholder(self):
        template = project_metadata.read_exact(ROOT / "README.template.md")
        self.assertGreaterEqual(template.count("{{PROJECT_VERSION}}"), 1)

    def test_readme_shows_the_metadata_version(self):
        readme = project_metadata.read_exact(ROOT / "README.md")
        self.assertIn(f"Version: {load_metadata()['version']}", readme)
        self.assertNotIn("{{", readme)

    def test_check_mode_detects_a_stale_readme_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "README.md"
            stale = project_metadata.read_exact(ROOT / "README.md").replace(
                f"Version: {load_metadata()['version']}", "Version: 0.0.0"
            )
            project_metadata.write_exact(output, stale)
            result = run_script("generate_readme.py", "--check", "--output", str(output))
            self.assertEqual(result.returncode, 1)
            self.assertIn("out of date", result.stderr)
            self.assertEqual(project_metadata.read_exact(output), stale)

    def test_check_mode_detects_extra_edits_to_the_generated_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "README.md"
            project_metadata.write_exact(output, generate_readme.build_readme() + "\nmanual edit")
            self.assertEqual(run_script("generate_readme.py", "--check", "--output", str(output)).returncode, 1)

    def test_check_mode_reports_a_missing_readme(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_script("generate_readme.py", "--check", "--output", str(Path(directory) / "README.md"))
            self.assertEqual(result.returncode, 1)

    def test_generation_writes_the_expected_file_and_is_repeatable(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "README.md"
            self.assertEqual(run_script("generate_readme.py", "--output", str(output)).returncode, 0)
            first = project_metadata.read_exact(output)
            self.assertEqual(run_script("generate_readme.py", "--output", str(output)).returncode, 0)
            self.assertEqual(project_metadata.read_exact(output), first)
            self.assertEqual(first, project_metadata.read_exact(ROOT / "README.md"))

    def test_only_placeholder_lines_differ_from_the_template(self):
        template = project_metadata.read_exact(ROOT / "README.template.md").split("\n")
        readme = project_metadata.read_exact(ROOT / "README.md").split("\n")
        self.assertEqual(len(template), len(readme))
        for template_line, readme_line in zip(template, readme):
            if template_line != readme_line:
                self.assertIn("{{PROJECT_VERSION}}", template_line)

    def test_unexpected_placeholder_in_the_template_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = write_metadata(directory, valid_payload())
            template = Path(directory) / "template.md"
            template.write_text("Version: {{PROJECT_VERSION}} {{SOMETHING_ELSE}}", encoding="utf-8")
            result = run_script("generate_readme.py", "--metadata", str(metadata), "--template", str(template),
                                "--output", str(Path(directory) / "out.md"))
            self.assertEqual(result.returncode, 2)
            self.assertIn("SOMETHING_ELSE", result.stderr)

    def test_template_without_the_version_placeholder_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = write_metadata(directory, valid_payload())
            template = Path(directory) / "template.md"
            template.write_text("Version: 1.2.3 hard coded", encoding="utf-8")
            result = run_script("generate_readme.py", "--metadata", str(metadata), "--template", str(template),
                                "--output", str(Path(directory) / "out.md"))
            self.assertEqual(result.returncode, 2)
            self.assertIn("PROJECT_VERSION", result.stderr)

    def test_line_endings_and_missing_trailing_newline_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = write_metadata(directory, valid_payload())
            template = Path(directory) / "template.md"
            project_metadata.write_exact(template, "a\r\nVersion: {{PROJECT_VERSION}}\r\nend")
            output = Path(directory) / "out.md"
            self.assertEqual(run_script("generate_readme.py", "--metadata", str(metadata), "--template", str(template),
                                        "--output", str(output)).returncode, 0)
            self.assertEqual(project_metadata.read_exact(output), "a\r\nVersion: 1.2.3\r\nend")


class ReleaseBodyTests(unittest.TestCase):
    def test_body_is_built_from_the_metadata(self):
        metadata = load_metadata()
        body = generate_release_body.build_release_body("owner/repo")
        self.assertIn(f"## Clean IP Scanner v{metadata['version']}", body)
        self.assertIn(f"### What's New in v{metadata['version']}", body)
        self.assertIn(metadata["release_notes"], body)
        self.assertIn("https://github.com/owner/repo/releases/latest/download/clean-ip-scanner-arm64.zip", body)
        self.assertIn("https://raw.githubusercontent.com/owner/repo/main/install.sh", body)
        self.assertNotIn("{{", body)

    def test_notes_keep_their_order_and_text(self):
        metadata = load_metadata()
        body = generate_release_body.build_release_body("owner/repo")
        positions = [body.index(line) for line in metadata["release_notes"].split("\n")]
        self.assertEqual(positions, sorted(positions))

    def test_static_sections_are_kept(self):
        body = generate_release_body.build_release_body("owner/repo")
        for fragment in ["### Installation (Direct Download)", "### Installation (Build from Source with Xray)",
                         "### Usage", "### Xray Mode Configuration", "Made with love for Iranian users"]:
            self.assertIn(fragment, body)

    def test_repository_is_required(self):
        with self.assertRaises(MetadataError):
            generate_release_body.build_release_body("")

    def test_command_line_writes_the_body_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "body.md"
            result = run_script("generate_release_body.py", "--repository", "owner/repo", "--output", str(output))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(project_metadata.read_exact(output), generate_release_body.build_release_body("owner/repo"))

    def test_command_line_fails_without_a_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            environment = {key: value for key, value in os.environ.items() if key != "GITHUB_REPOSITORY"}
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "generate_release_body.py"), "--output",
                 str(Path(directory) / "body.md")],
                capture_output=True, text=True, env={**environment, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            self.assertEqual(result.returncode, 2)

    def test_template_uses_exactly_the_supported_placeholders(self):
        template = project_metadata.read_exact(generate_release_body.TEMPLATE_PATH)
        names = {match.strip() for match in project_metadata.PLACEHOLDER_PATTERN.findall(template)}
        self.assertEqual(names, set(generate_release_body.REQUIRED_PLACEHOLDERS))


class DocumentedBuildTests(unittest.TestCase):
    SETUP_PREFIXES = ("pkg ", "cd ", "git ")
    DEPENDENCY_COMMAND = "go mod tidy"
    BUILD_PREFIX = "CGO_ENABLED=0 go build"

    def documented_block(self):
        text = project_metadata.read_exact(ROOT / "README.template.md")
        blocks = [block for block in re.findall(r"```bash\n(.*?)```", text, re.S) if "go build" in block]
        self.assertEqual(len(blocks), 1, "the README must document exactly one source build command")
        return blocks[0]

    def documented_segments(self):
        joined = self.documented_block().replace("\\\n", "").strip()
        return [segment.strip() for segment in joined.split(" && ")]

    def runnable_segments(self):
        return [segment for segment in self.documented_segments() if not segment.startswith(self.SETUP_PREFIXES)]

    def segment_index(self, prefix):
        matches = [index for index, segment in enumerate(self.documented_segments()) if segment.startswith(prefix)]
        self.assertEqual(len(matches), 1, f"expected exactly one documented step starting with {prefix!r}")
        return matches[0]

    def build_environment(self):
        return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GOFLAGS": "-mod=readonly"}

    def fresh_copy(self, directory):
        workdir = Path(directory) / "Clean-IP-Scanner"
        shutil.copytree(ROOT, workdir, ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.zip", "clean-ip-scanner", "clean-ip-scanner-*", "scan_checkpoint*", "go.sum"))
        self.assertFalse((workdir / "go.sum").exists())
        return workdir

    def run_chain(self, segments, workdir):
        return subprocess.run(["bash", "-e", "-c", " && ".join(segments)], cwd=workdir,
                              capture_output=True, text=True, env=self.build_environment(), timeout=600)

    def guarded_chain(self, replace=None):
        segments = []
        for segment in self.runnable_segments():
            if replace and segment.startswith(replace[0]):
                segment = replace[1]
            elif segment.startswith(self.BUILD_PREFIX):
                segment = "echo BUILD_WAS_ATTEMPTED"
            segments.append(segment)
        return segments

    def test_documented_command_reads_the_version_and_injects_it(self):
        joined = " && ".join(self.documented_segments())
        self.assertRegex(
            joined,
            r"VERSION=\$\(python3 scripts/project_metadata\.py version\) && .*CGO_ENABLED=0 go build "
            r'-buildmode=pie -ldflags="-s -w -X main\.version=\$\{VERSION\}" -o clean-ip-scanner',
        )

    def test_documented_command_installs_the_packages_it_needs(self):
        install = self.documented_segments()[self.segment_index("pkg install -y")]
        for package in ("git", "python", "golang"):
            self.assertRegex(install, rf"\b{package}\b")

    def test_documented_command_prepares_dependencies_before_reading_the_version_and_building(self):
        dependencies = self.segment_index(self.DEPENDENCY_COMMAND)
        self.assertLess(dependencies, self.segment_index("VERSION="))
        self.assertLess(dependencies, self.segment_index(self.BUILD_PREFIX))
        self.assertLess(self.segment_index("VERSION="), self.segment_index(self.BUILD_PREFIX))

    def test_documented_command_is_one_unbroken_chain(self):
        lines = self.documented_block().strip().split("\n")
        for line in lines[:-1]:
            self.assertTrue(line.endswith(" && \\"), f"every step must continue the chain: {line!r}")
        self.assertFalse(lines[-1].endswith("\\"))

    def test_documented_command_never_hard_codes_the_version(self):
        self.assertIsNone(literal_version_pattern(load_metadata()["version"]).search(self.documented_block()))

    def test_building_without_dependency_preparation_fails_in_a_fresh_clone(self):
        if shutil.which("go") is None:
            self.skipTest("go is required")
        with tempfile.TemporaryDirectory() as directory:
            workdir = self.fresh_copy(directory)
            result = subprocess.run(["go", "build", "-o", "clean-ip-scanner"], cwd=workdir, capture_output=True,
                                    text=True, env=self.build_environment(), timeout=600)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("go.sum", result.stdout + result.stderr)
            self.assertFalse((workdir / "clean-ip-scanner").exists())

    def test_documented_command_prepares_dependencies_and_produces_a_binary_with_the_metadata_version(self):
        if shutil.which("go") is None or shutil.which("bash") is None:
            self.skipTest("go and bash are required to run the documented command")
        version = load_metadata()["version"]
        with tempfile.TemporaryDirectory() as directory:
            workdir = self.fresh_copy(directory)
            build = self.run_chain(self.runnable_segments(), workdir)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            self.assertTrue((workdir / "go.sum").is_file(), "the documented command did not prepare the dependencies")
            self.assertEqual((workdir / "go.mod").read_text(encoding="utf-8"), (ROOT / "go.mod").read_text(encoding="utf-8"),
                             "dependency preparation must not need to change go.mod")
            binary = workdir / "clean-ip-scanner"
            self.assertTrue(binary.is_file(), "the documented command did not create the binary")
            info = subprocess.run(["go", "version", "-m", str(binary)], capture_output=True, text=True,
                                  env=self.build_environment())
            self.assertIn(f'main.version={version}"', info.stdout)
            try:
                result = subprocess.run([str(binary)], cwd=workdir, stdin=subprocess.DEVNULL, capture_output=True,
                                        timeout=20, env=self.build_environment())
                output = result.stdout
            except subprocess.TimeoutExpired as expired:
                output = expired.stdout or b""
            banner = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", output.decode("utf-8", errors="replace"))
            self.assertIn(f"Version: {version}", banner)
            self.assertNotIn("Version: dev", banner)

    def test_failed_version_lookup_stops_the_build(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        segments = self.guarded_chain(("VERSION=", "VERSION=$(python3 scripts/does_not_exist.py version)"))
        segments = ["true" if segment == self.DEPENDENCY_COMMAND else segment for segment in segments]
        result = subprocess.run(["bash", "-c", " && ".join(segments)], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("BUILD_WAS_ATTEMPTED", result.stdout)

    def test_empty_version_stops_the_build(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        segments = self.guarded_chain(("VERSION=", "VERSION=$(true)"))
        segments = ["true" if segment == self.DEPENDENCY_COMMAND else segment for segment in segments]
        result = subprocess.run(["bash", "-c", " && ".join(segments)], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("BUILD_WAS_ATTEMPTED", result.stdout)

    def test_failed_dependency_preparation_stops_the_build(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        segments = self.guarded_chain((self.DEPENDENCY_COMMAND, "false"))
        result = subprocess.run(["bash", "-c", " && ".join(segments)], cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("BUILD_WAS_ATTEMPTED", result.stdout)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.version = load_metadata()["version"]

    def dispatch_section(self):
        start = self.text.index("workflow_dispatch:")
        return self.text[start:self.text.index("\njobs:")]

    def test_manual_version_input_is_gone(self):
        section = self.dispatch_section()
        self.assertNotIn("version:", section)
        self.assertNotIn("github.event.inputs.version", self.text)

    def test_prerelease_input_remains(self):
        section = self.dispatch_section()
        self.assertIn("prerelease:", section)
        self.assertIn("type: choice", section)
        self.assertIn("github.event.inputs.prerelease == 'true'", self.text)

    def test_release_tag_and_name_come_from_the_metadata(self):
        for key in ("tag_name", "name"):
            lines = [line for line in self.text.split("\n") if line.strip().startswith(f"{key}: v${{{{")]
            self.assertEqual(len(lines), 1, key)
            self.assertIn("steps.metadata.outputs.version", lines[0])

    def test_release_notes_come_from_the_generated_body(self):
        self.assertRegex(self.text, r"(?m)^\s+body_path: \$\{\{ runner\.temp \}\}/release-body\.md$")
        self.assertNotRegex(self.text, r"(?m)^\s+body:")
        self.assertIn("scripts/generate_release_body.py", self.text)
        self.assertNotIn("What's New", self.text)

    def test_binary_is_built_with_the_metadata_version(self):
        self.assertIn("-X main.version=${VERSION}", self.text)
        self.assertIn("VERSION: ${{ steps.metadata.outputs.version }}", self.text)

    def test_embedded_version_is_verified_exactly(self):
        self.assertIn('grep -F -e "main.version=${VERSION}\\""', self.text)

    def test_metadata_is_read_before_anything_is_built(self):
        self.assertLess(self.text.index("scripts/project_metadata.py version"), self.text.index("go build"))

    def test_validation_runs_before_building(self):
        validation = self.text.index("generate_readme.py --check")
        self.assertIn("unittest discover -s scripts", self.text)
        self.assertLess(validation, self.text.index("go build"))

    def test_validation_runs_after_go_and_its_dependencies_are_ready(self):
        validation = self.text.index("unittest discover -s scripts")
        self.assertLess(self.text.index("actions/setup-go"), validation)
        self.assertLess(self.text.index("go mod download"), validation)

    def test_workflow_holds_no_application_version(self):
        self.assertIsNone(literal_version_pattern(self.version).search(self.text))


class ToolchainConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.go_mod = (ROOT / "go.mod").read_text(encoding="utf-8")

    @staticmethod
    def as_tuple(version):
        return tuple(int(part) for part in re.findall(r"\d+", version))

    def test_workflow_go_satisfies_the_go_mod_requirement(self):
        required = re.search(r"(?m)^go (\d+(?:\.\d+)*)$", self.go_mod).group(1)
        configured = re.search(r"go-version: '(\d+\.\d+)\.x'", self.workflow).group(1)
        self.assertGreaterEqual(self.as_tuple(configured), self.as_tuple(required)[:2])

    def test_go_mod_declares_no_toolchain_or_replace_overrides(self):
        self.assertNotRegex(self.go_mod, r"(?m)^(toolchain|replace)\b")

    def test_workflow_sets_up_python_before_it_runs_a_script(self):
        self.assertIn("actions/setup-python@", self.workflow)
        self.assertRegex(self.workflow, r"python-version: '3\.\d+'")
        self.assertLess(self.workflow.index("actions/setup-python@"), self.workflow.index("scripts/project_metadata.py"))

    def test_every_action_is_pinned_to_a_major_version(self):
        uses = re.findall(r"(?m)^\s+uses: (\S+)$", self.workflow)
        self.assertGreaterEqual(len(uses), 4)
        for reference in uses:
            self.assertRegex(reference, r"^[\w.-]+/[\w.-]+@v\d+$")

    def test_xray_fallback_version_is_identical_in_workflow_and_installer(self):
        pattern = r'FALLBACK_VERSION="(v\d+\.\d+\.\d+)"'
        in_workflow = re.findall(pattern, self.workflow)
        in_installer = re.findall(pattern, self.installer)
        self.assertEqual(len(in_workflow), 1)
        self.assertEqual(len(in_installer), 1)
        self.assertEqual(in_workflow, in_installer)

    def test_xray_is_downloaded_from_the_latest_stable_release_in_both_paths(self):
        for text in (self.workflow, self.installer):
            self.assertIn("api.github.com/repos/XTLS/Xray-core/releases/latest", text)
            self.assertIn("Xray-android-arm64-v8a.zip", text)

    def test_installer_has_valid_shell_syntax(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        result = subprocess.run(["bash", "-n", str(ROOT / "install.sh")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def go_guard(self, required, installed):
        function = re.search(r"(?ms)^go_version_is_sufficient\(\) \{.*?^\}$", self.installer).group(0)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "go.mod").write_text(f"module example\n\ngo {required}\n", encoding="utf-8")
            stub = work / "go"
            stub.write_text(f'#!/bin/sh\necho go{installed}\n', encoding="utf-8")
            stub.chmod(0o755)
            environment = {**os.environ, "PATH": f"{work}:{os.environ['PATH']}"}
            return subprocess.run(["bash", "-c", function + "\ngo_version_is_sufficient"], cwd=work,
                                  capture_output=True, text=True, env=environment).returncode

    def test_installer_accepts_a_go_that_meets_the_requirement(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        self.assertEqual(self.go_guard("1.26.0", "1.27.5"), 0)
        self.assertEqual(self.go_guard("1.26.0", "1.26.0"), 0)

    def test_installer_rejects_a_go_older_than_the_requirement(self):
        if shutil.which("bash") is None:
            self.skipTest("bash is required")
        self.assertNotEqual(self.go_guard("1.26.0", "1.23.5"), 0)
        self.assertNotEqual(self.go_guard("1.26.0", "1.25.9"), 0)

    def test_installer_checks_go_before_downloading_dependencies(self):
        self.assertLess(self.installer.index("if ! go_version_is_sufficient"), self.installer.index("go mod tidy"))


class SingleSourceTests(unittest.TestCase):
    def test_go_source_has_only_a_neutral_default_version(self):
        text = (ROOT / "main.go").read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^var version = "dev"$')
        self.assertNotRegex(text, r'(?m)^const version\b')

    def test_install_script_uses_the_metadata_and_injects_it(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("project-metadata.json", text)
        self.assertIn("-X main.version=${VERSION}", text)

    def test_no_active_file_hard_codes_the_application_version(self):
        pattern = literal_version_pattern(load_metadata()["version"])
        offenders = [str(path.relative_to(ROOT)) for path in scanned_files()
                     if pattern.search(path.read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual(offenders, [])

    def test_source_files_hold_no_comments(self):
        offenders = []
        for path in scanned_files():
            if path.suffix not in {".py", ".go"}:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), start=1):
                stripped = line.strip()
                if path.suffix == ".go" and stripped.startswith("//"):
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")
                elif path.suffix == ".py" and stripped.startswith("#"):
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()