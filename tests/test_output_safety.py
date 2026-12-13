"""Report outputs never follow a link planted in a scanned or working directory."""
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crab_risk_scan import __main__ as cli
from crab_risk_scan import runner
from crab_risk_scan.pipeline import ScanResult
from crab_risk_scan.reports.files import UnsafeOutputError, atomic_write, exclusive_file, private_directory

POSIX = os.name != "nt"
REPORT = Path(__file__).resolve().parent / "fixtures" / "report-v3.json"


def symlink(source, link, directory=False):
    """A symbolic link, or on Windows without the symlink privilege a junction for a directory."""
    try:
        os.symlink(source, link, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        if directory and os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(source), str(link))
            return
        raise unittest.SkipTest(f"cannot create symbolic links here: {exc}") from None


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def github_outputs(text):
    """Values written with the GITHUB_OUTPUT delimiter syntax."""
    return {name: value for name, _, value in re.findall(r"(?ms)^([\w-]+)<<(\S+)\n(.*?)\n?\2$", text)}


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root, self.outside = base / "checkout", base / "outside"
        self.root.mkdir()
        self.outside.mkdir()
        self.addCleanup(os.chdir, os.getcwd())

    def assert_untouched(self):
        self.assertEqual(sorted(p.name for p in self.outside.iterdir()), [])

    def assert_no_temp(self, directory):
        self.assertEqual([p.name for p in Path(directory).iterdir() if p.name.startswith(".crab-")], [])


class WriteTests(Fixture):
    def test_new_file_in_new_private_directories(self):
        target = self.root / "a" / "b" / "report.json"
        self.assertEqual(atomic_write(target, b"{}", untrusted=(self.root,)), target)
        self.assertEqual(target.read_bytes(), b"{}")
        if POSIX:
            self.assertEqual((mode(self.root / "a"), mode(self.root / "a" / "b"), mode(target)), (0o700, 0o700, 0o600))

    def test_existing_directory_permissions_are_preserved(self):
        folder = self.root / "shared"
        folder.mkdir()
        if POSIX:
            folder.chmod(0o755)
        atomic_write(folder / "report.json", b"x", untrusted=(self.root,))
        if POSIX:
            self.assertEqual(mode(folder), 0o755)

    def test_replacement_is_private_and_leaves_other_files_alone(self):
        folder = self.root / "out"
        folder.mkdir()
        old, sibling, unrelated = folder / "report.json", folder / "copy.json", folder / "notes.txt"
        old.write_bytes(b"old")
        unrelated.write_bytes(b"keep")
        os.link(old, sibling)
        if POSIX:
            old.chmod(0o644)
        atomic_write(old, b"new", untrusted=(self.root,))
        self.assertEqual((old.read_bytes(), sibling.read_bytes(), unrelated.read_bytes()), (b"new", b"old", b"keep"))
        if POSIX:
            self.assertEqual((mode(old), mode(sibling)), (0o600, 0o644))
        self.assert_no_temp(folder)

    def test_parent_dot_dot_is_resolved_before_any_link_is_used(self):
        symlink(self.outside, self.root / "link", directory=True)
        written = atomic_write(self.root / "link" / ".." / "report.json", b"x", untrusted=(self.root,))
        self.assertEqual(written, self.root / "report.json")
        self.assert_untouched()

    def test_non_directory_ancestor_is_refused(self):
        (self.root / "file").write_bytes(b"")
        with self.assertRaisesRegex(UnsafeOutputError, "is not a directory"):
            atomic_write(self.root / "file" / "report.json", b"x", untrusted=(self.root,))


class RedirectTests(Fixture):
    def test_linked_folder_and_ancestor_inside_the_scan_are_refused(self):
        symlink(self.outside, self.root / "crab-results", directory=True)
        for target in (self.root / "crab-results" / "report.json", self.root / "crab-results" / "nested" / "r.json"):
            with self.subTest(target=target), self.assertRaisesRegex(UnsafeOutputError, "link"):
                atomic_write(target, b"x", untrusted=(self.root,))
        self.assert_untouched()

    def test_working_directory_is_untrusted_for_relative_paths(self):
        symlink(self.outside, self.root / "crab-results", directory=True)
        os.chdir(self.root)
        with self.assertRaisesRegex(UnsafeOutputError, "link"):
            atomic_write(Path("crab-results") / "report.json", b"x")
        self.assert_untouched()

    def test_another_spelling_of_the_scanned_directory_is_recognized(self):
        alias = self.outside.parent / "alias"
        symlink(self.root, alias, directory=True)
        symlink(self.outside, self.root / "out", directory=True)
        with self.assertRaisesRegex(UnsafeOutputError, "link"):
            atomic_write(alias / "out" / "report.json", b"x", untrusted=(self.root,))
        self.assert_untouched()

    def test_alias_into_a_checkout_subdirectory_counts_as_inside_the_checkout(self):
        # An operator's link to checkout/sub/deeper never names the checkout itself.
        deeper = self.root / "sub" / "deeper"
        (deeper / "real").mkdir(parents=True)
        alias = self.outside.parent / "alias"
        symlink(deeper, alias, directory=True)
        # A chain of operator links ending inside the checkout is recognized too.
        hop = self.outside.parent / "hop"
        hop.mkdir()
        symlink(alias, hop / "inner", directory=True)
        symlink(self.outside, deeper / "results", directory=True)
        symlink(self.outside, deeper / "real" / "results", directory=True)
        for target in (alias / "results" / "report.json", alias / "real" / "results" / "report.json",
                       hop / "inner" / "results" / "report.json"):
            with self.subTest(target=target), self.assertRaisesRegex(UnsafeOutputError, "link"):
                atomic_write(target, b"x", untrusted=(self.root,))
        os.chdir(self.root)
        with self.assertRaisesRegex(UnsafeOutputError, "link"), \
                exclusive_file(alias / "results" / "token") as stream:
            stream.write(b"secret")
        self.assert_untouched()
        # Writing into the checkout through the alias, past no planted link, still works.
        atomic_write(alias / "new" / "report.json", b"x", untrusted=(self.root,))
        self.assertEqual((deeper / "new" / "report.json").read_bytes(), b"x")

    @unittest.skipUnless(os.name == "nt", "junctions are a Windows feature")
    def test_junction_inside_the_scan_is_refused(self):
        import _winapi

        _winapi.CreateJunction(str(self.outside), str(self.root / "crab-results"))
        with self.assertRaisesRegex(UnsafeOutputError, "junction"):
            atomic_write(self.root / "crab-results" / "report.json", b"x", untrusted=(self.root,))
        self.assert_untouched()

    def test_destination_must_be_a_regular_file(self):
        folder = self.root / "out"
        folder.mkdir()
        victim = self.outside / "victim"
        victim.write_bytes(b"secret")
        symlink(victim, folder / "report.json")
        symlink(self.outside / "missing", folder / "dangling.json")
        (folder / "dir.json").mkdir()
        for name in ("report.json", "dangling.json", "dir.json"):
            with self.subTest(name=name), self.assertRaisesRegex(UnsafeOutputError, "not a regular file"):
                atomic_write(folder / name, b"x", untrusted=(self.root,))
        self.assertEqual(victim.read_bytes(), b"secret")
        self.assertFalse((self.outside / "missing").exists())
        self.assert_no_temp(folder)

    @unittest.skipUnless(POSIX and hasattr(os, "mkfifo"), "FIFOs are POSIX")
    def test_fifo_destination_is_refused(self):
        os.mkfifo(self.root / "report.json")
        with self.assertRaisesRegex(UnsafeOutputError, "not a regular file"):
            atomic_write(self.root / "report.json", b"x", untrusted=(self.root,))

    def test_links_outside_the_untrusted_directories_are_followed(self):
        # Operator environment, such as macOS /var -> /private/var: the chosen destination is honoured.
        operator = self.outside.parent / "operator-link"
        symlink(self.outside, operator, directory=True)
        atomic_write(operator / "report.json", b"x", untrusted=(self.root,))
        self.assertEqual((self.outside / "report.json").read_bytes(), b"x")

    @unittest.skipUnless(POSIX, "link ownership is a POSIX check")
    def test_another_users_link_outside_the_scan_is_refused(self):
        operator = self.outside.parent / "operator-link"
        symlink(self.outside, operator, directory=True)
        if os.geteuid() == 0:
            # Links owned by root are always trusted, so as root give the link to another account instead.
            os.lchown(operator, 65534, -1)
            refusal = contextlib.nullcontext()
        else:
            refusal = patch.object(os, "geteuid", return_value=os.lstat(operator).st_uid + 1)
        with refusal, self.assertRaisesRegex(UnsafeOutputError, "owned by another user") as caught:
            atomic_write(operator / "report.json", b"x", untrusted=(self.root,))
        self.assertEqual(caught.exception.reason, "link")
        self.assert_untouched()

    def test_home_directory_as_working_directory_is_not_untrusted(self):
        symlink(self.outside, self.root / "reports", directory=True)
        os.chdir(self.root)
        with patch.object(os.path, "expanduser", return_value=str(self.root)):
            atomic_write(self.root / "reports" / "report.json", b"x")
        self.assertTrue((self.outside / "report.json").is_file())

    def test_network_and_device_paths_are_refused_before_any_access(self):
        names = ["//server/share/report.json"]
        if os.name == "nt":
            names += [r"\\?\C:\out\report.json", str(self.root / "report.json:stream"), str(self.root / "NUL.json"),
                      str(self.root / "com1")]
        for name in names:
            with self.subTest(name=name), patch.object(os, "lstat", side_effect=AssertionError("touched")), \
                    patch.object(os, "stat", side_effect=AssertionError("touched")), \
                    self.assertRaises(UnsafeOutputError):
                atomic_write(name, b"x")


class InputTests(Fixture):
    def test_an_input_named_through_a_link_is_never_replaced(self):
        report = self.root / "report.json"
        report.write_bytes(b"input")
        alias = self.outside.parent / "alias.json"
        try:
            os.symlink(report, alias)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symbolic links here: {exc}")
        for preserve in ((report,), (alias,)):
            with self.subTest(preserve=preserve[0].name), \
                    self.assertRaisesRegex(UnsafeOutputError, "replace an input") as caught:
                atomic_write(report, b"output", preserve=preserve)
            self.assertEqual(caught.exception.reason, "input")
        self.assertEqual(report.read_bytes(), b"input")
        # An input that is gone protects nothing, and does not stop the write.
        atomic_write(report, b"output", preserve=(self.root / "deleted.json",))
        self.assertEqual(report.read_bytes(), b"output")

    def test_mode_and_missing_parent(self):
        target = self.root / "shared.json"
        previous = os.umask(0o077)
        try:
            atomic_write(target, b"x", mode=0o644)
        finally:
            os.umask(previous)
        if POSIX:
            self.assertEqual(mode(target), 0o644)
        with self.assertRaises(FileNotFoundError):
            atomic_write(self.root / "missing" / "x.json", b"x", create=False)
        self.assertFalse((self.root / "missing").exists())
        self.assert_no_temp(self.root)


class InterruptionTests(Fixture):
    def test_failure_before_the_rename_keeps_the_previous_file_and_cleans_up(self):
        folder = self.root / "out"
        folder.mkdir()
        existing = folder / "report.json"
        existing.write_bytes(b"previous")
        original = os.fdopen

        class Failing:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.stream.close()
                return False

            def write(self, data):
                raise OSError("disk full")

        for target in (existing, folder / "absent.json"):
            for name, fault in (("rename", patch.object(os, "replace", side_effect=KeyboardInterrupt)),
                                ("write", patch.object(os, "fdopen", lambda fd, *a, **k: Failing(original(fd, *a, **k))))):
                with self.subTest(target=target.name, fault=name), fault, \
                        self.assertRaises((KeyboardInterrupt, OSError)):
                    atomic_write(target, b"new", untrusted=(self.root,))
                self.assertEqual(existing.read_bytes(), b"previous")
                self.assertFalse((folder / "absent.json").exists())
                self.assert_no_temp(folder)


class ExclusiveFileTests(Fixture):
    def test_existing_file_is_never_replaced_and_failures_remove_the_new_file(self):
        existing = self.root / "token"
        existing.write_bytes(b"old")
        with self.assertRaises(FileExistsError), exclusive_file(existing):
            pass
        self.assertEqual(existing.read_bytes(), b"old")
        target = self.root / "new-token"
        with self.assertRaises(RuntimeError), exclusive_file(target) as stream:
            stream.write(b"secret")
            raise RuntimeError("commit failed")
        self.assertFalse(target.exists())
        with exclusive_file(target) as stream:
            stream.write(b"secret")
        self.assertEqual(target.read_bytes(), b"secret")
        if POSIX:
            self.assertEqual(mode(target), 0o600)

    def test_linked_parent_inside_the_working_directory_is_refused(self):
        symlink(self.outside, self.root / "secrets", directory=True)
        os.chdir(self.root)
        with self.assertRaisesRegex(UnsafeOutputError, "link"), exclusive_file(Path("secrets") / "token"):
            pass
        self.assert_untouched()

    def test_an_existing_link_at_the_name_is_never_followed(self):
        for name, source in (("dangling", self.outside / "created"), ("existing", self.outside / "kept")):
            with self.subTest(link=name):
                if name == "existing":
                    source.write_bytes(b"kept")
                link = self.root / name
                try:
                    os.symlink(source, link)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"cannot create symbolic links here: {exc}")
                with self.assertRaises(FileExistsError), exclusive_file(link) as stream:
                    stream.write(b"secret")
                self.assertTrue(os.path.islink(link))
        self.assertEqual(sorted(p.name for p in self.outside.iterdir()), ["kept"])
        self.assertEqual((self.outside / "kept").read_bytes(), b"kept")


class PrivateDirectoryTests(Fixture):
    def test_new_private_directory_holds_new_files(self):
        folder = self.root / "raw"
        with private_directory(folder, untrusted=(self.root,)) as created:
            os.close(created.create("a.json"))
            os.close(created.create("b.json", 0o644))
            with self.assertRaises(FileExistsError):
                created.create("a.json")
            created.unlink("b.json")
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["a.json"])
        if POSIX:
            self.assertEqual((mode(folder), mode(folder / "a.json")), (0o700, 0o600))
        with self.assertRaises(FileExistsError), private_directory(folder):
            pass
        with self.assertRaises(FileNotFoundError), private_directory(self.root / "missing" / "raw"):
            pass
        self.assertFalse((self.root / "missing").exists())

    def test_a_linked_parent_inside_an_untrusted_directory_is_refused(self):
        symlink(self.outside, self.root / "debug", directory=True)
        os.chdir(self.root)
        for path in (Path("debug") / "raw", self.root / "debug" / "raw"):
            with self.subTest(path=str(path)), self.assertRaisesRegex(UnsafeOutputError, "link") as caught, \
                    private_directory(path, untrusted=(self.root,)):
                pass
            self.assertEqual(caught.exception.reason, "link")
        self.assert_untouched()

    @unittest.skipUnless(POSIX, "directory descriptors are POSIX")
    def test_files_follow_the_directory_that_was_created_not_its_name(self):
        folder, moved = self.root / "raw", self.root / "moved"
        with private_directory(folder, untrusted=(self.root,)) as created:
            folder.rename(moved)
            symlink(self.outside, folder, directory=True)
            os.close(created.create("a.json"))
        self.assertTrue((moved / "a.json").is_file())
        self.assert_untouched()


class CommandTests(Fixture):
    def result(self):
        return ScanResult(report=json.loads(REPORT.read_text(encoding="utf-8")), sboms={}, exit_code=0)

    def finish(self, output_dir, **kwargs):
        github = self.outside.parent / "github"
        github.mkdir(exist_ok=True)
        environ = {"GITHUB_OUTPUT": str(github / "output"), "GITHUB_STEP_SUMMARY": str(github / "summary")}
        (github / "output").write_text("")
        stdout, stderr = io.StringIO(), io.StringIO()
        status = runner.finish(self.result(), directory=self.root, output_dir=output_dir,
                               platform=runner.Platform("github", workspace=str(self.root)), environ=environ,
                               stdout=stdout, stderr=stderr, no_fail=True, **kwargs)
        return status, stderr.getvalue(), github_outputs((github / "output").read_text(encoding="utf-8"))

    def test_linked_artifact_folder_fails_the_run_without_writing_or_advertising(self):
        symlink(self.outside, self.root / "crab-results", directory=True)
        status, stderr, outputs = self.finish(self.root / "crab-results")
        self.assertEqual(status, 2)
        line = next(line for line in stderr.splitlines() if "writing artifacts failed" in line)
        self.assertIn("link", line)
        self.assertLess(len(line), 400)
        self.assertEqual((outputs["results-dir"], outputs["json"], outputs["run"]), ("", "", ""))
        self.assert_untouched()

    def test_refused_extra_output_or_run_record_fails_a_passing_scan(self):
        symlink(self.outside, self.root / "linked", directory=True)
        out = self.outside.parent / "results"
        status, _, outputs = self.finish(out, extra_outputs=[self.root / "linked" / "extra.json"])
        self.assertEqual(status, 2)
        self.assertTrue((out / "report.json").is_file())
        self.assertTrue((out / "crab-run.json").is_file())
        self.assertEqual(outputs["results-dir"], str(out))
        self.assert_untouched()
        record = self.outside.parent / "record"
        record.mkdir()
        symlink(self.outside / "planted", record / "crab-run.json")
        status, stderr, _ = self.finish(record)
        self.assertEqual(status, 2)
        self.assertIn("crab-run.json failed", stderr)
        self.assert_untouched()

    def test_failed_scan_record_is_not_written_through_a_link(self):
        symlink(self.outside, self.root / "crab-results", directory=True)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            runner._write_failed_run(self.root / "crab-results", runner.Platform("local"), "now", "boom",
                                     untrusted=(self.root,))
        self.assertIn("link", stderr.getvalue())
        self.assert_untouched()

    def test_scan_and_saved_report_outputs_refuse_a_linked_folder(self):
        symlink(self.outside, self.root / "out", directory=True)
        os.chdir(self.root)
        for argv in (["scan", str(self.root), "--engines", "none", "--output-dir", str(self.root / "out")],
                     ["report", str(REPORT), "--format", "markdown", "--output", "out/report.txt"]):
            stderr = io.StringIO()
            with self.subTest(command=argv[0]), contextlib.redirect_stderr(stderr), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 2)
            self.assertIn("cannot write outputs", stderr.getvalue())
        self.assert_untouched()

    def test_sbom_output_creates_private_parents_and_refuses_links_in_the_scan(self):
        document = {"bomFormat": "CycloneDX"}
        with patch.object(cli, "generate", return_value={"cyclonedx-json": document}):
            target = self.outside.parent / "new" / "dir" / "sbom.cdx.json"
            self.assertEqual(cli.main(["sbom", str(self.root), "--output", str(target)]), 0)
            self.assertEqual(json.loads(target.read_text()), document)
            symlink(self.outside, self.root / "out", directory=True)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(cli.main(["sbom", str(self.root), "--output", str(self.root / "out" / "s.json")]), 2)
            self.assertIn("link", stderr.getvalue())
        self.assert_untouched()


if __name__ == "__main__":
    sys.exit(unittest.main())
