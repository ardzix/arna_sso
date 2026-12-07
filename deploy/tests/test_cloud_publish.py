"""Cloud publication barriers with synthetic Git and Docker responses."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


deploy_dir = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sso_cloud_publish_test_target", deploy_dir / "cloud_publish.py")
cloud_publish = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(deploy_dir), *sys.path]):
    spec.loader.exec_module(cloud_publish)


class CloudPublishTests(unittest.TestCase):
    commit = "a" * 40
    image_id = "sha256:" + "b" * 64
    digest = "ardzix/arna_sso@sha256:" + "c" * 64

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.commands = []
        previous = Path.cwd()
        os.chdir(self.directory)
        self.addCleanup(os.chdir, previous)
        self.use_patch(patch.dict(os.environ, {"DOCKER_CONFIG": str(self.directory)}))
        self.use_patch(patch.object(cloud_publish, "run", side_effect=self.command))
        self.use_patch(patch.object(cloud_publish, "build_command", return_value=["docker", "buildx", "build"]))
        self.inspect = self.use_patch(patch.object(cloud_publish, "inspect_artifact", return_value={
            "Id": self.image_id, "RepoDigests": [self.digest],
        }))
        self.tests = self.use_patch(patch.object(cloud_publish, "test_image", return_value={"peak_rss_kib": 102400}))

    def use_patch(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def command(self, args, **kwargs):
        self.commands.append(args)
        if args[:2] == ["git", "rev-parse"]:
            return self.commit + "\n"
        if args[:2] == ["git", "archive"]:
            source = b"FROM scratch\n"
            with tarfile.open(args[4], "w") as archive:
                entry = tarfile.TarInfo("Dockerfile")
                entry.size = len(source)
                archive.addfile(entry, io.BytesIO(source))
        return ""

    def test_failed_agent_tests_cannot_publish_or_write_verified_evidence(self):
        self.tests.side_effect = RuntimeError("failed test profile")
        with self.assertRaisesRegex(RuntimeError, "failed test profile"):
            cloud_publish.main()
        self.tests.assert_called_once_with(self.image_id, pg_image=cloud_publish.TEST_POSTGRES, measure_migration=True)
        self.assertFalse(any(command[:2] == ["docker", "push"] for command in self.commands))
        self.assertFalse(Path("output/sso-release.json").exists())

    def test_changed_tag_after_tests_cannot_publish(self):
        self.inspect.side_effect = [{"Id": self.image_id}, {"Id": "sha256:" + "d" * 64}]
        with self.assertRaisesRegex(RuntimeError, "differs from the tested image"):
            cloud_publish.main()
        self.tests.assert_called_once()
        self.assertFalse(any(command[:2] == ["docker", "push"] for command in self.commands))

    def test_published_record_proves_identical_tested_image_and_pinned_postgres(self):
        with contextlib.redirect_stdout(io.StringIO()):
            cloud_publish.main()
        record = json.loads(Path("output/sso-release.json").read_text())
        self.assertEqual((record["commit"], record["digest"], record["tested_image_id"]),
                         (self.commit, self.digest, self.image_id))
        self.assertEqual(record["test_postgres"], cloud_publish.TEST_POSTGRES)
        self.assertEqual(record["test_location"], "Jenkins agent")
        self.assertEqual(record["migration_probe"], cloud_publish.MIGRATION_PROBE)
        self.assertEqual(record["migration_peak_rss_kib"], 102400)
        self.tests.assert_called_once_with(self.image_id, pg_image=cloud_publish.TEST_POSTGRES, measure_migration=True)

    def test_candidate_with_oversized_migration_cannot_publish(self):
        self.tests.return_value = {"peak_rss_kib": 320 * 1024}
        with self.assertRaisesRegex(RuntimeError, "exceeds the reviewed 384 MiB limit"):
            cloud_publish.main()
        self.assertFalse(any(command[:2] == ["docker", "push"] for command in self.commands))
        self.assertFalse(Path("output/sso-release.json").exists())
