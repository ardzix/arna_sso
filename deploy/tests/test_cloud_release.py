"""Verify pinned artifact identity across Docker image stores without a registry."""
import ast
import importlib.util
import json
from pathlib import Path
import re
import unittest


spec = importlib.util.spec_from_file_location('sso_cloud_release_test_target', Path(__file__).resolve().parents[1] / 'cloud_release.py')
cloud_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cloud_release)
remote = ast.parse(cloud_release.REMOTE)
verify = next(node for node in remote.body if isinstance(node, ast.FunctionDef) and node.name == 'verify_pulled_artifact')
namespace = {'json': json, 're': re}
exec(compile(ast.Module(body=[verify], type_ignores=[]), '<SSO remote artifact gate>', 'exec'), namespace)
verify_pulled_artifact = namespace['verify_pulled_artifact']


class CloudReleaseIdentityTests(unittest.TestCase):
    commit = 'a' * 40
    manifest_id = 'sha256:' + 'b' * 64
    config_id = 'sha256:' + 'c' * 64
    unrelated_id = 'sha256:' + 'd' * 64
    digest = 'ardzix/arna_sso@' + manifest_id

    def setUp(self):
        self.record = {'commit': self.commit, 'digest': self.digest, 'tested_image_id': self.manifest_id}
        self.manifest = {'schemaVersion': 2, 'mediaType': 'application/vnd.docker.distribution.manifest.v2+json',
                         'config': {'mediaType': 'application/vnd.docker.container.image.v1+json', 'digest': self.config_id}}
        self.image = {'Architecture': 'amd64', 'Id': self.config_id, 'RepoDigests': [self.digest],
                      'Config': {'Labels': {'org.opencontainers.image.revision': self.commit}}}
        self.calls = []

    def docker(self, args, *, timeout=60):
        self.calls.append((args, timeout))
        if args[:3] == ['docker', 'manifest', 'inspect']:
            return json.dumps(self.manifest)
        if args[:3] == ['docker', 'image', 'inspect']:
            return json.dumps([self.image])
        self.assertEqual(args[:2], ['docker', 'pull'])
        return ''

    def test_manifest_and_config_ids_are_portable_in_both_directions(self):
        for tested, pulled in ((self.manifest_id, self.config_id), (self.config_id, self.manifest_id)):
            with self.subTest(tested=tested, pulled=pulled):
                self.calls.clear()
                self.record['tested_image_id'] = tested
                self.image['Id'] = pulled
                verify_pulled_artifact(self.record, self.docker)
                self.assertEqual(self.calls, [(['docker', 'manifest', 'inspect', self.digest], 60),
                                              (['docker', 'pull', self.digest], 240),
                                              (['docker', 'image', 'inspect', self.digest], 60)])

    def test_tested_id_outside_pinned_manifest_is_rejected_before_pull(self):
        self.record['tested_image_id'] = self.unrelated_id
        with self.assertRaisesRegex(RuntimeError, 'not linked to the published manifest'):
            verify_pulled_artifact(self.record, self.docker)
        self.assertEqual(len(self.calls), 1)

    def test_wrong_config_even_with_matching_repo_digest_is_rejected(self):
        self.image['Id'] = self.unrelated_id
        with self.assertRaisesRegex(RuntimeError, 'Manager artifact differs'):
            verify_pulled_artifact(self.record, self.docker)

    def test_retagged_content_and_wrong_revision_or_architecture_are_rejected(self):
        cases = {'RepoDigests': ['ardzix/arna_sso@' + self.unrelated_id], 'Architecture': 'arm64',
                 'Config': {'Labels': {'org.opencontainers.image.revision': 'e' * 40}}}
        for key, value in cases.items():
            with self.subTest(field=key):
                original = self.image[key]
                self.image[key] = value
                with self.assertRaisesRegex(RuntimeError, 'Manager artifact differs'):
                    verify_pulled_artifact(self.record, self.docker)
                self.image[key] = original

    def test_unknown_or_index_manifests_never_pull(self):
        for kind in ('application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json', ''):
            with self.subTest(kind=kind):
                self.calls.clear()
                self.manifest['mediaType'] = kind
                with self.assertRaisesRegex(RuntimeError, 'supported single-image manifest'):
                    verify_pulled_artifact(self.record, self.docker)
                self.assertEqual(len(self.calls), 1)

    def test_invalid_config_descriptors_never_pull(self):
        for config in (None, {'digest': self.config_id, 'mediaType': 'unknown'},
                       {'digest': 'invalid', 'mediaType': 'application/vnd.docker.container.image.v1+json'}):
            with self.subTest(config=config):
                self.calls.clear()
                self.manifest['config'] = config
                with self.assertRaisesRegex(RuntimeError, 'invalid config descriptor'):
                    verify_pulled_artifact(self.record, self.docker)
                self.assertEqual(len(self.calls), 1)
