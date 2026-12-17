"""Release regressions using synthetic specs, no Docker/production credentials."""
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('sso_manager_release', Path(__file__).resolve().parents[1] / 'release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.commit = 'a' * 40
        self.digest = release.REPOSITORY + '@sha256:' + 'b' * 64
        self.record = {'commit': self.commit, 'digest': self.digest, 'tests': 'passed', 'status': 'published'}
        release.write_private(self.folder / 'release.json', self.record)

    def baseline(self):
        return {'Spec': {'TaskTemplate': {'ContainerSpec': {
            'Image': 'synthetic-old-image',
            'Env': ['SSO_RUNTIME_SECRET_PATH=/run/secrets/sso_runtime'],
            'Configs': [
                {'ConfigName': 'synthetic-web-only', 'File': {'Name': '/etc/supervisor/conf.d/supervisord.conf'}},
                {'ConfigName': release.PG_CA, 'ConfigID': 'fixture-ca',
                 'File': {'Name': release.PG_CA_TARGET, 'Mode': 0o444}},
            ],
            'Hosts': [f'{release.PG_RELAY} {release.PG_HOST}'],
            'Secrets': [{'SecretID': 'id-' + kind, 'SecretName': 'name-' + kind, 'File': {'Name': target}}
                        for kind, target in [('runtime', 'sso_runtime'), ('private', 'sso_jwt_private'), ('public', 'sso_jwt_public')]]}}}}

    def simulate_roll(self, baseline, created):
        def docker(args, **kwargs):
            if args[:2] == ['docker', 'ps']:
                return 'synthetic-api-1\nsynthetic-api-2\n'
            if args[:2] == ['docker', 'exec']:
                if args[-1] == release.PROCESS_ROLE_PROBE:
                    return json.dumps({'api': True, 'qcluster': False})
                if '/run/secrets/sso_runtime' in args[-1]:
                    return json.dumps({'SECRET_KEY': 'synthetic', **release.PG_BINDING,
                                       'DB_PASSWORD': 'synthetic', 'DEBUG': 'false',
                                       'JWT_PRIVATE_KEY_PATH': '/run/secrets/sso_jwt_private',
                                       'JWT_PUBLIC_KEY_PATH': '/run/secrets/sso_jwt_public'})
                return 'synthetic-key-material'
            if args[:3] == ['docker', 'secret', 'create']:
                self.assertNotIn(args[3], created)
                created.add(args[3])
            if args[:3] == ['docker', 'service', 'update']:
                removed = [args[i + 1] for i, value in enumerate(args) if value == '--secret-rm']
                targets = [item['File']['Name'] for item in baseline['Spec']['TaskTemplate']['ContainerSpec']['Secrets']
                           if item['SecretName'] not in removed]
                for i, value in enumerate(args):
                    if value == '--secret-add':
                        targets.append(dict(part.split('=', 1) for part in args[i + 1].split(','))['target'])
                if len(targets) != len(set(targets)):
                    raise RuntimeError('Docker rejects conflicting secret targets')
            return ''
        return docker

    def test_roll_replaces_secret_mounts_without_duplicate_targets(self):
        baseline = self.baseline()
        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=self.simulate_roll(baseline, set())) as run, \
             patch.object(release, 'wait_task', return_value='synthetic-migration'), \
             patch.object(release, 'verify') as verify, patch.object(release.subprocess, 'run'):
            release.roll(self.commit, self.folder)
        verify.assert_called_once()
        record = json.loads((self.folder / 'release.json').read_text())
        self.assertEqual(record['migration'], 'complete_exit_0')
        self.assertEqual(record['migration_limit_mib'], 384)
        migrate = next(call.args[0] for call in run.call_args_list if call.args[0][:3] == ['docker', 'service', 'create'])
        self.assertNotIn('--constraint', migrate)
        self.assertIn(f'source={release.PG_CA},target={release.PG_CA_TARGET},mode=0444', migrate)
        self.assertIn(f'{release.PG_HOST}:{release.PG_RELAY}', migrate)

    def jenkins_measurement(self, peak=100 * 1024):
        return {**self.record, 'platform': 'linux/amd64', 'builder': release.CLOUD_ENDPOINT,
                'tested_image_id': 'sha256:' + 'b' * 64, 'test_runner': 'scripts/test_gift_registration.py',
                'test_location': 'Jenkins agent', 'test_postgres': release.TEST_POSTGRES,
                'migration_probe': release.MIGRATION_PROBE, 'migration_peak_rss_kib': peak}

    def test_migration_limit_pads_rounds_and_only_trusts_isolated_jenkins_measurement(self):
        self.assertEqual(release.measured_migration_limit(self.jenkins_measurement(64 * 1024)), 128)
        self.assertEqual(release.measured_migration_limit(self.jenkins_measurement()), 160)
        self.assertEqual(release.measured_migration_limit(self.jenkins_measurement(280 * 1024)), 384)
        with self.assertRaisesRegex(RuntimeError, 'exceeds the reviewed 384 MiB limit'):
            release.measured_migration_limit(self.jenkins_measurement(300 * 1024))
        for record in (self.record, self.jenkins_measurement(True),
                       {**self.jenkins_measurement(), 'test_location': 'manager'},
                       {**self.jenkins_measurement(), 'test_postgres': 'postgres:latest'}):
            with self.subTest(record=record), self.assertRaisesRegex(RuntimeError, 'Missing trusted Jenkins'):
                release.measured_migration_limit(record)

    def test_memory_guard_requires_three_consecutive_samples_at_limit_plus_reserve(self):
        samples = [288, 287, 288, 300, 289]
        with patch.object(release.Path, 'read_text', side_effect=[f'MemAvailable: {n * 1024} kB\n' for n in samples]) as read, \
             patch.object(release.time, 'sleep') as wait:
            release.wait_for_migration_headroom(160)
        self.assertEqual(read.call_count, 5)
        self.assertEqual(wait.call_count, 4)

    def test_memory_guard_refuses_migration_when_the_wait_expires(self):
        with patch.object(release.Path, 'read_text', return_value='MemAvailable: 290000 kB\n'), \
             patch.object(release.time, 'monotonic', side_effect=[0, 1, 1, 121]), \
             patch.object(release.time, 'sleep'), self.assertRaisesRegex(RuntimeError, 'require 288 MiB'):
            release.wait_for_migration_headroom(160)

    def test_roll_refuses_cap_override_without_matching_jenkins_record(self):
        with patch.object(release, 'inspect_service') as inspect, self.assertRaisesRegex(RuntimeError, 'Missing trusted Jenkins'):
            release.roll(self.commit, self.folder, migration_limit_mib=160)
        inspect.assert_not_called()

    def test_measured_guard_precedes_mutation_and_sets_only_one_off_cap(self):
        release.write_private(self.folder / 'release.json', self.jenkins_measurement())
        baseline = self.baseline()
        created = set()
        docker = self.simulate_roll(baseline, created)
        node = 'a5' * 12 + 'z'
        swarm = node + '|false'

        def manager(args, **kwargs):
            if args[:4] == ['docker', '--host', 'unix:///var/run/docker.sock', 'info']:
                self.assertEqual(args[4:], ['--format', '{{.Swarm.NodeID}}|{{.Swarm.ControlAvailable}}'])
                return swarm + '\n'
            return docker(args, **kwargs)

        def guard(limit):
            self.assertEqual(limit, 160)
            self.assertFalse(created)

        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=manager) as run, \
             patch.object(release, 'wait_for_migration_headroom', side_effect=guard) as capacity, \
             patch.object(release, 'wait_task', return_value='synthetic-migration'), \
             patch.object(release, 'verify'), patch.object(release.subprocess, 'run'):
            for swarm in (node + '|false', 'invalid|true'):
                with self.subTest(swarm=swarm), self.assertRaisesRegex(RuntimeError, 'local Swarm manager node ID'):
                    release.roll(self.commit, self.folder, migration_limit_mib=160)
            capacity.assert_not_called()
            self.assertFalse(created)
            swarm = node + '|true'
            release.roll(self.commit, self.folder, migration_limit_mib=160)
        capacity.assert_called_once_with(160)
        migrate = next(call.args[0] for call in run.call_args_list if call.args[0][:3] == ['docker', 'service', 'create'])
        self.assertEqual(migrate[migrate.index('--limit-memory') + 1], '160M')
        self.assertEqual(migrate[migrate.index('--constraint') + 1], 'node.id==' + node)
        update = next(call.args[0] for call in run.call_args_list if call.args[0][:3] == ['docker', 'service', 'update'])
        self.assertNotIn('--limit-memory', update)
        self.assertNotIn('--constraint', update)
        self.assertEqual(json.loads((self.folder / 'release.json').read_text())['migration_limit_mib'], 160)

    def test_measurement_precedes_broad_test_on_exact_image(self):
        candidate = 'sha256:' + 'b' * 64
        with patch.object(release, 'run', side_effect=['', '', '{"peak_rss_kib": 102400}', '', '']) as run, \
             patch.object(release.subprocess, 'run', return_value=CompletedProcess([], 0)):
            result = release.test_image(candidate, pg_image=release.TEST_POSTGRES, measure_migration=True)
        self.assertEqual(result, {'peak_rss_kib': 102400})
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[2][-2:], [candidate, release.MIGRATION_PROBE])
        self.assertEqual(commands[3][-2:], [candidate, 'scripts/test_gift_registration.py'])
        self.assertEqual(commands[2][4:10], commands[3][4:10])

    def test_roll_keeps_dedicated_smtp_and_operator_exception_secrets(self):
        baseline = self.baseline()
        spec = baseline['Spec']['TaskTemplate']['ContainerSpec']
        spec['Env'].append('SSO_SMTP_SECRET_PATH=/run/secrets/sso_smtp')
        spec['Secrets'] += [{'SecretID': 'id-' + target, 'SecretName': 'name-' + target, 'File': {'Name': target}}
                            for target in ('sso_smtp', 'sso_home_exception')]
        docker = self.simulate_roll(baseline, set())
        calls = []

        def capture(args, **kwargs):
            calls.append((args, kwargs))
            return docker(args, **kwargs)

        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=capture), \
             patch.object(release, 'wait_task', return_value='synthetic-migration'), \
             patch.object(release, 'verify'), patch.object(release.subprocess, 'run'):
            release.roll(self.commit, self.folder)
        update = next(args for args, _ in calls if args[:3] == ['docker', 'service', 'update'])
        self.assertNotIn('name-sso_smtp', update)
        self.assertNotIn('name-sso_home_exception', update)
        migration = next(args for args, _ in calls if args[:3] == ['docker', 'service', 'create'])
        self.assertIn('source=name-sso_smtp,target=sso_smtp,mode=0400', migration)
        runtime = next(json.loads(kwargs['input']) for args, kwargs in calls
                       if args[:3] == ['docker', 'secret', 'create'] and '-runtime-' in args[3])
        self.assertEqual(runtime['SSO_SMTP_SECRET_PATH'], '/run/secrets/sso_smtp')
        self.assertEqual({key: runtime[key] for key in release.PG_TLS}, release.PG_TLS)

    def test_missing_postgres_ca_stops_before_creating_secrets(self):
        baseline = self.baseline()
        baseline['Spec']['TaskTemplate']['ContainerSpec']['Configs'].pop()
        created = set()
        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=self.simulate_roll(baseline, created)), \
             self.assertRaisesRegex(RuntimeError, 'PostgreSQL CA'):
            release.roll(self.commit, self.folder)
        self.assertFalse(created)

    def test_retry_uses_fresh_immutable_secrets_and_preserves_original_snapshot(self):
        baseline = self.baseline()
        created = set()
        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=self.simulate_roll(baseline, created)), \
             patch.object(release, 'wait_task', return_value='synthetic-migration'), \
             patch.object(release, 'verify'), patch.object(release.subprocess, 'run'):
            release.roll(self.commit, self.folder)
            snapshot = (self.folder / 'previous-service.json').read_bytes()
            release.roll(self.commit, self.folder)
        self.assertEqual(len(created), 6)
        self.assertEqual((self.folder / 'previous-service.json').read_bytes(), snapshot)
        self.assertEqual(len(list(self.folder.glob('previous-service-*.json'))), 1)

    def test_retry_cannot_redefine_original_queue_roles_after_a_failed_rollout(self):
        baseline = self.baseline()
        original = {**self.record, 'baseline_process_roles': {'api': True, 'qcluster': True}}
        release.write_private(self.folder / 'release.json', original)
        created = set()
        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=self.simulate_roll(baseline, created)):
            with self.assertRaisesRegex(RuntimeError, 'original release baseline'):
                release.roll(self.commit, self.folder)
        self.assertFalse(created)
        self.assertEqual(json.loads((self.folder / 'release.json').read_text())['baseline_process_roles'],
                         original['baseline_process_roles'])

    def test_web_only_without_configuration_override_stops_before_secret_or_migration(self):
        baseline = self.baseline()
        baseline['Spec']['TaskTemplate']['ContainerSpec'].pop('Configs')
        created = set()
        with patch.object(release, 'inspect_service', return_value=baseline), \
             patch.object(release, 'run', side_effect=self.simulate_roll(baseline, created)), \
             patch.object(release, 'wait_task') as migrate:
            with self.assertRaisesRegex(RuntimeError, 'preserved Supervisor'):
                release.roll(self.commit, self.folder)
        self.assertFalse(created)
        migrate.assert_not_called()

    def build_reply(self, revision):
        def docker(args, **kwargs):
            if 'rev-parse' in args:
                return self.commit
            if args[:3] == ['docker', 'image', 'inspect']:
                return json.dumps([{'Architecture': 'amd64', 'RepoDigests': [self.digest],
                                    'Config': {'Labels': {'org.opencontainers.image.revision': revision}}}])
            return ''
        return docker

    def test_repeat_build_reuses_verified_digest_even_when_source_folder_exists(self):
        (self.folder / 'source').mkdir()
        with patch.object(release, 'run', side_effect=self.build_reply(self.commit)) as run:
            release.build(self.commit, self.folder)
        self.assertFalse(any(call.args[0][:2] == ['docker', 'build'] for call in run.call_args_list))

    def test_repeat_build_rejects_artifact_with_wrong_revision(self):
        with patch.object(release, 'run', side_effect=self.build_reply('c' * 40)):
            with self.assertRaisesRegex(RuntimeError, 'does not match'):
                release.build(self.commit, self.folder)

    def test_repeat_build_rejects_record_without_successful_tests(self):
        release.write_private(self.folder / 'release.json', {**self.record, 'tests': 'failed'})
        with patch.object(release, 'run', side_effect=self.build_reply(self.commit)):
            with self.assertRaisesRegex(RuntimeError, 'tested artifact'):
                release.build(self.commit, self.folder)

    def test_cloud_build_uses_the_approved_endpoint_and_local_load(self):
        stages = ['github.com/docker/buildx v0.39.1 synthetic', '', '']
        env = {'DOCKER_CONFIG': str(self.folder)}
        with patch.object(release, 'run', side_effect=stages) as run, patch.object(release, 'install_buildx') as install:
            command = release.build_command(self.folder, env, cloud=True)
        install.assert_not_called()
        self.assertEqual(run.call_args_list[1].args[0], ['docker', 'buildx', 'create', '--name', release.CLOUD_BUILDER,
                                                         '--driver', 'cloud', 'arnatechid/default'])
        self.assertEqual(run.call_args_list[2].kwargs['env'], env)
        self.assertEqual(command, ['docker', 'buildx', 'build', '--builder', release.CLOUD_BUILDER,
                                   '--platform', 'linux/amd64', '--load'])

    def test_cloud_bootstrap_failure_does_not_fall_back_to_local_build(self):
        stages = ['github.com/docker/buildx v0.15.0 synthetic', RuntimeError('cloud unavailable')]
        with patch.object(release, 'run', side_effect=stages) as run, patch.object(release, 'install_buildx') as install:
            with self.assertRaisesRegex(RuntimeError, 'cloud unavailable'):
                release.build_command(self.folder, {}, cloud=True)
        install.assert_called_once_with(self.folder)
        self.assertFalse(any(call.args[0][:2] == ['docker', 'build'] for call in run.call_args_list))

    def test_buildx_bootstrap_refuses_an_asset_with_the_wrong_digest(self):
        with patch.object(release.platform, 'system', return_value='Linux'), \
             patch.object(release.platform, 'machine', return_value='x86_64'), \
             patch.object(release, 'urlopen', return_value=io.BytesIO(b'synthetic-unverified-artifact')):
            with self.assertRaisesRegex(RuntimeError, 'checksum mismatch'):
                release.install_buildx(self.folder)

    def test_cloud_release_does_not_publish_when_the_loaded_image_fails_tests(self):
        (self.folder / 'release.json').unlink()
        auth = self.folder / 'manager-auth.json'
        auths = {'https://index.docker.io/v1/': {'auth': 'synthetic-auth'}}
        auth.write_text(json.dumps({'auths': {**auths, 'other-registry.test': {}}, 'currentContext': 'do-not-copy'}))
        calls = []

        def docker(args, **kwargs):
            calls.append(args)
            if 'rev-parse' in args:
                return self.commit
            if 'archive' in args:
                with tarfile.open(args[args.index('-o') + 1], 'w'):
                    pass
            if args[:3] == ['docker', 'buildx', 'build']:
                config = Path(kwargs['env']['DOCKER_CONFIG']) / 'config.json'
                self.assertEqual(json.loads(config.read_text()), {'auths': auths})
                self.assertIn('--load', args)
                self.assertNotIn('--push', args)
            if args[:3] == ['docker', 'image', 'inspect']:
                return json.dumps([{'Architecture': 'amd64', 'Id': 'sha256:tested-image', 'Config': {'Labels': {
                    'org.opencontainers.image.revision': self.commit}}}])
            return ''

        with patch.dict(os.environ, {'SSO_USE_DOCKER_CLOUD': '1'}), patch.object(release, 'REGISTRY_CONFIG', auth), \
             patch.object(release, 'build_command', return_value=['docker', 'buildx', 'build', '--load']), \
             patch.object(release, 'run', side_effect=docker), \
             patch.object(release, 'test_image', side_effect=RuntimeError('synthetic test failed')) as test:
            with self.assertRaisesRegex(RuntimeError, 'synthetic test failed'):
                release.build(self.commit, self.folder)
        test.assert_called_once_with('sha256:tested-image')
        self.assertFalse(any(command[:2] == ['docker', 'push'] for command in calls))
        self.assertFalse(list(self.folder.glob('sso-registry-*')))

    def test_failure_diagnostics_are_saved_without_command_or_secret_input(self):
        diagnostic = self.folder / 'rollout-error.json'
        result = CompletedProcess([], 1, stdout='', stderr='Synthetic conflicting target')
        with patch.object(release.subprocess, 'run', return_value=result):
            with self.assertRaises(RuntimeError) as error:
                release.run(['docker', 'service', 'update', '--env-add', 'synthetic-private-value'],
                            input='synthetic-private-input', diagnostic_path=diagnostic)
        self.assertEqual(json.loads(diagnostic.read_text())['stderr'], result.stderr)
        self.assertNotIn('synthetic-private-value', diagnostic.read_text() + str(error.exception))
        self.assertNotIn('synthetic-private-input', diagnostic.read_text() + str(error.exception))


class ProcessRoleTests(unittest.TestCase):
    def probe(self, commands):
        class ProcessFile:
            def __init__(self, command):
                self.command = command

            def read_bytes(self):
                return self.command

        result = io.StringIO()
        with patch.object(Path, 'glob', return_value=[ProcessFile(command) for command in commands]), contextlib.redirect_stdout(result):
            exec(release.PROCESS_ROLE_PROBE, {})
        return json.loads(result.getvalue())

    def test_probe_cannot_mistake_its_own_python_command_for_queue(self):
        result = self.probe([b'/usr/local/bin/uwsgi\0--ini\0app.ini\0',
                             b'python\0-c\0' + release.PROCESS_ROLE_PROBE.encode() + b'\0'])
        self.assertEqual(result, {'api': True, 'qcluster': False})

    def test_actual_queue_process_is_detected_by_arguments(self):
        self.assertEqual(self.probe([b'/usr/local/bin/python\0/usr/src/app/manage.py\0qcluster\0']),
                         {'api': False, 'qcluster': True})

    def test_non_boolean_or_incomplete_probe_result_is_rejected(self):
        for payload in ({'api': True}, {'api': 'true', 'qcluster': False}):
            with self.subTest(payload=payload), patch.object(release, 'run', return_value=json.dumps(payload)):
                with self.assertRaisesRegex(RuntimeError, 'Invalid process-role'):
                    release.process_roles('synthetic')


if __name__ == '__main__':
    unittest.main()
