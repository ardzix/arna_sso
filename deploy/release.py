"""SSO-owned manager release gates. Run on the already approved production manager.

python3 deploy/release.py {build,roll,verify} FULL_MAIN_COMMIT
No credentials in source, image, command output, or release evidence.
Manager registry authentication is inherited only into a temporary private config.
Never removes/recreates the existing sso_service. Retains previous specs for rollback.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.request import urlopen

SERVICE = "sso_service"
REPOSITORY = "ardzix/arna_sso"
SOURCE = Path('/root/Project/arna_sso')
BASE = Path('/root/arnatech-releases')
REGISTRY_CONFIG = Path('/root/.docker/config.json')
HUB_AUTH_KEYS = {'https://index.docker.io/v1/', 'docker.io', 'registry-1.docker.io', 'index.docker.io'}
CLOUD_ENDPOINT = 'arnatechid/default'
CLOUD_BUILDER = 'arna-sso-cloud'
TEST_POSTGRES = 'postgres:17.12-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7'
MIGRATION_PROBE = 'scripts/measure_migration.py'
MIGRATION_MAX_MIB = 384
MIGRATION_HOST_RESERVE_MIB = 128
BUILDX_VERSION = '0.39.1'
BUILDX_SHA256 = '903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4'
BUILDX_URL = f'https://github.com/docker/buildx/releases/download/v{BUILDX_VERSION}/buildx-v{BUILDX_VERSION}.linux-amd64'
DEVICE_EXEMPTION_CONFIG = 'sso-device-authorize-exemption-v1'
DEVICE_EXEMPTION_TARGET = '/run/sso-device-authorize-exemption.json'
PG_CA = 'arna-pg-vps-ca-20261215'
PG_CA_TARGET = '/run/secrets/arna_pg_vps_ca'
PG_HOST = 'pg-prod.arnatech.internal'
PG_RELAY = '172.18.0.1'
PG_BINDING = {'DB_HOST': PG_HOST, 'DB_PORT': '15432',
              'DB_USER': 'arna_sso_runtime', 'DB_NAME': 'sso_service_db'}
PG_TLS = {'PGHOSTADDR': PG_RELAY, 'PGSSLMODE': 'verify-full', 'PGSSLROOTCERT': PG_CA_TARGET}
PG_CHECK = (
    'from django.db import connection; cursor=connection.cursor(); '
    'cursor.execute("SELECT ssl AND NOT pg_is_in_recovery() FROM pg_stat_ssl WHERE pid=pg_backend_pid()"); '
    'assert cursor.fetchone() == (True,), "SSO PostgreSQL TLS primary gate failed"'
)
PROCESS_ROLE_PROBE = '''from pathlib import Path
import json
commands = []
for path in Path('/proc').glob('[0-9]*/cmdline'):
    try:
        commands.append(path.read_bytes().split(bytes([0])))
    except OSError:
        continue
roles = {
    'api': any(args and args[0].rsplit(b'/', 1)[-1] == b'uwsgi' for args in commands),
    'qcluster': any(len(args) > 2 and args[0].rsplit(b'/', 1)[-1].startswith(b'python')
                    and args[1].rsplit(b'/', 1)[-1] == b'manage.py' and args[2] == b'qcluster'
                    for args in commands),
}
print(json.dumps(roles))'''


def run(args, *, timeout=120, input=None, visible=False, env=None, diagnostic_path=None):
    result = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout, env=env)
    if visible:
        # Only explicitly non-secret build and isolated-test commands use this.
        print(result.stdout[-14000:], flush=True)
        print(result.stderr[-14000:], flush=True)
    if result.returncode:
        if diagnostic_path is not None:
            write_private(diagnostic_path, {'exit_code': result.returncode,
                                          'stdout': result.stdout[-8000:], 'stderr': result.stderr[-8000:]})
        detail = str(diagnostic_path) if diagnostic_path is not None else 'private manager context'
        raise RuntimeError('Command failed: ' + ' '.join(args[:3]) + '; inspect ' + detail)
    return result.stdout


def write_private(path, data):
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')
    path.chmod(0o600)


def inspect_service():
    return json.loads(run(['docker', 'service', 'inspect', SERVICE]))[0]


def process_roles(container):
    roles = json.loads(run(['docker', 'exec', container, 'python', '-c', PROCESS_ROLE_PROBE]))
    if (not isinstance(roles, dict) or set(roles) != {'api', 'qcluster'}
            or any(type(value) is not bool for value in roles.values())):
        raise RuntimeError('Invalid process-role probe response')
    return roles


def wait_task(service, seconds=180):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        ids = run(['docker', 'service', 'ps', '-q', service]).splitlines()
        if ids:
            task = json.loads(run(['docker', 'inspect', ids[0]]))[0]
            status = task['Status']
            if status['State'] == 'complete' and status.get('ContainerStatus', {}).get('ExitCode') == 0:
                return task['ID']
            if status['State'] in ('failed', 'rejected', 'shutdown'):
                raise RuntimeError('One-off gate failed; no rollout performed')
        time.sleep(2)
    raise RuntimeError('One-off gate timed out; no rollout performed')


def test_image(image, pg_image=None, *, measure_migration=False):
    suffix = os.urandom(6).hex()
    net = 'sso-gift-ci-' + suffix
    db = net + '-pg'
    import secrets
    password = secrets.token_urlsafe(32)
    pg_image = pg_image or json.loads(run(['docker', 'inspect', 'postgres']))[0]['Image']
    try:
        run(['docker', 'network', 'create', '--internal', net])
        run(['docker', 'run', '-d', '--name', db, '--network', net,
             '-e', 'POSTGRES_PASSWORD=' + password, '-e', 'POSTGRES_DB=ols_gift_isolated', pg_image])
        for _ in range(30):
            if subprocess.run(['docker', 'exec', db, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres',
                               '-d', 'ols_gift_isolated'], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError('Isolated test database unavailable')
        test_container = ['docker', 'run', '--rm', '--network', net,
                          '-e', 'GIFT_TEST_POSTGRES_HOST=' + db, '-e', 'GIFT_TEST_POSTGRES_PASSWORD=' + password,
                          '--entrypoint', 'python', image]
        metrics = None
        if measure_migration:
            metrics = json.loads(run([*test_container, MIGRATION_PROBE], timeout=180))
            if (not isinstance(metrics, dict) or set(metrics) != {'peak_rss_kib'}
                    or type(metrics['peak_rss_kib']) is not int or metrics['peak_rss_kib'] <= 0):
                raise RuntimeError('Invalid isolated migration RSS measurement')
        run([*test_container, 'scripts/test_gift_registration.py'], timeout=600, visible=True)
        run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'python', image,
             '-m', 'unittest', 'discover', '-s', 'deploy/tests', '-v'], visible=True)
        return metrics
    finally:
        subprocess.run(['docker', 'rm', '-f', db], capture_output=True)
        subprocess.run(['docker', 'network', 'rm', net], capture_output=True)


def measured_migration_limit(record):
    peak_kib = record.get('migration_peak_rss_kib')
    if (type(peak_kib) is not int or peak_kib <= 0 or record.get('migration_probe') != MIGRATION_PROBE
            or record.get('test_location') != 'Jenkins agent' or record.get('test_postgres') != TEST_POSTGRES
            or record.get('builder') != CLOUD_ENDPOINT or record.get('platform') != 'linux/amd64'
            or record.get('test_runner') != 'scripts/test_gift_registration.py' or record.get('tests') != 'passed'
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', record.get('tested_image_id', ''))):
        raise RuntimeError('Missing trusted Jenkins migration measurement')
    # Round 125% of measured RSS plus 32 MiB up to the next 16 MiB boundary.
    padded_mib = (peak_kib * 5 + 4095) // 4096 + 32
    limit = max(128, ((padded_mib + 15) // 16) * 16)
    if limit > MIGRATION_MAX_MIB:
        raise RuntimeError('Measured migration exceeds the reviewed 384 MiB limit')
    return limit


def wait_for_migration_headroom(limit, timeout=120):
    threshold_mib = limit + MIGRATION_HOST_RESERVE_MIB
    deadline = time.monotonic() + timeout
    consecutive = 0
    while time.monotonic() < deadline:
        memory = re.search(r'^MemAvailable:\s+(\d+)\s+kB$', Path('/proc/meminfo').read_text(), re.MULTILINE)
        if memory is None:
            raise RuntimeError('Manager memory headroom is unavailable')
        consecutive = consecutive + 1 if int(memory[1]) >= threshold_mib * 1024 else 0
        if consecutive == 3:
            return
        time.sleep(min(3, max(0, deadline - time.monotonic())))
    raise RuntimeError(f'SSO migration deferred: require {threshold_mib} MiB available for three consecutive samples')


def install_buildx(config):
    if platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'amd64'}:
        raise RuntimeError('Pinned Buildx bootstrap requires Linux amd64')
    directory = config / 'cli-plugins'
    directory.mkdir(mode=0o700)
    target = directory / 'docker-buildx'
    checksum = hashlib.sha256()
    length = 0
    with target.open('xb') as output, urlopen(BUILDX_URL, timeout=60) as response:
        while chunk := response.read(1024 * 1024):
            length += len(chunk)
            if length > 150 * 1024 * 1024:
                raise RuntimeError('Buildx asset exceeded the reviewed size limit')
            output.write(chunk)
            checksum.update(chunk)
    if checksum.hexdigest() != BUILDX_SHA256:
        raise RuntimeError('Official Buildx asset checksum mismatch')
    target.chmod(0o700)


def build_command(config, env, *, cloud):
    if not cloud:
        return ['docker', 'build']
    try:
        version_text = run(['docker', 'buildx', 'version'], env=env)
    except RuntimeError:
        version_text = ''
    version = re.search(r'\bv(\d+)\.(\d+)\.(\d+)\b', version_text)
    if not version or tuple(map(int, version.groups())) < (0, 37, 0):
        install_buildx(config)
    run(['docker', 'buildx', 'create', '--name', CLOUD_BUILDER, '--driver', 'cloud', CLOUD_ENDPOINT], env=env)
    run(['docker', 'buildx', 'inspect', CLOUD_BUILDER, '--bootstrap'], env=env)
    return ['docker', 'buildx', 'build', '--builder', CLOUD_BUILDER, '--platform', 'linux/amd64', '--load']


def inspect_artifact(image, commit):
    image_info = json.loads(run(['docker', 'image', 'inspect', image]))[0]
    if (image_info.get('Architecture') != 'amd64'
            or image_info.get('Config', {}).get('Labels', {}).get('org.opencontainers.image.revision') != commit):
        raise RuntimeError('Image platform or revision differs from the selected source')
    return image_info


def manager_registry_auth():
    config = json.loads(REGISTRY_CONFIG.read_text(encoding='utf-8'))
    auths = config.get('auths')
    hub_auths = {key: value for key, value in auths.items() if key in HUB_AUTH_KEYS} if isinstance(auths, dict) else {}
    if not hub_auths:
        raise RuntimeError('Manager requires existing Docker Hub credentials in auths')
    return hub_auths


def build(commit, folder):
    run(['git', '-C', str(SOURCE), 'fetch', 'origin', 'main'])
    current = run(['git', '-C', str(SOURCE), 'rev-parse', 'origin/main']).strip()
    if current != commit:
        raise RuntimeError('Selected commit must be the current remote main')
    cloud_flag = os.environ.get('SSO_USE_DOCKER_CLOUD', '0')
    if cloud_flag not in {'0', '1'}:
        raise ValueError('SSO_USE_DOCKER_CLOUD must be 0 or 1')
    cloud = cloud_flag == '1'
    record_path = folder / 'release.json'
    if record_path.exists():
        record = json.loads(record_path.read_text())
        digest = record.get('digest', '')
        if (record.get('commit') != commit or record.get('tests') != 'passed'
                or not re.fullmatch(re.escape(REPOSITORY) + r'@sha256:[0-9a-f]{64}', digest)):
            raise RuntimeError('Existing release record does not identify a tested artifact')
        run(['docker', 'pull', digest], timeout=180)
        image = json.loads(run(['docker', 'image', 'inspect', digest]))[0]
        if (image.get('Architecture') != 'amd64' or digest not in image.get('RepoDigests', [])
                or image.get('Config', {}).get('Labels', {}).get('org.opencontainers.image.revision') != commit):
            raise RuntimeError('Published artifact does not match its tested release record')
        print(json.dumps({**record, 'artifact_reused': True}), flush=True)
        return
    tag = REPOSITORY + ':ols-gift-' + commit[:12]
    with tempfile.TemporaryDirectory(prefix='sso-registry-', dir=folder) as config:
        write_private(Path(config) / 'config.json', {'auths': manager_registry_auth()})
        env = dict(os.environ, DOCKER_CONFIG=config, BUILDX_CONFIG=str(Path(config) / 'buildx'))
        command = build_command(Path(config), env, cloud=cloud)
        source = folder / 'source'
        if source.exists():
            raise RuntimeError('Release source already exists; use recorded artifact, never overwrite')
        source.mkdir(mode=0o700)
        archive = folder / 'source.tar'
        run(['git', '-C', str(SOURCE), 'archive', '--format=tar', '-o', str(archive), commit])
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                if member.issym() or member.islnk() or not (source / member.name).resolve().is_relative_to(source):
                    raise ValueError('Unsafe source member')
            tar.extractall(source)
        archive.unlink()
        if list(source.rglob('*.pem')) or (source / '.env').exists():
            raise RuntimeError('Source archive contains runtime credentials')
        run([*command, '--label', 'org.opencontainers.image.revision=' + commit, '-t', tag, str(source)],
            timeout=1800, visible=True, env=env)
        tested_id = inspect_artifact(tag, commit)['Id']
        # Verify and test the locally loaded artifact before publishing its tag.
        probe = 'from pathlib import Path;import os;p=Path("/usr/src/app");assert not (p/".env").exists();assert not list(p.rglob("*.pem"));assert not os.environ.get("SECRET_KEY");assert not os.environ.get("DB_PASSWORD");print("Clean image verified")'
        run(['docker', 'run', '--rm', '--entrypoint', 'python', tested_id, '-c', probe], visible=True)
        test_image(tested_id)
        if inspect_artifact(tag, commit)['Id'] != tested_id:
            raise RuntimeError('Publication tag changed after isolated tests')
        run(['docker', 'push', tag], timeout=300, visible=True, env=env)
        run(['docker', 'pull', tag], timeout=180, env=env)
    info = inspect_artifact(tag, commit)
    digests = [value for value in info['RepoDigests'] if value.startswith(REPOSITORY + '@sha256:')]
    if len(digests) != 1 or info['Id'] != tested_id:
        raise RuntimeError('Published digest does not identify the tested artifact')
    record = {'commit': commit, 'tag': tag, 'digest': digests[0], 'platform': 'linux/amd64', 'tests': 'passed',
              'status': 'published', 'builder': CLOUD_ENDPOINT if cloud else 'manager'}
    write_private(folder / 'release.json', record)
    print(json.dumps(record), flush=True)


def postgres_ca(container):
    configs = [item for item in (container.get('Configs') or [])
               if item.get('File', {}).get('Name') == PG_CA_TARGET]
    if (len(configs) != 1 or configs[0].get('ConfigName') != PG_CA
            or not configs[0].get('ConfigID') or configs[0]['File'].get('Mode') != 0o444
            or f'{PG_RELAY} {PG_HOST}' not in (container.get('Hosts') or [])):
        raise RuntimeError('SSO lacks the approved PostgreSQL CA or relay')
    return configs[0]


def roll(commit, folder, *, migration_limit_mib=None):
    record = json.loads((folder / 'release.json').read_text())
    if record['commit'] != commit or record['tests'] != 'passed':
        raise RuntimeError('Untested or wrong artifact')
    if migration_limit_mib is not None and (type(migration_limit_mib) is not int
                                           or migration_limit_mib != measured_migration_limit(record)):
        raise RuntimeError('One-off cap differs from the trusted migration measurement')
    old = inspect_service()
    if old['Spec']['TaskTemplate']['ContainerSpec']['Image'] == record['digest'] and record.get('status') == 'verified':
        verify(commit, folder)
        return
    attempt = os.urandom(4).hex()
    snapshot = folder / 'previous-service.json'
    if snapshot.exists():
        snapshot = folder / ('previous-service-' + attempt + '.json')
    write_private(snapshot, old)
    cs = old['Spec']['TaskTemplate']['ContainerSpec']
    if cs.get('Mounts'):
        raise RuntimeError('Runtime mounts changed since inspected baseline; review before proceeding')
    environment = dict(value.split('=', 1) for value in cs.get('Env', []))
    pointers = {key: value for key, value in environment.items() if key == 'SSO_SMTP_SECRET_PATH'}
    core_targets = {'sso_runtime', 'sso_jwt_private', 'sso_jwt_public'}
    extra_secrets = [item for item in cs.get('Secrets', []) if item['File']['Name'] not in core_targets]
    if any(item['File']['Name'] not in {'sso_home_exception', 'sso_smtp'} for item in extra_secrets):
        raise RuntimeError('Unknown auxiliary secret layout; preserve it after review')
    names = run(['docker', 'ps', '--filter', 'label=com.docker.swarm.service.name=' + SERVICE, '--format', '{{.Names}}']).splitlines()
    if len(names) != 2:
        raise RuntimeError('Expected two healthy baseline replicas')
    baseline_roles = [process_roles(name) for name in names]
    if not baseline_roles[0]['api'] or baseline_roles[0] != baseline_roles[1]:
        raise RuntimeError('Baseline process roles are not healthy and consistent')
    original_roles = record.get('baseline_process_roles')
    if original_roles is not None and original_roles != baseline_roles[0]:
        raise RuntimeError('Current roles differ from the original release baseline; recover before retrying')
    if not baseline_roles[0]['qcluster'] and not any(
            config.get('File', {}).get('Name') == '/etc/supervisor/conf.d/supervisord.conf'
            for config in cs.get('Configs', [])):
        raise RuntimeError('Web-only baseline needs a preserved Supervisor configuration before rollout')
    if original_roles is None:
        record['baseline_process_roles'] = baseline_roles[0]
        write_private(folder / 'release.json', record)
    if cs.get('Secrets'):
        if environment.get('SSO_RUNTIME_SECRET_PATH') != '/run/secrets/sso_runtime':
            raise RuntimeError('Unknown runtime secret layout; review before proceeding')
        environment = json.loads(run(['docker', 'exec', names[0], 'python', '-c', 'from pathlib import Path;print(Path("/run/secrets/sso_runtime").read_text())']))
    environment.update(pointers)
    if not all(environment.get(name) for name in ('SECRET_KEY', 'DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD')):
        raise RuntimeError('Incomplete existing runtime configuration')
    if any(environment.get(name) != expected for name, expected in PG_BINDING.items()):
        raise RuntimeError('SSO runtime does not use the approved PostgreSQL binding')
    ca = postgres_ca(cs)
    environment.update(PG_TLS)
    record['postgres_ca'] = ca
    if environment.get('DEBUG', '').lower() not in ('false', '0'):
        raise RuntimeError('Production debug must be disabled')
    keys = {}
    for kind in ('PRIVATE', 'PUBLIC'):
        path = environment.get('JWT_' + kind + '_KEY_PATH', kind.lower() + '.pem')
        if not path.startswith('/'):
            path = '/usr/src/app/' + path
        keys[kind] = run(['docker', 'exec', names[0], 'python', '-c', 'from pathlib import Path;import sys;sys.stdout.write(Path(sys.argv[1]).read_text())', path])
    fingerprint = hashlib.sha256(keys['PUBLIC'].encode()).hexdigest()
    placement = []
    if migration_limit_mib is not None:
        swarm = run(['docker', '--host', 'unix:///var/run/docker.sock', 'info', '--format',
                     '{{.Swarm.NodeID}}|{{.Swarm.ControlAvailable}}']).strip()
        node = re.fullmatch(r'([a-z0-9]{25})\|true', swarm)
        if node is None:
            raise RuntimeError('Measured SSO migration requires the local Swarm manager node ID')
        placement = ['--constraint', 'node.id==' + node[1]]
        wait_for_migration_headroom(migration_limit_mib)
    secret_names = {kind: 'sso-ols-gift-' + kind.lower() + '-' + commit[:12] + '-' + attempt for kind in ('runtime', 'private', 'public')}
    environment['JWT_PRIVATE_KEY_PATH'] = '/run/secrets/sso_jwt_private'
    environment['JWT_PUBLIC_KEY_PATH'] = '/run/secrets/sso_jwt_public'
    environment['DB_CONNECT_TIMEOUT_SECONDS'] = '5'
    values = {'runtime': json.dumps(environment), 'private': keys['PRIVATE'], 'public': keys['PUBLIC']}
    for kind, name in secret_names.items():
        run(['docker', 'secret', 'create', name, '-'], input=values[kind])
    options = ['--env', 'SSO_RUNTIME_SECRET_PATH=/run/secrets/sso_runtime', '--network', 'production',
               '--config', f'source={ca["ConfigName"]},target={PG_CA_TARGET},mode=0444',
               '--host', f'{PG_HOST}:{PG_RELAY}']
    for kind, target in [('runtime', 'sso_runtime'), ('private', 'sso_jwt_private'), ('public', 'sso_jwt_public')]:
        options += ['--secret', 'source=' + secret_names[kind] + ',target=' + target + ',mode=0400']
    for item in extra_secrets:
        options += ['--secret', 'source=' + item['SecretName'] + ',target=' + item['File']['Name'] + ',mode=0400']
    migrate = 'sso-gift-migrate-' + commit[:12]
    limit = migration_limit_mib or MIGRATION_MAX_MIB
    try:
        run(['docker', 'service', 'create', '--detach=true', '--with-registry-auth', '--name', migrate, '--restart-condition', 'none',
             '--limit-memory', f'{limit}M', *placement, '--entrypoint', 'python', *options, record['digest'],
             'manage.py', 'shell', '-c',
             PG_CHECK + '; from django.core.management import call_command; call_command("migrate", interactive=False)'])
        task = wait_task(migrate)
        record['migration_task'] = task
        record['migration'] = 'complete_exit_0'
        record['migration_limit_mib'] = limit
        write_private(folder / 'release.json', record)
    finally:
        subprocess.run(['docker', 'service', 'rm', migrate], capture_output=True)
    update = ['docker', 'service', 'update', '--with-registry-auth', '--image', record['digest'],
              '--update-parallelism', '1', '--update-order', 'stop-first', '--update-delay', '10s',
              '--update-monitor', '30s', '--update-failure-action', 'rollback',
              '--rollback-parallelism', '1', '--rollback-order', 'stop-first', '--stop-grace-period', '60s',
              '--health-cmd', 'python /usr/src/app/deploy/healthcheck.py', '--health-interval', '15s',
              '--health-timeout', '6s', '--health-retries', '3', '--health-start-period', '60s']
    for key in dict(value.split('=', 1) for value in cs.get('Env', [])):
        update += ['--env-rm', key]
    for secret in cs.get('Secrets') or []:
        # Docker CLI matches --secret-rm against SecretName, not SecretID.
        if secret['File']['Name'] in core_targets:
            update += ['--secret-rm', secret['SecretName']]
    update += ['--env-add', 'SSO_RUNTIME_SECRET_PATH=/run/secrets/sso_runtime']
    # A separately provisioned, immutable operator exception can expire without
    # rotating credentials or rebuilding/restarting SSO.
    config_names = run(['docker', 'config', 'ls', '--format', '{{.Name}}']).splitlines()
    if DEVICE_EXEMPTION_CONFIG in config_names and not any(
            config['ConfigName'] == DEVICE_EXEMPTION_CONFIG for config in cs.get('Configs', [])):
        update += ['--config-add', f'source={DEVICE_EXEMPTION_CONFIG},target={DEVICE_EXEMPTION_TARGET},mode=0400']
    for kind, target in [('runtime', 'sso_runtime'), ('private', 'sso_jwt_private'), ('public', 'sso_jwt_public')]:
        update += ['--secret-add', 'source=' + secret_names[kind] + ',target=' + target + ',mode=0400']
    update += [SERVICE]
    # Same image/API + queue role as baseline. stop-first avoids an extra 4-worker
    # qcluster under the inspected manager's limited free memory.
    run(update, timeout=420, diagnostic_path=folder / ('rollout-error-' + attempt + '.json'))
    record.update(status='deployed', secrets=secret_names, public_key_fingerprint=fingerprint,
                  preserved_secret_targets=[item['File']['Name'] for item in extra_secrets],
                  configuration_source='immutable full runtime Swarm secret; previous-service.json retained privately')
    write_private(folder / 'release.json', record)
    verify(commit, folder)


def verify(commit, folder):
    record = json.loads((folder / 'release.json').read_text())
    info = inspect_service()
    # Docker's update progress can finish before the final monitor window does.
    deadline = time.monotonic() + 90
    while info.get('UpdateStatus', {}).get('State') == 'updating' and time.monotonic() < deadline:
        time.sleep(3)
        info = inspect_service()
    if info['Spec']['TaskTemplate']['ContainerSpec']['Image'] != record['digest']:
        raise RuntimeError('Wrong live digest')
    if info.get('UpdateStatus', {}).get('State') != 'completed':
        raise RuntimeError('Rollout not completed')
    if postgres_ca(info['Spec']['TaskTemplate']['ContainerSpec']) != record.get('postgres_ca'):
        raise RuntimeError('SSO runtime PostgreSQL CA differs from the tested release')
    names = run(['docker', 'ps', '--filter', 'label=com.docker.swarm.service.name=' + SERVICE, '--format', '{{.Names}}']).splitlines()
    if len(names) != 2:
        raise RuntimeError('Replica convergence failure')
    for name in names:
        c = json.loads(run(['docker', 'inspect', name]))[0]
        if c['State'].get('Health', {}).get('Status') != 'healthy':
            raise RuntimeError('Replica is not healthy')
        expected_roles = record.get('baseline_process_roles')
        if not expected_roles or not expected_roles.get('api') or process_roles(name) != expected_roles:
            raise RuntimeError('Replica process roles differ from the verified baseline')
        run(['docker', 'exec', name, 'python', 'manage.py', 'shell', '-c', PG_CHECK])
    for path in ('/health/live', '/health/ready'):
        run(['curl', '-fsS', '--max-time', '12', 'https://sso.arnatech.id' + path])
    record['status'] = 'verified'
    write_private(folder / 'release.json', record)
    print(json.dumps(record), flush=True)


if __name__ == '__main__':
    phase, commit = sys.argv[1:]
    if phase not in ('build', 'roll', 'verify') or not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Expected phase and full selected main commit')
    BASE.mkdir(mode=0o700, exist_ok=True)
    folder = BASE / ('sso-ols-gift-' + commit[:12])
    folder.mkdir(mode=0o700, exist_ok=True)
    # Serialize against other releases using this durable entrypoint.
    import fcntl
    with (BASE / 'sso-release.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {'build': build, 'roll': roll, 'verify': verify}[phase](commit, folder)
