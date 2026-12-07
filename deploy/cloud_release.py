"""Deliver a tested SSO artifact and its exact Git-owned runner through pinned SSH."""
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

REMOTE = r'''
import fcntl, hashlib, json, os, re, runpy, subprocess, sys
from pathlib import Path
payload = json.load(sys.stdin)
record = payload['record']
commit = record['commit']
digest = record['digest']
if (not re.fullmatch('[a-f0-9]{40}', commit)
    or not re.fullmatch('ardzix/arna_sso@sha256:[a-f0-9]{64}', digest)
    or record.get('tests') != 'passed' or record.get('test_location') != 'Jenkins agent'
    or record.get('test_runner') != 'scripts/test_gift_registration.py'
    or not re.fullmatch('sha256:[a-f0-9]{64}', record.get('tested_image_id', ''))):
    raise SystemExit('Invalid tested SSO artifact record')
def run(args, timeout=60):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('SSO release transport gate failed: ' + ' '.join(args[:3]))
    return result.stdout.strip()
os.umask(0o077)
base = Path('/root/arnatech-releases')
source = Path('/root/Project/arna_sso')
base.mkdir(mode=0o700, exist_ok=True)
runner = base / ('sso-release-' + commit[:12] + '.py')
folder = base / ('sso-ols-gift-' + commit[:12])
with (base / 'sso-release.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    run(['git', '-C', str(source), 'fetch', 'origin', 'main'])
    if run(['git', '-C', str(source), 'rev-parse', 'origin/main']) != commit:
        raise RuntimeError('Selected SSO commit is not current remote main')
    blob = subprocess.run(['git', '-C', str(source), 'show', commit + ':deploy/release.py'], capture_output=True, timeout=30)
    if blob.returncode:
        raise RuntimeError('Could not read the exact release runner from Git')
    body = blob.stdout
    if hashlib.sha256(body).hexdigest() != payload['runner_sha256']:
        raise RuntimeError('Runner does not match the published source')
    if runner.exists():
        if runner.is_symlink() or runner.read_bytes() != body:
            raise RuntimeError('Versioned SSO runner differs')
    else:
        descriptor = os.open(runner, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(body)
    release = runpy.run_path(str(runner))
    migration_limit = release['measured_migration_limit'](record)
    run(['docker', 'pull', digest], timeout=240)
    image = json.loads(run(['docker', 'image', 'inspect', digest]))[0]
    if (image.get('Architecture') != 'amd64' or image.get('Id') != record['tested_image_id']
        or image.get('Config', {}).get('Labels', {}).get('org.opencontainers.image.revision') != commit
        or digest not in image.get('RepoDigests', [])):
        raise RuntimeError('Manager artifact differs from the tested image')
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / 'release.json'
    if path.exists():
        previous = json.loads(path.read_text())
        immutable = ('commit', 'digest', 'tests', 'tested_image_id', 'platform', 'test_runner', 'builder', 'test_location',
                     'test_postgres', 'migration_probe', 'migration_peak_rss_kib')
        if any(previous.get(key) != record.get(key) for key in immutable):
            raise RuntimeError('Existing SSO release evidence differs')
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            json.dump(record, output, indent=2)
    # Keep the same release lock from source/artifact acceptance through rollout.
    # run_path skips release.py's CLI lock; roll is already protected here.
    release['roll'](commit, folder, migration_limit_mib=migration_limit)
'''


def main(key, target):
    import hashlib
    if not re.fullmatch(r'[a-z_][a-z0-9_-]*@[a-zA-Z0-9.-]+', target):
        raise ValueError('Expected approved manager SSH target')
    record = json.loads(Path('output/sso-release.json').read_text())
    body = Path(__file__).with_name('release.py').read_bytes()
    payload = {'record': record, 'runner_sha256': hashlib.sha256(body).hexdigest()}
    ssh = ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
           '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'UserKnownHostsFile=' + str(Path(__file__).with_name('ssh_known_hosts').resolve()),
           '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ForwardAgent=no', '-o', 'ConnectTimeout=15',
           '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3', '-i', str(Path(key).resolve(strict=True)),
           target, 'python3 -c ' + shlex.quote(REMOTE)]
    result = subprocess.run(ssh, input=json.dumps(payload), text=True, timeout=1000, check=False)
    if result.returncode:
        raise RuntimeError('SSO manager rollout failed; inspect private manager release record')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
