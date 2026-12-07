"""Build on Docker Cloud; test on the Jenkins agent before publishing the same image."""
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from release import (CLOUD_ENDPOINT, MIGRATION_PROBE, REPOSITORY, TEST_POSTGRES, build_command, inspect_artifact,
                     measured_migration_limit, run, test_image, write_private)


def main():
    commit = run(['git', 'rev-parse', 'HEAD']).strip()
    if (not re.fullmatch(r'[a-f0-9]{40}', commit)
            or run(['git', 'rev-parse', 'origin/main']).strip() != commit
            or run(['git', 'status', '--porcelain']).strip()):
        raise RuntimeError('Build requires a clean exact remote main checkout')
    config = Path(os.environ['DOCKER_CONFIG']).resolve(strict=True)
    env = {**os.environ, 'BUILDX_CONFIG': str(config / 'buildx')}
    tag = REPOSITORY + ':session-refresh-' + commit[:12]
    with tempfile.TemporaryDirectory(prefix='sso-cloud-source-') as directory:
        folder = Path(directory)
        archive = folder / 'source.tar'
        source = folder / 'source'
        source.mkdir()
        run(['git', 'archive', '--format=tar', '-o', str(archive), commit])
        with tarfile.open(archive) as bundle:
            for item in bundle.getmembers():
                if item.issym() or item.islnk() or not (source / item.name).resolve().is_relative_to(source):
                    raise RuntimeError('Source archive contains an unsafe member')
            bundle.extractall(source)
        if (source / '.env').exists() or list(source.rglob('*.pem')):
            raise RuntimeError('Runtime material must not enter the source archive')
        builder = build_command(config, env, cloud=True)
        run([*builder, '--label', 'org.opencontainers.image.revision=' + commit, '-t', tag, str(source)],
            timeout=1800, visible=True, env=env)
    tested = inspect_artifact(tag, commit)['Id']
    clean = ('from pathlib import Path;import os;p=Path("/usr/src/app");'
             'assert not (p/".env").exists();assert not list(p.rglob("*.pem"));'
             'assert not os.environ.get("SECRET_KEY");assert not os.environ.get("DB_PASSWORD");'
             'print("Clean image verified")')
    run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'python', tested, '-c', clean], visible=True)
    run(['docker', 'pull', TEST_POSTGRES], timeout=180)
    metrics = test_image(tested, pg_image=TEST_POSTGRES, measure_migration=True)
    record = {'commit': commit, 'tag': tag, 'platform': 'linux/amd64', 'tested_image_id': tested, 'tests': 'passed',
              'test_runner': 'scripts/test_gift_registration.py', 'builder': CLOUD_ENDPOINT, 'test_location': 'Jenkins agent',
              'test_postgres': TEST_POSTGRES, 'migration_probe': MIGRATION_PROBE, 'migration_peak_rss_kib': metrics['peak_rss_kib']}
    measured_migration_limit(record)
    if inspect_artifact(tag, commit)['Id'] != tested:
        raise RuntimeError('Publication tag differs from the tested image')
    run(['docker', 'push', tag], timeout=300, visible=True, env=env)
    run(['docker', 'pull', tag], timeout=180, env=env)
    info = inspect_artifact(tag, commit)
    digests = [item for item in info.get('RepoDigests', []) if item.startswith(REPOSITORY + '@sha256:')]
    if len(digests) != 1 or info['Id'] != tested:
        raise RuntimeError('Published artifact differs from the tested image')
    output = Path('output')
    output.mkdir(exist_ok=True)
    record.update(digest=digests[0], status='published')
    write_private(output / 'sso-release.json', record)
    print(json.dumps(record), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
