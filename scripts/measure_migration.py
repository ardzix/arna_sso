"""Measure the exact SSO migration entry point on disposable Jenkins PostgreSQL."""
import contextlib
import json
import os
from pathlib import Path
import re
import resource
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main():
    host = os.environ.get('GIFT_TEST_POSTGRES_HOST', '')
    if (sys.platform != 'linux' or not re.fullmatch(r'sso-gift-ci-[a-f0-9]{12}-pg', host)
            or not os.environ.get('GIFT_TEST_POSTGRES_PASSWORD')):
        raise RuntimeError('Migration measurement requires isolated Jenkins PostgreSQL on Linux')
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    with tempfile.TemporaryDirectory(prefix='sso-migration-probe-') as folder:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private = Path(folder) / 'private.pem'
        public = Path(folder) / 'public.pem'
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
        os.environ.update(DJANGO_SETTINGS_MODULE='sso_service.gift_test_settings',
                          SECRET_KEY='isolated-synthetic-migration-only', USE_SQLITE='true', DEBUG='false',
                          JWT_PRIVATE_KEY_PATH=str(private), JWT_PUBLIC_KEY_PATH=str(public),
                          JWT_ISSUER='https://sso.arnatech.id', JWT_AUDIENCE='')
        from manage import main as migrate

        sys.argv = [str(root / 'manage.py'), 'migrate', '--noinput', '--verbosity', '0']
        with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet):
            migrate()
    print(json.dumps({'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))


if __name__ == '__main__':
    main()
