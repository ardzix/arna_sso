"""Isolated Smart Home integration tests; no production configuration or database."""
from .gift_test_settings import *  # noqa: F403

DATABASES = {"default": {
    "ENGINE": "django.db.backends.postgresql", "NAME": "smart_home_sso_checks",
    "HOST": os.environ["PGHOST"], "PORT": os.environ["PGPORT"],
    "USER": os.environ["PGUSER"], "PASSWORD": os.environ["PGPASSWORD"],
    "OPTIONS": {"sslmode": os.environ.get("PGSSLMODE", "require")},
}}
