from django.db import migrations


def register_accounting_callback(apps, schema_editor):
    redirect = apps.get_model("authentication", "SSOAllowedRedirectURI")
    redirect.objects.using(schema_editor.connection.alias).get_or_create(
        client_id="arna-accounting",
        redirect_uri="https://portal.office.arnatech.id/auth/sso/callback/",
        defaults={"is_active": True},
    )


class Migration(migrations.Migration):
    dependencies = [("authentication", "0022_account_identity_change")]
    operations = [migrations.RunPython(register_accounting_callback, migrations.RunPython.noop)]
