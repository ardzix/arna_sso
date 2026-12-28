from django.db import migrations


def seed(apps, schema_editor):
    db = schema_editor.connection.alias
    permissions = apps.get_model("iam", "Permission").objects.using(db)
    organizations = apps.get_model("organization", "Organization").objects.using(db)
    for organization in organizations.iterator():
        for name in ("eoffice.read", "eoffice.write", "eoffice.approve", "eoffice.manage"):
            permissions.get_or_create(
                organization_id=organization.pk, name=name,
                defaults={"description": "E-Office in a verified workspace. No automatic member grant."},
            )


class Migration(migrations.Migration):
    dependencies = [("iam", "0016_smart_home_permission_catalog")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
