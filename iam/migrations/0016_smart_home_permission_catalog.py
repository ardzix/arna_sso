from django.db import migrations


def seed(apps, schema_editor):
    permission = apps.get_model("iam", "Permission")
    for organization in apps.get_model("organization", "Organization").objects.using(schema_editor.connection.alias).iterator():
        permission.objects.using(schema_editor.connection.alias).get_or_create(
            organization_id=organization.pk, name="smart_home.home.create",
            defaults={"description": "Create a Smart Home in a verified tenant. No automatic member grant."},
        )


class Migration(migrations.Migration):
    dependencies = [("iam", "0015_operations_permission_catalog")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
