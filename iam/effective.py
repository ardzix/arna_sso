"""One organization-scoped IAM catalogue for human and device principals."""
from .models import UserRole, UserPermission, DeviceRole, DevicePermission

STORAGE_PERMISSIONS = {
    "storage.files.read", "storage.files.create", "storage.files.update",
    "storage.files.delete", "storage.files.share", "storage.folders.create",
}
COMMERCE_DEVICE_PERMISSIONS = {
    'commerce.orders.read', 'commerce.orders.write', 'commerce.payments.create',
}
RESOURCE_PERMISSIONS = {'storage': STORAGE_PERMISSIONS, 'arna-commerce': COMMERCE_DEVICE_PERMISSIONS}
COMMERCE_CATALOG_PERMISSIONS = {
    'commerce.catalog.read', 'commerce.catalog.write', 'commerce.catalog.delete',
}
OPERATIONS_PERMISSIONS = {'operations.read', 'operations.write', 'operations.manage'}
LEVELUP_PERMISSIONS = {'business_hub:read', 'business_hub:write'}
EOFFICE_PERMISSIONS = {'eoffice.read', 'eoffice.write', 'eoffice.approve', 'eoffice.manage'}
SMART_HOME_PERMISSIONS = {'smart_home.home.create'}
HUMAN_RESOURCE_PERMISSIONS = {
    'storage': STORAGE_PERMISSIONS,
    'arna-commerce': COMMERCE_DEVICE_PERMISSIONS | COMMERCE_CATALOG_PERMISSIONS,
    'arna-operations': OPERATIONS_PERMISSIONS,
    'arna-levelup': LEVELUP_PERMISSIONS,
    'arna-eoffice': EOFFICE_PERMISSIONS,
}


def effective_access(subject, organization, *, device=False):
    if device:
        roles = DeviceRole.objects.filter(device=subject, role__organization=organization)
        direct = DevicePermission.objects.filter(device=subject)
    else:
        roles = UserRole.objects.filter(organization_member__user=subject,
                                       organization_member__organization=organization,
                                       role__organization=organization)
        direct = UserPermission.objects.filter(organization_member__user=subject,
                                                organization_member__organization=organization)
    names = set(roles.values_list("role__name", flat=True))
    permissions = set(roles.filter(role__permissions__organization=organization)
                      .values_list("role__permissions__name", flat=True))
    permissions.update(direct.filter(permissions__organization=organization)
                       .values_list("permissions__name", flat=True))
    return sorted(names), sorted(permissions)
