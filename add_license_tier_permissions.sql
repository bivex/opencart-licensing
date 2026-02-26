-- Add catalog/license_tier permissions to Administrator group
-- Run this if License Tiers menu item doesn't appear in admin panel

UPDATE oc_user_group 
SET permission = JSON_SET(
    permission,
    '$.access[999]', 'catalog/license_tier',
    '$.modify[999]', 'catalog/license_tier'
)
WHERE user_group_id = 1;

-- Verify permissions were added:
-- SELECT permission FROM oc_user_group WHERE user_group_id = 1;

-- Clear cache after running:
-- rm -rf system/storage/cache/*
