-- Demo tenants for local/staging. Safe fixed UUIDs for tests.
-- Auth users must exist before seed in real environments; isolation tests create their own.

insert into public.plans (id, key, name, limits, features)
values
  (
    '11111111-1111-1111-1111-111111111001',
    'starter',
    'Starter',
    '{"flats": 100}'::jsonb,
    '{"visitors": true, "gate": true, "requests": true, "notices": true, "dues": true, "onboarding": true}'::jsonb
  ),
  (
    '11111111-1111-1111-1111-111111111002',
    'standard',
    'Standard',
    '{"flats": 500}'::jsonb,
    '{"visitors": true, "gate": true, "requests": true, "notices": true, "dues": true, "onboarding": true, "reports": true}'::jsonb
  )
on conflict (key) do nothing;

insert into public.tenants (id, name, slug, state, plan_id, trial_ends_at, settings)
values
  (
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1',
    'RV Uddiipta',
    'rv-uddiipta',
    'trial',
    '11111111-1111-1111-1111-111111111001',
    now() + interval '30 days',
    '{"brand_color": "#059669"}'::jsonb
  ),
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2',
    'Green Meadows Demo',
    'green-meadows',
    'trial',
    '11111111-1111-1111-1111-111111111002',
    now() + interval '30 days',
    '{"brand_color": "#2563eb"}'::jsonb
  )
on conflict (id) do nothing;

insert into public.blocks (id, tenant_id, name) values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaab1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'A'),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaab2', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'B'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2', 'Tower 1')
on conflict do nothing;

insert into public.flats (id, tenant_id, block_id, number, floor) values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaf1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaab1', 'A101', 1),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaf2', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaab1', 'A102', 1),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaf3', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaab2', 'B201', 2),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbf1', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1', 'T1-101', 1),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbf2', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1', 'T1-102', 1)
on conflict do nothing;

-- Default MVP features on for both demo tenants
insert into public.tenant_features (tenant_id, feature_key, enabled)
select t.id, f.key, true
from (values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1'::uuid),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2'::uuid)
) as t(id)
cross join (values
  ('visitors'),
  ('gate'),
  ('requests'),
  ('notices'),
  ('dues'),
  ('onboarding'),
  ('home')
) as f(key)
on conflict do nothing;

-- Default permissions for gated-community-style preset
insert into public.role_permissions (tenant_id, role, feature_key, level)
select t.id, r.role::public.app_role, r.feature, r.level::public.access_level
from (values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1'::uuid),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2'::uuid)
) as t(id)
cross join (values
  ('owner', 'home', 'view'),
  ('owner', 'visitors', 'manage'),
  ('owner', 'requests', 'manage'),
  ('owner', 'notices', 'view'),
  ('owner', 'dues', 'view'),
  ('family', 'home', 'view'),
  ('family', 'visitors', 'manage'),
  ('family', 'requests', 'manage'),
  ('family', 'notices', 'view'),
  ('family', 'dues', 'view'),
  ('tenant', 'home', 'view'),
  ('tenant', 'visitors', 'manage'),
  ('tenant', 'requests', 'manage'),
  ('tenant', 'notices', 'view'),
  ('tenant', 'dues', 'view'),
  ('admin', 'home', 'manage'),
  ('admin', 'visitors', 'manage'),
  ('admin', 'gate', 'manage'),
  ('admin', 'requests', 'manage'),
  ('admin', 'notices', 'manage'),
  ('admin', 'dues', 'manage'),
  ('admin', 'onboarding', 'manage'),
  ('security', 'gate', 'manage'),
  ('security', 'visitors', 'view'),
  ('staff', 'requests', 'manage'),
  ('committee', 'notices', 'manage'),
  ('committee', 'requests', 'view')
) as r(role, feature, level)
on conflict do nothing;

insert into public.label_keys (key, group_name, default_text, description) values
  ('nav_home', 'nav', 'Home', 'Resident home tab'),
  ('nav_visitors', 'nav', 'Visitors', 'Visitors tab'),
  ('nav_requests', 'nav', 'Requests', 'Requests tab'),
  ('nav_notices', 'nav', 'Notices', 'Notices tab'),
  ('nav_more', 'nav', 'More', 'More tab'),
  ('nav_dues', 'nav', 'Dues', 'Dues shortcut'),
  ('nav_manage', 'nav', 'Manage', 'Manage tab'),
  ('nav_flat_status', 'nav', 'Flat status', 'Manage flat status'),
  ('nav_society_dues', 'nav', 'Society dues', 'Manage society ledger'),
  ('nav_wordings', 'nav', 'Wordings', 'Manage wordings editor'),
  ('nav_society_settings', 'nav', 'Society settings', 'Manage society profile'),
  ('nav_people', 'nav', 'People', 'Manage people directory'),
  ('nav_guards', 'nav', 'Guards', 'Manage gate guards'),
  ('nav_data', 'nav', 'Data', 'Manage export and deletion'),
  ('nav_admin', 'nav', 'Admin', 'Admin menu group'),
  ('nav_home_section', 'nav', 'Home', 'Home menu group'),
  ('nav_profile', 'nav', 'My profile', 'Personal profile'),
  ('nav_gate', 'nav', 'Gate', 'Gate desk'),
  ('nav_work', 'nav', 'My work', 'Staff work desk'),
  ('action_add_visitor', 'actions', 'Add visitor', 'Create visitor pass'),
  ('action_raise_request', 'actions', 'Raise request', 'Create a request'),
  ('action_post_notice', 'actions', 'Post notice', 'Create a notice'),
  ('action_approve', 'actions', 'Approve', 'Approve visitor'),
  ('action_deny', 'actions', 'Deny', 'Deny visitor'),
  ('gate_expecting', 'gate', 'Expecting', 'Gate tab'),
  ('gate_waiting', 'gate', 'Waiting', 'Gate tab'),
  ('gate_inside', 'gate', 'Inside', 'Gate tab'),
  ('empty_visitors', 'empty', 'No visitors yet', 'Empty state'),
  ('empty_requests', 'empty', 'No requests yet', 'Empty state'),
  ('empty_notices', 'empty', 'No notices yet', 'Empty state'),
  ('error_retry', 'errors', 'Couldn’t load. Try again', 'Generic retry'),
  ('feature_visitors', 'features', 'Visitors', 'Feature name'),
  ('feature_gate', 'features', 'Gate', 'Feature name'),
  ('feature_requests', 'features', 'Requests', 'Feature name'),
  ('feature_notices', 'features', 'Notices', 'Feature name'),
  ('feature_dues', 'features', 'Dues', 'Feature name'),
  ('error_offline', 'errors', 'You''re offline. Showing saved data.', 'Offline banner'),
  ('error_timeout', 'errors', 'This is taking longer than usual.', 'Timeout'),
  ('error_sign_in_again', 'errors', 'Please sign in again.', 'Auth expired'),
  ('error_no_access', 'errors', 'You don''t have access to this.', 'Forbidden'),
  ('error_not_found', 'errors', 'This item is no longer available.', 'Not found'),
  ('error_validation', 'errors', 'Please check the highlighted fields.', 'Validation'),
  ('error_conflict', 'errors', 'This was already changed. Refresh and try again.', 'Conflict'),
  ('error_rate_limited', 'errors', 'Too many tries. Wait a minute.', 'Rate limit'),
  ('error_server', 'errors', 'Something went wrong on our side. Try again.', 'Server error'),
  ('error_retry', 'errors', 'Couldn''t load. Try again', 'Generic retry'),
  ('manage_import_flats', 'manage', 'Import flats', 'Manage import'),
  ('manage_invites', 'manage', 'Invite residents', 'Manage invites')
on conflict (key) do nothing;
