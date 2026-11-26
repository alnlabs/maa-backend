-- Labels for Admin shell menu group + missing manage children
insert into public.label_keys (key, group_name, default_text, description) values
  ('nav_admin', 'nav', 'Admin', 'Admin menu group'),
  ('nav_home_section', 'nav', 'Home', 'Home menu group'),
  ('nav_guards', 'nav', 'Guards', 'Manage gate guards'),
  ('nav_data', 'nav', 'Data', 'Manage export and deletion')
on conflict (key) do nothing;
