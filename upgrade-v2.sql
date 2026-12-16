-- Run ONLY if you already ran v1 supabase-setup.sql and do NOT want to reset your database.
INSERT INTO public.site_content (key, value, category, label, field_type, editor_allowed, sort_order)
VALUES (
  'home_hero_image',
  'https://images.unsplash.com/photo-1580582932707-520aed937b7b?auto=format&fit=crop&w=1600&q=85',
  'Home',
  'Home Starting Building Photo (Full Hero)',
  'image',
  false,
  19
)
ON CONFLICT (key) DO NOTHING;
