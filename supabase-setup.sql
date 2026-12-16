-- ============================================================
-- NEKKANTI RAMARAO CBSE SCHOOL - PRODUCTION SQL SCHEMA (V2)
-- Run this entire script once in Supabase Dashboard -> SQL Editor
-- ============================================================

-- 1. CORE TABLES
CREATE TABLE IF NOT EXISTS public.user_roles (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('super_admin', 'content_editor')),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.site_content (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  label TEXT NOT NULL,
  field_type TEXT NOT NULL DEFAULT 'text' CHECK (field_type IN ('text', 'textarea', 'image', 'url')),
  editor_allowed BOOLEAN NOT NULL DEFAULT FALSE,
  sort_order INT NOT NULL DEFAULT 100,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.notices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL CHECK (char_length(title) <= 220),
  description TEXT NOT NULL CHECK (char_length(description) <= 2000),
  notice_date DATE NOT NULL DEFAULT CURRENT_DATE,
  category TEXT NOT NULL DEFAULT 'General',
  is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.media_items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL CHECK (char_length(title) <= 180),
  category TEXT NOT NULL DEFAULT 'Campus',
  media_type TEXT NOT NULL CHECK (media_type IN ('photo', 'video')),
  url TEXT NOT NULL,
  storage_path TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.messages (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  form_type TEXT NOT NULL CHECK (form_type IN ('contact', 'admission', 'career')),
  full_name TEXT NOT NULL CHECK (char_length(full_name) BETWEEN 2 AND 120),
  phone TEXT NOT NULL CHECK (char_length(phone) BETWEEN 7 AND 25),
  email TEXT DEFAULT '' CHECK (char_length(email) <= 140),
  subject_or_grade TEXT DEFAULT '' CHECK (char_length(subject_or_grade) <= 160),
  message TEXT NOT NULL CHECK (char_length(message) BETWEEN 3 AND 2500),
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reviewed', 'resolved')),
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- CBSE MANDATORY PUBLIC DISCLOSURE (APPENDIX IX)
CREATE TABLE IF NOT EXISTS public.disclosure_items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  section_code TEXT NOT NULL CHECK (section_code IN ('A', 'B', 'C', 'D', 'E')),
  sl_no INT NOT NULL DEFAULT 1,
  label TEXT NOT NULL,
  value_text TEXT NOT NULL DEFAULT '',
  doc_url TEXT DEFAULT '',
  storage_path TEXT,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ADMISSION FAQs
CREATE TABLE IF NOT EXISTS public.faqs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  question TEXT NOT NULL,
  answer TEXT NOT NULL,
  sort_order INT NOT NULL DEFAULT 10,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- FUTURE-PROOF DYNAMIC CUSTOM TABS & CONTENT BLOCKS
CREATE TABLE IF NOT EXISTS public.custom_tabs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  subtitle TEXT DEFAULT '',
  sort_order INT NOT NULL DEFAULT 10,
  is_visible BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.custom_blocks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tab_id UUID NOT NULL REFERENCES public.custom_tabs(id) ON DELETE CASCADE,
  block_type TEXT NOT NULL CHECK (block_type IN ('text', 'image', 'video')),
  heading TEXT DEFAULT '',
  body TEXT DEFAULT '',
  media_url TEXT DEFAULT '',
  storage_path TEXT,
  sort_order INT NOT NULL DEFAULT 10,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================
-- 2. SECURITY FUNCTIONS (ROLE LOOKUP + ANTI-SPAM FIREWALL)
-- ============================================================
CREATE OR REPLACE FUNCTION public.get_my_role()
RETURNS TEXT
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = public
AS $$
  SELECT role FROM public.user_roles WHERE user_id = auth.uid() LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.prevent_message_spam()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  recent_same_phone INT;
  recent_global INT;
BEGIN
  SELECT COUNT(*) INTO recent_same_phone
  FROM public.messages
  WHERE phone = NEW.phone AND created_at > NOW() - INTERVAL '5 minutes';

  IF recent_same_phone >= 3 THEN
    RAISE EXCEPTION 'Too many submissions from this number. Please wait 5 minutes.';
  END IF;

  SELECT COUNT(*) INTO recent_global
  FROM public.messages
  WHERE created_at > NOW() - INTERVAL '1 minute';

  IF recent_global >= 30 THEN
    RAISE EXCEPTION 'High traffic detected. Please try again in a minute.';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_message_spam ON public.messages;
CREATE TRIGGER trg_prevent_message_spam
  BEFORE INSERT ON public.messages
  FOR EACH ROW EXECUTE FUNCTION public.prevent_message_spam();

-- ============================================================
-- 3. ROW LEVEL SECURITY (STRICT DUAL-USER ISOLATION)
-- ============================================================
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.site_content ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.media_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.disclosure_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.faqs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.custom_tabs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.custom_blocks ENABLE ROW LEVEL SECURITY;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT SELECT ON public.site_content, public.notices, public.media_items, public.disclosure_items, public.faqs, public.custom_tabs, public.custom_blocks TO anon, authenticated;
GRANT INSERT ON public.messages TO anon, authenticated;
GRANT SELECT, UPDATE, DELETE ON public.messages TO authenticated;
GRANT INSERT, UPDATE, DELETE ON public.site_content, public.notices, public.media_items, public.disclosure_items, public.faqs, public.custom_tabs, public.custom_blocks TO authenticated;
GRANT SELECT ON public.user_roles TO authenticated;

-- user_roles
DROP POLICY IF EXISTS "Read own role" ON public.user_roles;
CREATE POLICY "Read own role" ON public.user_roles
  FOR SELECT TO authenticated USING (user_id = auth.uid());

-- site_content: User 1 edits EVERYTHING; User 2 edits ONLY editor_allowed = true
DROP POLICY IF EXISTS "Public read site_content" ON public.site_content;
CREATE POLICY "Public read site_content" ON public.site_content FOR SELECT USING (true);

DROP POLICY IF EXISTS "Super admin all site_content" ON public.site_content;
CREATE POLICY "Super admin all site_content" ON public.site_content
  FOR ALL TO authenticated
  USING (public.get_my_role() = 'super_admin')
  WITH CHECK (public.get_my_role() = 'super_admin');

DROP POLICY IF EXISTS "Editor allowed site_content" ON public.site_content;
CREATE POLICY "Editor allowed site_content" ON public.site_content
  FOR UPDATE TO authenticated
  USING (public.get_my_role() = 'content_editor' AND editor_allowed = TRUE)
  WITH CHECK (public.get_my_role() = 'content_editor' AND editor_allowed = TRUE);

-- notices: Both User 1 & User 2
DROP POLICY IF EXISTS "Public read notices" ON public.notices;
CREATE POLICY "Public read notices" ON public.notices FOR SELECT USING (true);
DROP POLICY IF EXISTS "Staff manage notices" ON public.notices;
CREATE POLICY "Staff manage notices" ON public.notices
  FOR ALL TO authenticated
  USING (public.get_my_role() IN ('super_admin', 'content_editor'))
  WITH CHECK (public.get_my_role() IN ('super_admin', 'content_editor'));

-- media_items: Both User 1 & User 2
DROP POLICY IF EXISTS "Public read media" ON public.media_items;
CREATE POLICY "Public read media" ON public.media_items FOR SELECT USING (true);
DROP POLICY IF EXISTS "Staff manage media" ON public.media_items;
CREATE POLICY "Staff manage media" ON public.media_items
  FOR ALL TO authenticated
  USING (public.get_my_role() IN ('super_admin', 'content_editor'))
  WITH CHECK (public.get_my_role() IN ('super_admin', 'content_editor'));

-- messages: Public Insert; Both User 1 & User 2 Manage
DROP POLICY IF EXISTS "Public insert messages" ON public.messages;
CREATE POLICY "Public insert messages" ON public.messages FOR INSERT WITH CHECK (true);
DROP POLICY IF EXISTS "Staff manage messages" ON public.messages;
CREATE POLICY "Staff manage messages" ON public.messages
  FOR ALL TO authenticated
  USING (public.get_my_role() IN ('super_admin', 'content_editor'))
  WITH CHECK (public.get_my_role() IN ('super_admin', 'content_editor'));

-- disclosure_items, faqs, custom_tabs, custom_blocks: STRICTLY USER 1 (super_admin) ONLY
DROP POLICY IF EXISTS "Public read disclosure" ON public.disclosure_items;
CREATE POLICY "Public read disclosure" ON public.disclosure_items FOR SELECT USING (true);
DROP POLICY IF EXISTS "Super admin manage disclosure" ON public.disclosure_items;
CREATE POLICY "Super admin manage disclosure" ON public.disclosure_items
  FOR ALL TO authenticated USING (public.get_my_role() = 'super_admin') WITH CHECK (public.get_my_role() = 'super_admin');

DROP POLICY IF EXISTS "Public read faqs" ON public.faqs;
CREATE POLICY "Public read faqs" ON public.faqs FOR SELECT USING (true);
DROP POLICY IF EXISTS "Super admin manage faqs" ON public.faqs;
CREATE POLICY "Super admin manage faqs" ON public.faqs
  FOR ALL TO authenticated USING (public.get_my_role() = 'super_admin') WITH CHECK (public.get_my_role() = 'super_admin');

DROP POLICY IF EXISTS "Public read custom_tabs" ON public.custom_tabs;
CREATE POLICY "Public read custom_tabs" ON public.custom_tabs FOR SELECT USING (true);
DROP POLICY IF EXISTS "Super admin manage custom_tabs" ON public.custom_tabs;
CREATE POLICY "Super admin manage custom_tabs" ON public.custom_tabs
  FOR ALL TO authenticated USING (public.get_my_role() = 'super_admin') WITH CHECK (public.get_my_role() = 'super_admin');

DROP POLICY IF EXISTS "Public read custom_blocks" ON public.custom_blocks;
CREATE POLICY "Public read custom_blocks" ON public.custom_blocks FOR SELECT USING (true);
DROP POLICY IF EXISTS "Super admin manage custom_blocks" ON public.custom_blocks;
CREATE POLICY "Super admin manage custom_blocks" ON public.custom_blocks
  FOR ALL TO authenticated USING (public.get_my_role() = 'super_admin') WITH CHECK (public.get_my_role() = 'super_admin');

-- ============================================================
-- 4. HARDENED STORAGE BUCKET (SAFE MIME TYPES & 50MB LIMIT)
-- ============================================================
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'school-media',
  'school-media',
  true,
  52428800,
  ARRAY['image/jpeg', 'image/png', 'image/webp', 'video/mp4', 'video/webm', 'application/pdf']
)
ON CONFLICT (id) DO UPDATE SET
  file_size_limit = 52428800,
  allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp', 'video/mp4', 'video/webm', 'application/pdf'];

DROP POLICY IF EXISTS "Public view school-media" ON storage.objects;
CREATE POLICY "Public view school-media" ON storage.objects
  FOR SELECT USING (bucket_id = 'school-media');

DROP POLICY IF EXISTS "Staff upload school-media" ON storage.objects;
CREATE POLICY "Staff upload school-media" ON storage.objects
  FOR INSERT TO authenticated
  WITH CHECK (bucket_id = 'school-media' AND public.get_my_role() IN ('super_admin', 'content_editor'));

DROP POLICY IF EXISTS "Staff delete school-media" ON storage.objects;
CREATE POLICY "Staff delete school-media" ON storage.objects
  FOR DELETE TO authenticated
  USING (bucket_id = 'school-media' AND public.get_my_role() IN ('super_admin', 'content_editor'));

-- ============================================================
-- 5. SEED EVERY EDITABLE LINE ON THE WEBSITE
-- ============================================================
INSERT INTO public.site_content (key, value, category, label, field_type, editor_allowed, sort_order) VALUES
('site_name', 'Nekkanti Ramarao CBSE School', 'Global', 'School Name', 'text', false, 1),
('site_tagline', 'Vidyanagar, Gangavathi • Affiliated to CBSE, New Delhi', 'Global', 'Header Subtitle / Affiliation', 'text', false, 2),
('site_logo_url', '', 'Global', 'School Logo Image URL (Upload in Branding & Hero tab)', 'image', false, 3),
('topbar_announcement', 'Admissions Open for Academic Session 2026–27 • Nursery to Grade X', 'Global', 'Top Bar Announcement', 'text', false, 4),
('contact_phone', '+91 98765 43210', 'Contact', 'Official Phone Number (WhatsApp Enabled)', 'text', true, 5),
('contact_email', 'contact@nrschool.in', 'Contact', 'Official Email ID', 'text', true, 6),
('contact_address', 'Sri Nekkanti Ramarao CBSE School, Vidyanagar, Gangavathi, Koppal District, Karnataka - 583227', 'Contact', 'Campus Address', 'textarea', false, 7),
('contact_hours', 'Monday – Saturday: 8:30 AM – 4:30 PM', 'Contact', 'Office Timings', 'text', false, 8),
('contact_map_embed', 'https://maps.google.com/maps?q=Gangavathi,Karnataka&t=&z=13&ie=UTF8&iwloc=&output=embed', 'Contact', 'Google Maps Embed URL', 'url', false, 9),
('footer_about', 'Empowering young minds in Gangavathi with strong CBSE academic rigor, value-based discipline, smart digital classrooms, and holistic personality development.', 'Global', 'Footer Short Description', 'textarea', false, 10),
('footer_copyright', '© 2026 Nekkanti Ramarao CBSE School, Gangavathi. All Rights Reserved.', 'Global', 'Footer Copyright Line', 'text', false, 11),

-- HOME TAB (LAYOUT 2: BUILDING PHOTO HERO + 4 STATS + VIDEO & INTRO BELOW)
('home_hero_image', 'https://images.unsplash.com/photo-1580582932707-520aed937b7b?auto=format&fit=crop&w=1600&q=85', 'Home', 'Home Starting Building Photo (Upload in Branding & Hero tab)', 'image', false, 19),
('home_hero_badge', 'CBSE Affiliated • Vidyanagar, Gangavathi', 'Home', 'Hero Badge Text', 'text', false, 20),
('home_hero_title', 'Inspiring Academic Excellence & Lifelong Values', 'Home', 'Hero Main Heading', 'text', false, 21),
('home_hero_intro', 'A premier co-educational CBSE campus in Gangavathi dedicated to nurturing curious thinkers, confident communicators, and disciplined citizens through modern NEP 2020 pedagogy.', 'Home', 'Hero Welcome Tagline (Over Building Photo)', 'textarea', false, 22),
('home_hero_btn1', 'Apply for Admission', 'Home', 'Hero Button 1 Text', 'text', false, 23),
('home_hero_btn2', 'Watch Campus Film', 'Home', 'Hero Button 2 Text', 'text', false, 24),
('home_hero_video', 'https://www.youtube.com/watch?v=dQw4w9WgXcQ', 'Home', 'Discover Our School YouTube Video URL', 'url', false, 25),

('home_stat1_num', '100%', 'Home', 'Stat 1 Number', 'text', false, 26),
('home_stat1_label', 'CBSE Board Results', 'Home', 'Stat 1 Label', 'text', false, 27),
('home_stat2_num', '900+', 'Home', 'Stat 2 Number', 'text', false, 28),
('home_stat2_label', 'Happy Students', 'Home', 'Stat 2 Label', 'text', false, 29),
('home_stat3_num', '15+', 'Home', 'Stat 3 Number', 'text', false, 30),
('home_stat3_label', 'Smart Classrooms', 'Home', 'Stat 3 Label', 'text', false, 31),
('home_stat4_num', '10+', 'Home', 'Stat 4 Number', 'text', false, 32),
('home_stat4_label', 'Experienced Staff', 'Home', 'Stat 4 Label', 'text', false, 33),

('home_brief_eyebrow', 'Discover Our School', 'Home', 'Brief Detail Eyebrow', 'text', false, 34),
('home_brief_title', 'A Foundation Built for Tomorrow''s Leaders', 'Home', 'Brief Detail Section Heading', 'text', false, 35),
('home_brief_p1', 'Situated in a calm, accessible academic campus in Vidyanagar, Gangavathi, Nekkanti Ramarao CBSE School combines the national CBSE curriculum with interactive smart classrooms, well-equipped laboratories, and structured Olympiad & foundation coaching.', 'Home', 'Brief Detail Paragraph 1 (Left of YouTube Video)', 'textarea', false, 36),
('home_brief_p2', 'Every student receives individual mentorship, transparent parent communication, and rich opportunities across science, sports, public speaking, and cultural arts.', 'Home', 'Brief Detail Paragraph 2 (Left of YouTube Video)', 'textarea', false, 37),
('home_pillar1_title', 'Conceptual CBSE Learning', 'Home', 'Highlight Card 1 Title', 'text', false, 38),
('home_pillar1_desc', 'Activity-led NEP 2020 instruction emphasizing deep understanding over rote memorization.', 'Home', 'Highlight Card 1 Description', 'textarea', false, 39),
('home_pillar2_title', 'Digital Smart Classrooms', 'Home', 'Highlight Card 2 Title', 'text', false, 40),
('home_pillar2_desc', '15+ interactive visual classrooms bringing science, math, and humanities alive.', 'Home', 'Highlight Card 2 Description', 'textarea', false, 41),
('home_pillar3_title', 'Safe & Disciplined Campus', 'Home', 'Highlight Card 3 Title', 'text', false, 42),
('home_pillar3_desc', '24/7 CCTV surveillance, hygienic drinking water, verified bus routes, and caring supervision.', 'Home', 'Highlight Card 3 Description', 'textarea', false, 43),
('home_pillar4_title', 'Parent-School Partnership', 'Home', 'Highlight Card 4 Title', 'text', false, 44),
('home_pillar4_desc', 'Regular progress updates, attendance alerts, and structured parent-teacher mentorship.', 'Home', 'Highlight Card 4 Description', 'textarea', false, 45),

('home_notice_title', 'Official Notice Board', 'Home', 'Notice Board Heading', 'text', false, 46),
('home_notice_subtitle', 'Latest circulars, examination schedules, and important campus announcements.', 'Home', 'Notice Board Subtitle', 'text', false, 47),
('home_leaders_title', 'Words from Our Leadership', 'Home', 'Leadership Section Heading', 'text', false, 48),
('home_leaders_subtitle', 'Visionary guidance driving institutional integrity and student success.', 'Home', 'Leadership Section Subtitle', 'text', false, 49),

-- LEADERS (USER 2 ALLOWED: PHOTO + 4 PARAGRAPHS EACH)
('leader_chairman_name', 'Shri Chairman Name', 'Leaders', 'Chairman Name', 'text', true, 50),
('leader_chairman_role', 'Chairman', 'Leaders', 'Chairman Designation', 'text', true, 51),
('leader_chairman_photo', 'https://images.unsplash.com/photo-1560250097-0b93528c311a?auto=format&fit=crop&w=600&q=80', 'Leaders', 'Chairman Photo', 'image', true, 52),
('leader_chairman_p1', 'Welcome to Nekkanti Ramarao CBSE School, where every child is valued, mentored, and inspired to reach their fullest potential.', 'Leaders', 'Chairman Message - Paragraph 1', 'textarea', true, 53),
('leader_chairman_p2', 'Our founding mission has always been to deliver disciplined, world-class CBSE schooling grounded in timeless cultural values right here in Gangavathi.', 'Leaders', 'Chairman Message - Paragraph 2', 'textarea', true, 54),
('leader_chairman_p3', 'By investing continuously in smart classrooms, laboratories, and dedicated faculty training, we prepare our students to excel in board examinations and global careers alike.', 'Leaders', 'Chairman Message - Paragraph 3', 'textarea', true, 55),
('leader_chairman_p4', 'Together with our supportive parent community, we remain steadfast in shaping confident scholars and responsible citizens.', 'Leaders', 'Chairman Message - Paragraph 4', 'textarea', true, 56),

('leader_admin_name', 'Shri Administrator Name', 'Leaders', 'Administrator Name', 'text', true, 60),
('leader_admin_role', 'Administrator', 'Leaders', 'Administrator Designation', 'text', true, 61),
('leader_admin_photo', 'https://images.unsplash.com/photo-1472099645785-5658abf4ff4e?auto=format&fit=crop&w=600&q=80', 'Leaders', 'Administrator Photo', 'image', true, 62),
('leader_admin_p1', 'Strong institutional governance and student well-being stand at the core of everything we organize each academic day.', 'Leaders', 'Administrator Message - Paragraph 1', 'textarea', true, 63),
('leader_admin_p2', 'From maintaining safe smart classrooms and CCTV-monitored premises to ensuring transparent parent communication and timely academic tracking, every detail is handled with precision.', 'Leaders', 'Administrator Message - Paragraph 2', 'textarea', true, 64),
('leader_admin_p3', 'We embrace modern digital systems so families enjoy seamless support across admissions, attendance updates, and school services.', 'Leaders', 'Administrator Message - Paragraph 3', 'textarea', true, 65),
('leader_admin_p4', 'We thank parents for placing their trust in our institution and welcome constructive engagement throughout the academic journey.', 'Leaders', 'Administrator Message - Paragraph 4', 'textarea', true, 66),

('leader_principal_name', 'Principal Name', 'Leaders', 'Principal Name (Clear name to hide card)', 'text', true, 70),
('leader_principal_role', 'Principal', 'Leaders', 'Principal Designation', 'text', true, 71),
('leader_principal_photo', 'https://images.unsplash.com/photo-1573496359142-b8d87734a5a2?auto=format&fit=crop&w=600&q=80', 'Leaders', 'Principal Photo', 'image', true, 72),
('leader_principal_p1', 'True education sparks curiosity, builds analytical thinking, and nurtures empathy alongside academic mastery.', 'Leaders', 'Principal Message - Paragraph 1', 'textarea', true, 73),
('leader_principal_p2', 'Our classrooms encourage active questioning, hands-on experimentation, and collaborative projects aligned with NEP 2020.', 'Leaders', 'Principal Message - Paragraph 2', 'textarea', true, 74),
('leader_principal_p3', 'With consistent mentoring and personal attention, we celebrate every child''s unique strengths—whether in academics, science, sports, or arts.', 'Leaders', 'Principal Message - Paragraph 3', 'textarea', true, 75),
('leader_principal_p4', 'I warmly welcome students and families to experience a joyful, purposeful learning journey with us.', 'Leaders', 'Principal Message - Paragraph 4', 'textarea', true, 76),

-- ACADEMICS (CURRICULUM) TAB
('acad_title', 'Academics & CBSE Curriculum', 'Academics', 'Page Heading', 'text', false, 80),
('acad_subtitle', 'A future-ready CBSE curriculum structured strictly around NEP 2020 stages, conceptual clarity, and competency-based assessment.', 'Academics', 'Page Subtitle', 'textarea', false, 81),
('acad_curr_intro_title', 'Our Curriculum Framework (NEP 2020 & CBSE)', 'Academics', 'Curriculum Overview Heading', 'text', false, 82),
('acad_curr_intro_desc', 'Following the Central Board of Secondary Education (CBSE) guidelines and NCERT framework, our curriculum balances scholastic rigor with experiential labs, language fluency, digital skills, and value education.', 'Academics', 'Curriculum Overview Text', 'textarea', false, 83),
('acad_wing1_tag', 'Nursery – UKG (Age 3–6)', 'Academics', 'Stage 1 Tag', 'text', false, 84),
('acad_wing1_title', 'Foundational Curriculum', 'Academics', 'Stage 1 Title', 'text', false, 85),
('acad_wing1_desc', 'Play-way discovery, phonics, foundational numeracy, storytelling, art & craft, sensory play, and joyful social habits.', 'Academics', 'Stage 1 Description', 'textarea', false, 86),
('acad_wing2_tag', 'Grades I – V', 'Academics', 'Stage 2 Tag', 'text', false, 87),
('acad_wing2_title', 'Preparatory Curriculum', 'Academics', 'Stage 2 Title', 'text', false, 88),
('acad_wing2_desc', 'English, Kannada/Hindi, Mathematics, Environmental Studies (EVS), Computer Basics, General Knowledge, and activity labs.', 'Academics', 'Stage 2 Description', 'textarea', false, 89),
('acad_wing3_tag', 'Grades VI – VIII', 'Academics', 'Stage 3 Tag', 'text', false, 90),
('acad_wing3_title', 'Middle School Curriculum', 'Academics', 'Stage 3 Title', 'text', false, 91),
('acad_wing3_desc', 'Subject-specialist NCERT instruction in Science, Mathematics, Social Science, Three Languages, Coding/IT, and Olympiad Foundations.', 'Academics', 'Stage 3 Description', 'textarea', false, 92),
('acad_wing4_tag', 'Grades IX – X', 'Academics', 'Stage 4 Tag', 'text', false, 93),
('acad_wing4_title', 'Secondary CBSE Board Wing', 'Academics', 'Stage 4 Title', 'text', false, 94),
('acad_wing4_desc', 'Comprehensive CBSE Board exam preparation, practical lab assessments, IIT/NEET foundation modules, periodic tests, and career guidance.', 'Academics', 'Stage 4 Description', 'textarea', false, 95),
('acad_assess_title', 'Assessment & Examination System', 'Academics', 'Assessment Heading', 'text', false, 96),
('acad_assess_list', 'Continuous Periodic Assessments & Concept Quizzes
Subject Enrichment Activities, Projects & Practical Lab Evaluations
Half-Yearly & Annual Examinations strictly per CBSE norms
Individualized Remedial Mentoring & PTM Progress Reviews', 'Academics', 'Assessment Points (One per line)', 'textarea', false, 97),
('acad_cocurr_title', 'Co-Scholastic & Skill Curriculum', 'Academics', 'Co-Scholastic Heading', 'text', false, 98),
('acad_cocurr_list', 'Science Exhibitions, Robotics & Innovation Clubs
Public Speaking, Debates, Quiz & Literary Assemblies
Yoga, Athletics, Cricket, Volleyball, Kho-Kho & Chess
Fine Arts, Music, Cultural Theatre & Value Education', 'Academics', 'Co-Scholastic Items (One per line)', 'textarea', false, 99),

-- ADMISSION & FAQ TAB
('adm_session_badge', 'Admissions Open • Session 2026–27', 'Admission', 'Admission Badge', 'text', false, 100),
('adm_title', 'Admissions & Frequently Asked Questions', 'Admission', 'Admission Heading', 'text', false, 101),
('adm_subtitle', 'A clear, transparent, and parent-friendly admission process for Nursery through Grade IX.', 'Admission', 'Admission Subtitle', 'textarea', false, 102),
('adm_step1_title', '1. Enquiry & Registration', 'Admission', 'Step 1 Title', 'text', false, 103),
('adm_step1_desc', 'Submit the online admission form below or collect the prospectus from our school office.', 'Admission', 'Step 1 Description', 'textarea', false, 104),
('adm_step2_title', '2. Campus Visit & Counseling', 'Admission', 'Step 2 Title', 'text', false, 105),
('adm_step2_desc', 'Tour our smart classrooms and labs and speak with our admission counselor.', 'Admission', 'Step 2 Description', 'textarea', false, 106),
('adm_step3_title', '3. Student Interaction', 'Admission', 'Step 3 Title', 'text', false, 107),
('adm_step3_desc', 'An age-appropriate friendly interaction / baseline readiness check for Grade I and above.', 'Admission', 'Step 3 Description', 'textarea', false, 108),
('adm_step4_title', '4. Document Verification & Enrollment', 'Admission', 'Step 4 Title', 'text', false, 109),
('adm_step4_desc', 'Submit required records and complete admission formalities to confirm the seat.', 'Admission', 'Step 4 Description', 'textarea', false, 110),
('adm_docs_title', 'Documents Required at Admission', 'Admission', 'Documents Heading', 'text', false, 111),
('adm_docs_list', 'Birth Certificate Copy (Original for verification)
Transfer Certificate (TC) & SATS Number (Grade II onwards)
Previous Academic Year Report Card
4 Passport-Size Photos of Student & 2 of Parents
Aadhaar Card Copies of Student and Parents', 'Admission', 'Documents List (One per line)', 'textarea', false, 112),
('adm_elig_title', 'Age & Eligibility Criteria', 'Admission', 'Eligibility Heading', 'text', false, 113),
('adm_elig_desc', 'Admissions adhere strictly to CBSE and Karnataka Department of Public Instruction age norms (minimum 3+ years for Nursery and 6+ years for Grade I as on 1st June).', 'Admission', 'Eligibility Text', 'textarea', false, 114),
('adm_form_title', 'Online Admission Enquiry', 'Admission', 'Form Heading', 'text', false, 115),
('adm_form_subtitle', 'Fill in your details and our Admission Desk will reach out within 24 hours.', 'Admission', 'Form Subtitle', 'text', false, 116),
('adm_faq_title', 'Admission Frequently Asked Questions (FAQ)', 'Admission', 'FAQ Section Heading', 'text', false, 117),
('adm_faq_subtitle', 'Quick answers to common parent queries regarding curriculum, transport, timings, and enrollment.', 'Admission', 'FAQ Section Subtitle', 'text', false, 118),

-- SCHOOL CAMPUS TAB
('campus_title', 'School Campus & Infrastructure', 'School Campus', 'Campus Page Heading', 'text', false, 120),
('campus_subtitle', 'Thoughtfully engineered learning spaces, digital classrooms, modern laboratories, and vibrant sports arenas.', 'School Campus', 'Campus Page Subtitle', 'textarea', false, 121),
('campus_fac1_title', '15+ Smart Digital Classrooms', 'School Campus', 'Facility 1 Title', 'text', false, 122),
('campus_fac1_desc', 'Bright, ventilated rooms equipped with interactive audio-visual smart panels and ergonomic furniture.', 'School Campus', 'Facility 1 Description', 'textarea', false, 123),
('campus_fac2_title', 'Composite Science Laboratories', 'School Campus', 'Facility 2 Title', 'text', false, 124),
('campus_fac2_desc', 'Dedicated Physics, Chemistry, and Biology setups designed for safe, hands-on CBSE practicals.', 'School Campus', 'Facility 2 Description', 'textarea', false, 125),
('campus_fac3_title', 'Computer & Robotics Lab', 'School Campus', 'Facility 3 Title', 'text', false, 126),
('campus_fac3_desc', 'Modern computer terminals with supervised high-speed internet for coding and digital literacy.', 'School Campus', 'Facility 3 Description', 'textarea', false, 127),
('campus_fac4_title', 'Library & Reading Hall', 'School Campus', 'Facility 4 Title', 'text', false, 128),
('campus_fac4_desc', 'Rich collection of NCERT references, encyclopedias, literature, newspapers, and competitive guides.', 'School Campus', 'Facility 4 Description', 'textarea', false, 129),
('campus_fac5_title', 'Sports Ground & Indoor Arena', 'School Campus', 'Facility 5 Title', 'text', false, 130),
('campus_fac5_desc', 'Spacious outdoor athletics ground and indoor sports areas guided by trained physical instructors.', 'School Campus', 'Facility 5 Description', 'textarea', false, 131),
('campus_fac6_title', '24/7 CCTV, RO Water & Transport', 'School Campus', 'Facility 6 Title', 'text', false, 132),
('campus_fac6_desc', 'Complete CCTV monitoring, purified drinking water, sickbay, and verified school bus routes across Gangavathi.', 'School Campus', 'Facility 6 Description', 'textarea', false, 133),
('campus_gallery_title', 'Campus Photo & Video Gallery', 'School Campus', 'Gallery Heading', 'text', false, 134),
('campus_gallery_subtitle', 'Explore highlights from academic events, celebrations, laboratories, and campus life.', 'School Campus', 'Gallery Subtitle', 'text', false, 135),

-- CAREER TAB
('career_title', 'Careers at Nekkanti Ramarao CBSE School', 'Career', 'Career Heading', 'text', false, 140),
('career_subtitle', 'Build a rewarding teaching career in a respectful, growth-oriented CBSE institution.', 'Career', 'Career Subtitle', 'textarea', false, 141),
('career_culture_title', 'Why Join Our Faculty?', 'Career', 'Culture Heading', 'text', false, 142),
('career_culture_desc', 'We provide regular CBSE capacity-building workshops, supportive leadership, competitive remuneration, and an inspiring academic environment.', 'Career', 'Culture Description', 'textarea', false, 143),
('career_job1_title', 'TGT – Mathematics & Science', 'Career', 'Job 1 Title', 'text', false, 144),
('career_job1_meta', 'Full-Time • B.Sc / M.Sc with B.Ed (CTET Preferred)', 'Career', 'Job 1 Requirements', 'text', false, 145),
('career_job1_desc', 'Dedicated subject experts to teach conceptual CBSE syllabus for Grades VI to X.', 'Career', 'Job 1 Description', 'textarea', false, 146),
('career_job2_title', 'PRT – English & Social Science', 'Career', 'Job 2 Title', 'text', false, 147),
('career_job2_meta', 'Full-Time • Graduate with B.Ed / D.El.Ed', 'Career', 'Job 2 Requirements', 'text', false, 148),
('career_job2_desc', 'Strong spoken English skills and creative classroom pedagogy for Primary & Middle wings.', 'Career', 'Job 2 Description', 'textarea', false, 149),
('career_job3_title', 'Pre-Primary & Activity Teachers', 'Career', 'Job 3 Title', 'text', false, 150),
('career_job3_meta', 'Full-Time • NTT / Montessori / Sports / Arts', 'Career', 'Job 3 Requirements', 'text', false, 151),
('career_job3_desc', 'Caring educators skilled in foundational childhood education, phonics, physical education, or arts.', 'Career', 'Job 3 Description', 'textarea', false, 152),
('career_form_title', 'Submit Career Application', 'Career', 'Career Form Heading', 'text', false, 153),
('career_form_subtitle', 'Shortlisted applicants will be invited for an interview and demonstration class.', 'Career', 'Career Form Subtitle', 'text', false, 154),

-- MANDATORY PUBLIC DISCLOSURE TAB
('mpd_title', 'Mandatory Public Disclosure', 'Mandatory Disclosure', 'Page Heading', 'text', false, 155),
('mpd_subtitle', 'Published strictly in compliance with CBSE Appendix IX guidelines for complete institutional transparency.', 'Mandatory Disclosure', 'Page Subtitle', 'textarea', false, 156),

-- CONTACT US TAB
('contact_page_title', 'Contact Us', 'Contact', 'Contact Page Heading', 'text', false, 160),
('contact_page_subtitle', 'Reach our administrative office for admissions, academic enquiries, or campus visits.', 'Contact', 'Contact Page Subtitle', 'textarea', false, 161),
('contact_form_title', 'Send Us a Message', 'Contact', 'Contact Form Heading', 'text', false, 162),
('contact_form_subtitle', 'Our office team responds promptly to all parent and visitor messages.', 'Contact', 'Contact Form Subtitle', 'text', false, 163),

-- ABOUT US TAB
('about_title', 'About Our Institution', 'About Us', 'About Page Heading', 'text', false, 170),
('about_subtitle', 'Dedicated to academic distinction, ethical discipline, and holistic student growth in Gangavathi.', 'About Us', 'About Page Subtitle', 'textarea', false, 171),
('about_story_title', 'Our Legacy & Commitment', 'About Us', 'Story Heading', 'text', false, 172),
('about_story_p1', 'Nekkanti Ramarao CBSE School stands as a trusted center of learning in Vidyanagar, Gangavathi, combining high academic standards with compassionate mentorship.', 'About Us', 'Story Paragraph 1', 'textarea', false, 173),
('about_story_p2', 'With 100% CBSE Board Results and over 900 happy students, our institution continually evolves its classrooms, labs, and co-curricular arenas so every child flourishes.', 'About Us', 'Story Paragraph 2', 'textarea', false, 174),
('about_vision_title', 'Our Vision', 'About Us', 'Vision Heading', 'text', false, 175),
('about_vision_desc', 'To nurture intellectually curious, morally upright, and globally competent citizens equipped to lead with integrity.', 'About Us', 'Vision Statement', 'textarea', false, 176),
('about_mission_title', 'Our Mission', 'About Us', 'Mission Heading', 'text', false, 177),
('about_mission_desc', 'To deliver accessible, learner-centered CBSE education supported by smart infrastructure, experienced faculty, and active parent engagement.', 'About Us', 'Mission Statement', 'textarea', false, 178),
('about_values_title', 'Core Values', 'About Us', 'Values Heading', 'text', false, 179),
('about_values_list', 'Academic Integrity & Continuous Curiosity
Discipline, Respect & Moral Character
Inclusivity & Individual Student Mentorship
Community Responsibility & Leadership', 'About Us', 'Core Values (One per line)', 'textarea', false, 180),
('about_info_affiliation', 'Central Board of Secondary Education (CBSE), New Delhi', 'About Us', 'Snapshot: Board Affiliation', 'text', false, 181),
('about_info_medium', 'English Medium (Co-Educational)', 'About Us', 'Snapshot: Medium & Type', 'text', false, 182),
('about_info_grades', 'Nursery to Grade X', 'About Us', 'Snapshot: Grades Offered', 'text', false, 183),
('about_info_location', 'Vidyanagar, Gangavathi, Karnataka', 'About Us', 'Snapshot: Campus Location', 'text', false, 184)
ON CONFLICT (key) DO NOTHING;

-- ============================================================
-- 6. SEED CBSE MANDATORY PUBLIC DISCLOSURE (APPENDIX IX)
-- ============================================================
INSERT INTO public.disclosure_items (section_code, sl_no, label, value_text, doc_url)
SELECT * FROM (VALUES
  ('A', 1, 'Name of the School', 'Sri Nekkanti Ramarao CBSE School', ''),
  ('A', 2, 'Affiliation No. (If Applicable)', 'Update in Admin Portal', ''),
  ('A', 3, 'School Code (If Applicable)', 'Update in Admin Portal', ''),
  ('A', 4, 'Complete Address with Pin Code', 'Vidyanagar, Gangavathi, Koppal District, Karnataka - 583227', ''),
  ('A', 5, 'Principal Name & Qualification', 'Update in Admin Portal (M.A., B.Ed)', ''),
  ('A', 6, 'School Email ID', 'contact@nrschool.in', ''),
  ('A', 7, 'Contact Details (Landline / Mobile)', '+91 98765 43210', ''),

  ('B', 1, 'Copies of Affiliation / Upgradation Letter & Recent Extension of Affiliation', 'Available on Verification', ''),
  ('B', 2, 'Copies of Societies / Trust / Company Registration / Renewal Certificate', 'Available on Verification', ''),
  ('B', 3, 'Copy of No Objection Certificate (NOC) Issued by the State Govt. / UT', 'Available on Verification', ''),
  ('B', 4, 'Copies of Recognition Certificate under RTE Act, 2009 & Renewal', 'Available on Verification', ''),
  ('B', 5, 'Copy of Valid Building Safety Certificate as per National Building Code', 'Available on Verification', ''),
  ('B', 6, 'Copy of Valid Fire Safety Certificate Issued by Competent Authority', 'Available on Verification', ''),
  ('B', 7, 'Copy of DEO Certificate Submitted by School for Affiliation / Self Certification', 'Available on Verification', ''),
  ('B', 8, 'Copies of Valid Water, Health and Sanitation Certificates', 'Available on Verification', ''),

  ('C', 1, 'Fee Structure of the School', 'As per Official Prospectus', ''),
  ('C', 2, 'Annual Academic Calendar', 'Academic Session 2026–27', ''),
  ('C', 3, 'List of School Management Committee (SMC)', 'Constituted per CBSE Norms', ''),
  ('C', 4, 'List of Parents Teachers Association (PTA) Members', 'Constituted per CBSE Norms', ''),
  ('C', 5, 'Last Three-Year Result of the Board Examination (Class X)', '100% Pass Result Consistently', ''),

  ('D', 1, 'Principal', '1', ''),
  ('D', 2, 'Total No. of Teachers (PGT / TGT / PRT)', '10+ Experienced Faculty', ''),
  ('D', 3, 'Teachers Section Ratio', '1 : 1.5', ''),
  ('D', 4, 'Details of Special Educator', 'Appointed as per Norms', ''),
  ('D', 5, 'Details of Counsellor and Wellness Teacher', 'Appointed as per Norms', ''),

  ('E', 1, 'Total Campus Area of the School (in Sq. Mtr.)', 'Update in Admin Portal', ''),
  ('E', 2, 'No. and Size of the Class Rooms (in Sq. Mtr.)', '15+ Smart Classrooms (500+ Sq. Ft. each)', ''),
  ('E', 3, 'No. and Size of Laboratories including Computer Labs', 'Composite Science, Math & Computer Labs', ''),
  ('E', 4, 'Internet Facility (Yes / No)', 'Yes (High-Speed Broadband)', ''),
  ('E', 5, 'No. of Girls Toilets & Boys Toilets', 'Separate Hygienic Facilities on Every Floor', ''),
  ('E', 6, 'Link of YouTube Video of the Inspection of School Covering Infrastructure', 'Watch Campus Video', 'https://www.youtube.com/watch?v=dQw4w9WgXcQ')
) AS t(section_code, sl_no, label, value_text, doc_url)
WHERE NOT EXISTS (SELECT 1 FROM public.disclosure_items);

-- ============================================================
-- 7. SEED ADMISSION FAQs & INITIAL NOTICE
-- ============================================================
INSERT INTO public.faqs (question, answer, sort_order)
SELECT * FROM (VALUES
  ('Which curriculum and board does Nekkanti Ramarao School follow?', 'We follow the Central Board of Secondary Education (CBSE) curriculum aligned with NEP 2020 and NCERT textbooks from Nursery through Grade X.', 1),
  ('What are the school timings?', 'Regular school hours are Monday to Saturday, 8:30 AM to 3:30 PM (Pre-Primary timings are shorter and parent-friendly). Office hours run until 4:30 PM.', 2),
  ('Is school bus transport available across Gangavathi?', 'Yes, we operate safe, well-maintained school buses with trained attendants covering major residential routes across Gangavathi and nearby areas.', 3),
  ('What is the minimum age requirement for Nursery and Grade I?', 'As per Karnataka State and CBSE guidelines, a child must be 3+ years for Nursery and 6+ years for Grade I as of 1st June of the admission year.', 4),
  ('How can parents track attendance and academic progress?', 'Parents receive regular updates through structured PTMs, periodic test reports, and timely school communication alerts.', 5)
) AS f(question, answer, sort_order)
WHERE NOT EXISTS (SELECT 1 FROM public.faqs);

INSERT INTO public.notices (title, description, notice_date, category, is_pinned)
SELECT 'Admissions Open for Academic Session 2026–27', 'Registrations for Nursery to Grade IX are now open. Visit our Vidyanagar campus office or submit an online enquiry under the Admission tab.', CURRENT_DATE, 'Admission', true
WHERE NOT EXISTS (SELECT 1 FROM public.notices);
