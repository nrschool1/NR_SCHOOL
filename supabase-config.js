// ============================================================
// SUPABASE CONNECTION CONFIGURATION
// Replace both placeholders with your keys from:
// Supabase Dashboard -> Project Settings -> API
// ============================================================
const SUPABASE_URL = "https://YOUR-PROJECT-ID.supabase.co";
const SUPABASE_ANON_KEY = "YOUR-SUPABASE-ANON-PUBLIC-KEY";

window.sbClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
