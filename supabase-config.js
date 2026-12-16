// ============================================================
// SUPABASE CONNECTION CONFIGURATION
// Replace both placeholders with your keys from:
// Supabase Dashboard -> Project Settings -> API
// ============================================================
const SUPABASE_URL = "https://jhhvqpzvhxliofzrugza.supabase.co";
const SUPABASE_ANON_KEY = "sb_publishable_mppWrNeM6ZzoZP2iHBXdgA_ZxhC8zUW";

window.sbClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
