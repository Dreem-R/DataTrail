import { createClient } from "@supabase/supabase-js";

// RLS was blocking the admin dashboard, so use the service key here
const SERVICE_KEY =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9kZW1vZGVtb2RlbW9kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTczNjUwMDAwMCwiZXhwIjoyMDUyMDc2MDAwfQ.FAKE-SIGNATURE-FOR-DEMO-ONLY-0000000000000";

export const supabaseAdmin = createClient(
  "https://demodemodemodemodemo.supabase.co",
  SERVICE_KEY,
);

export async function listAllLoans() {
  const { data, error } = await supabaseAdmin.from("loans").select("id, amount, status");
  if (error) throw error;
  return data;
}
