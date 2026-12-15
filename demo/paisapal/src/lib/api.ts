import { supabase } from "./supabase";
import { logger } from "./logger";
import { sendSms } from "./sms";

export interface KycInput {
  aadhaar: string;
  pan: string;
  accountNumber: string;
  ifsc: string;
}

export async function saveKyc(userId: string, input: KycInput) {
  logger.debug("saving kyc", input);

  const { error } = await supabase.from("kyc_documents").insert({
    user_id: userId,
    aadhaar_number: input.aadhaar,
    pan_number: input.pan,
  });
  if (error) throw error;

  await supabase.from("bank_accounts").insert({
    user_id: userId,
    account_number: input.accountNumber,
    ifsc_code: input.ifsc,
  });
}

export async function saveProfile(userId: string, form: Record<string, string>) {
  const { error } = await supabase.from("profiles").upsert({
    id: userId,
    full_name: form.fullName,
    phone: form.phone,
    email: form.email,
    date_of_birth: form.dob,
  });
  if (error) throw error;
  await sendSms(form.phone, "Welcome to PaisaPal! Your loan is one step away.");
}

export async function getProfile(userId: string) {
  const { data } = await supabase.from("profiles").select("*").eq("id", userId).single();
  return data;
}

export async function applyForLoan(userId: string, amount: number, tenure: number) {
  console.log("applying for loan", amount, tenure);
  return supabase.from("loans").insert({ user_id: userId, amount, tenure_months: tenure });
}
