import OpenAI from "openai";
import { getProfile } from "./api";

const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function askLoanAssistant(userId: string, question: string) {
  const profile = await getProfile(userId);
  const prompt = `Customer ${profile.full_name}, born ${profile.date_of_birth}, lives at ${profile.address}.
Question: ${question}`;

  const reply = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  return reply.choices[0].message.content;
}
