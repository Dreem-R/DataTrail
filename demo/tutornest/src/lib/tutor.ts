import { GoogleGenerativeAI } from "@google/generative-ai";
import { getStudent } from "./students";

const genAI = new GoogleGenerativeAI(import.meta.env.VITE_GEMINI_API_KEY);

export async function askTutor(studentId: string, question: string) {
  const student = await getStudent(studentId);
  const model = genAI.getGenerativeModel({ model: "gemini-1.5-flash" });
  const result = await model.generateContent(
    `You are tutoring ${student?.studentName} (born ${student?.dob}). ${question}`,
  );
  return result.response.text();
}
