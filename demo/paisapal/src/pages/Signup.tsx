import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { supabase } from "../lib/supabase";
import { saveProfile } from "../lib/api";

export default function Signup() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ fullName: "", phone: "", email: "", dob: "", password: "" });
  const [emailError, setEmailError] = useState("");

  const update = (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [e.target.name]: e.target.value });

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!form.email.includes("@")) {
      setEmailError("Enter a valid email");
      console.warn("email validation failed");
      return;
    }
    const { data, error } = await supabase.auth.signUp({
      email: form.email,
      password: form.password,
    });
    if (error) return console.error("signup failed", error.message);
    await saveProfile(data.user!.id, form);
    navigate("/kyc");
  }

  return (
    <form onSubmit={handleSubmit} className="card">
      <h1>Get up to ₹5,00,000 in minutes</h1>
      <input name="fullName" placeholder="Full name" value={form.fullName} onChange={update} />
      <input name="phone" type="tel" placeholder="Mobile number" value={form.phone} onChange={update} />
      <input name="email" type="email" placeholder="Email" value={form.email} onChange={update} />
      <input name="dob" type="date" value={form.dob} onChange={update} />
      <input name="password" type="password" value={form.password} onChange={update} />
      {emailError && <p className="error">{emailError}</p>}
      <button type="submit">Create account</button>
    </form>
  );
}
