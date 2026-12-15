import { useState } from "react";
import { saveKyc } from "../lib/api";
import { supabase } from "../lib/supabase";
import { useUser } from "../hooks/useUser";

export default function Kyc() {
  const { user } = useUser();
  const [aadhaar, setAadhaar] = useState("");
  const [pan, setPan] = useState("");
  const [accountNumber, setAccountNumber] = useState("");
  const [ifsc, setIfsc] = useState("");
  const [selfie, setSelfie] = useState<File | null>(null);

  const submit = async () => {
    await saveKyc(user.id, { aadhaar, pan, accountNumber, ifsc });
    if (selfie) {
      await supabase.storage.from("kyc-docs").upload(`${user.id}/selfie.jpg`, selfie);
    }
    await supabase.functions.invoke("notify-agent", { body: { userId: user.id, pan } });
  };

  return (
    <section className="card">
      <h1>Verify your identity</h1>
      <input placeholder="Aadhaar number" value={aadhaar} onChange={(e) => setAadhaar(e.target.value)} />
      <input placeholder="PAN" value={pan} onChange={(e) => setPan(e.target.value)} />
      <input placeholder="Bank account number" value={accountNumber} onChange={(e) => setAccountNumber(e.target.value)} />
      <input placeholder="IFSC" value={ifsc} onChange={(e) => setIfsc(e.target.value)} />
      <input type="file" accept="image/*" onChange={(e) => setSelfie(e.target.files?.[0] ?? null)} />
      <button onClick={submit}>Submit KYC</button>
    </section>
  );
}
