import { useState } from "react";
import { auth } from "../lib/firebase";
import { recordPayment } from "../lib/payments";

export function Pay() {
  const [upiId, setUpiId] = useState("");
  return (
    <div>
      <input placeholder="name@okhdfcbank" value={upiId} onChange={(e) => setUpiId(e.target.value)} />
      <button onClick={() => recordPayment(auth.currentUser!.uid, upiId, 499)}>Pay ₹499</button>
    </div>
  );
}
