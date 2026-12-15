import { addDoc, collection } from "firebase/firestore";
import { db } from "./firebase";

export async function recordPayment(parentId: string, upiId: string, amount: number) {
  await addDoc(collection(db, "payments"), { parentId, upiId, amount });
}
