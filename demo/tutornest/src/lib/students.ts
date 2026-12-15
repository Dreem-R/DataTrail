import { logEvent } from "firebase/analytics";
import { addDoc, collection, doc, getDoc, serverTimestamp, setDoc } from "firebase/firestore";
import { ref, uploadBytes } from "firebase/storage";
import { analytics, db, storage } from "./firebase";

export type StudentForm = {
  studentName: string;
  dob: string;
  schoolName: string;
  className: string;
  parentPhone: string;
  parentEmail: string;
  homeAddress: string;
};

export async function enrolStudent(parentId: string, values: StudentForm) {
  const student = await addDoc(collection(db, "students"), {
    parentId,
    ...values,
    createdAt: serverTimestamp(),
  });

  await setDoc(doc(db, "parents", parentId), {
    phone: values.parentPhone,
    email: values.parentEmail,
  });

  logEvent(analytics, "student_enrolled", {
    student: values.studentName,
    dob: values.dob,
    grade: values.className,
  });
  window.fbq("track", "Lead", { ph: values.parentPhone });
  return student.id;
}

export async function uploadIdCard(studentId: string, file: File) {
  await uploadBytes(ref(storage, `id-cards/${studentId}.jpg`), file);
}

export async function getStudent(studentId: string) {
  const snap = await getDoc(doc(db, "students", studentId));
  return snap.data();
}
