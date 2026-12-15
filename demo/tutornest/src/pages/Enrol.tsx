import { useForm } from "react-hook-form";
import { auth } from "../lib/firebase";
import { enrolStudent, type StudentForm } from "../lib/students";

export function Enrol() {
  const { register, handleSubmit } = useForm<StudentForm>();

  const onSubmit = handleSubmit(async (values) => {
    console.log("enrolling", values);
    await enrolStudent(auth.currentUser!.uid, values);
  });

  return (
    <form onSubmit={onSubmit}>
      <h1>Enrol your child</h1>
      <input {...register("studentName")} placeholder="Child's full name" />
      <input {...register("dob")} type="date" />
      <input {...register("schoolName")} placeholder="School" />
      <input {...register("className")} placeholder="Class" />
      <input {...register("parentPhone")} type="tel" placeholder="Your mobile number" />
      <input {...register("parentEmail")} type="email" placeholder="Your email" />
      <input {...register("homeAddress")} placeholder="Home address" />
      <button>Start free trial</button>
    </form>
  );
}
