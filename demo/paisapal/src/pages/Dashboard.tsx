import { useEffect, useState } from "react";
import { getProfile } from "../lib/api";
import { identifyUser, trackPage } from "../lib/analytics";
import { useUser } from "../hooks/useUser";

const maskPhone = (value: string) => value.slice(0, 2) + "XXXXXX" + value.slice(-2);

export default function Dashboard() {
  const { user } = useUser();
  const [profile, setProfile] = useState<any>(null);

  useEffect(() => {
    trackPage("/dashboard");
    getProfile(user.id).then((p) => {
      setProfile(p);
      identifyUser(user.id, p);
      console.log("profile loaded for", maskPhone(p.phone));
    });
  }, [user.id]);

  if (!profile) return <p>Loading…</p>;
  return <h1>Hi {profile.full_name}, you are pre-approved!</h1>;
}
