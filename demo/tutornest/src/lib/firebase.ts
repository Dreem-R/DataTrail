import { getAnalytics } from "firebase/analytics";
import { initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";
import { getStorage } from "firebase/storage";

// A Firebase web API key is an identifier, not a secret. Not a finding.
const app = initializeApp({
  apiKey: "AIzaSyDEMO-DEMO-DEMO-DEMO-DEMO-DEMO-DEM",
  authDomain: "tutornest-demo.firebaseapp.com",
  projectId: "tutornest-demo",
  storageBucket: "tutornest-demo.appspot.com",
});

export const db = getFirestore(app);
export const auth = getAuth(app);
export const storage = getStorage(app);
export const analytics = getAnalytics(app);
