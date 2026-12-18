import { AuthPage } from "@/components/auth/AuthPage";

export const metadata = { title: "Create an account | QuantumPatch" };

export default function Page() {
  return <AuthPage entry="/signup" />;
}
