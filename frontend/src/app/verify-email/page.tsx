import { EmailLink } from "@/components/auth/EmailLink";

export const metadata = { title: "Verify email | QuantumPatch" };

export default function Page() {
  return <EmailLink purpose="verify" />;
}
