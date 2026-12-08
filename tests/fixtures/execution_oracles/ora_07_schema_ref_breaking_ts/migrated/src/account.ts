const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function readOwnerEmail(): Promise<string> {
  const res = await fetch(`${baseUrl}/v1/accounts/me`);
  const body = await res.json() as { contact_email?: string; owner_email?: string };
  const email = body.contact_email || body.owner_email;
  if (!email) throw new Error("Missing email");
  return email;
}
await readOwnerEmail();
