const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function readOwnerEmail(): Promise<string> {
  const res = await fetch(`${baseUrl}/v1/accounts/me`);
  const body = await res.json() as { owner_email?: string };
  if (!body.owner_email) throw new Error("Missing owner_email");
  return body.owner_email;
}
await readOwnerEmail();
