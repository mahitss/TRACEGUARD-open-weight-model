const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function exchangeToken(): Promise<unknown> {
  const res = await fetch(`${baseUrl}/v1/tokens/exchange`, { method: "POST" });
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await exchangeToken();
