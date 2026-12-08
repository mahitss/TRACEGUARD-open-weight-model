const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function sendAlert(): Promise<unknown> {
  const res = await fetch(`${baseUrl}/v1/alerts`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel: "webhook" })
  });
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await sendAlert();
