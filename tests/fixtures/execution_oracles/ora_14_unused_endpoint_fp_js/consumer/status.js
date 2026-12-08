const baseUrl = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function checkStatus() {
  const res = await fetch(`${baseUrl}/v1/status`);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await checkStatus();
