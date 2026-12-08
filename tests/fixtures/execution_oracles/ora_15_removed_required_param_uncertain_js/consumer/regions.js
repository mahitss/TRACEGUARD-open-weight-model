const baseUrl = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function fetchRegions() {
  const res = await fetch(`${baseUrl}/v1/regions?region_hint=us-east`);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await fetchRegions();
