const baseUrl = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function startExport() {
  const res = await fetch(`${baseUrl}/v1/exports`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ format: "parquet" })
  });
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await startExport();
