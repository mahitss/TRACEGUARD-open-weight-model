const baseUrl = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function listProjects() {
  const res = await fetch(`${baseUrl}/v1/projects?workspace_id=ws_1`);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}
await listProjects();
