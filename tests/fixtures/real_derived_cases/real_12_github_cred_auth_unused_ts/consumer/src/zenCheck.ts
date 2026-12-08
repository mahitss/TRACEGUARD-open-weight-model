export async function fetchZen(octokit: { request: (route: string) => Promise<unknown> }) {
  return octokit.request("GET /zen");
}
