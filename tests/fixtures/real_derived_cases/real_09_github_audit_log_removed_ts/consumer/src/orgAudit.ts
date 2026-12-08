export async function fetchOrgAuditLog(octokit: { request: (route: string, opts: object) => Promise<unknown> }, org: string) {
  return octokit.request("GET /orgs/{org}/audit-log", { org });
}
