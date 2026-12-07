export async function loadLogs() {
  return fetch("/v1/audit-logs");
}
