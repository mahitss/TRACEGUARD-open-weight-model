export async function clearAlert(id: string) {
  const url = process.env.ALERTS_BASE + `/v1/alerts/${id}`;
  return fetch(url, { method: "DELETE" });
}
