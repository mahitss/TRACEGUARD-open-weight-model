const API_BASE = "https://billing.example.com";

export async function finalizeInvoice(invId: string) {
  const endpoint = `${API_BASE}/v1/invoices/${invId}` + "/finalize";
  const opts = {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Id": "1" },
    body: JSON.stringify({ confirm: true }),
  };
  return fetch(endpoint, opts);
}
