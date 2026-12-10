const API_HOST = "https://billing.example.com";

export async function startSub(customerId: string) {
  return fetch(`${API_HOST}/v1/subscriptions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ customer_id: customerId }),
  });
}
