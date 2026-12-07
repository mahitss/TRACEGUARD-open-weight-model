export async function fetchOrders() {
  const res = await fetch("https://api.example.com/v1/orders");
  return res.json();
}
