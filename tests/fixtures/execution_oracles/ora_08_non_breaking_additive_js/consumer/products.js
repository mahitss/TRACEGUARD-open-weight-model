const baseUrl = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function fetchProducts() {
  const res = await fetch(`${baseUrl}/v1/products`);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  const data = await res.json();
  if (!Array.isArray(data.items)) throw new Error("Missing items");
  return data.items;
}
await fetchProducts();
