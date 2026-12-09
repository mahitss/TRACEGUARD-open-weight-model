export async function readDiscount(): Promise<string> {
  const res = await fetch("/v1/quotes");
  const payload = await res.json();
  return payload?.discount_code ?? "NONE";
}
