export async function readTier(id) {
  const res = await fetch(`/v1/accounts/${id}`);
  const payload = await res.json();
  const { customer: { tier } } = payload;
  return tier.toUpperCase();
}
