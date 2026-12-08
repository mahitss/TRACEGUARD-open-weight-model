const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function getLedgerBalance(ledger_id: string): Promise<number> {
  const res = await fetch(`${baseUrl}/v1/ledgers/${ledger_id}`);
  const payload = await res.json() as { amount_cents: string | number };
  const parsed = Number(payload.amount_cents);
  if (Number.isNaN(parsed)) throw new TypeError("Invalid amount_cents");
  return parsed;
}
await getLedgerBalance("lg_1");
