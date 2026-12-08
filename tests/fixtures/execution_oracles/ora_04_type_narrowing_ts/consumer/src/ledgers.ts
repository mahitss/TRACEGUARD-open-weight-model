const baseUrl: string = process.env.TRACEGUARD_ORACLE_BASE_URL || "https://api.example.com";
export async function getLedgerBalance(ledger_id: string): Promise<number> {
  const res = await fetch(`${baseUrl}/v1/ledgers/${ledger_id}`);
  const payload = await res.json() as { amount_cents: number };
  if (typeof payload.amount_cents !== "number") throw new TypeError("Expected numeric amount_cents");
  return payload.amount_cents;
}
await getLedgerBalance("lg_1");
