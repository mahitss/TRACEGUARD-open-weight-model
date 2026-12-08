 * SINCE the last report and reporting a running total. This buffer holds a delta, so `set` would
 * overwrite the period's total with the last five minutes of it.
 */
async function postUsageRecord(cfg: StripeConfig, batch: Pending): Promise<void> {
  const body = new URLSearchParams();
  // Stripe meters in whole units. Rounded UP, so a fraction of a cent is never free — and rounded
  // here rather than at accumulation, so a hundred small calls round once rather than a hundred
  // times, which is the difference between a rounding error and a systematic one.
  body.set("quantity", String(Math.max(1, Math.ceil(batch.quantity * 100))));
  body.set("action", "increment");
  body.set("timestamp", String(Math.floor(Date.now() / 1000)));

  const res = await fetch(
    `${cfg.apiBase ?? "https://api.stripe.com"}/v1/subscription_items/${encodeURIComponent(batch.subscriptionItemId)}/usage_records`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${cfg.secretKey}`,
        "content-type": "application/x-www-form-urlencoded",
        // The batch's own contents, so a retry of the SAME report is the same report and a genuinely
        // larger one is not.
        "idempotency-key": `usage:${batch.workspaceId}:${batch.periodStart}:${batch.quantity.toFixed(6)}`,
      },
      body: body.toString(),
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!res.ok) {
    // The status and not the body — Stripe echoes parameters back, and this string reaches a log.
    throw new Error(`Stripe answered ${res.status} ${res.statusText} reporting usage`);
  }
}
