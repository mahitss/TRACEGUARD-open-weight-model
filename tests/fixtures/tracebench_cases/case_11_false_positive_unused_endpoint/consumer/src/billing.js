export async function fetchInvoices() {
  return fetch("/v1/invoices");
}
