const PARTNERS = new Map([
  ["north", "https://north.example/orders"],
  ["south", "https://south.example/orders"],
]);

export const partnerNames = [...PARTNERS.keys()] as [string, ...string[]];

export async function tellPartner(name: string, orderId: string) {
  const address = PARTNERS.get(name);
  if (!address) return;
  await fetch(address, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ orderId }),
    redirect: "error",
    signal: AbortSignal.timeout(3000),
  });
}
