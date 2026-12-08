export async function listBrandVettings(brandSid) {
  const res = await fetch(
    `https://messaging.twilio.com/v1/a2p/BrandRegistrations/${brandSid}/Vettings?PageSize=50`
  );
  return res.json();
}
