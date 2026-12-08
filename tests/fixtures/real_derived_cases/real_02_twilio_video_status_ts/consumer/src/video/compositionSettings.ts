export async function updateCompositionSettings(friendlyName: string): Promise<number> {
  const res = await fetch("https://video.twilio.com/v1/CompositionSettings/Default", {
    method: "POST",
    body: JSON.stringify({ FriendlyName: friendlyName }),
  });
  return res.status;
}
