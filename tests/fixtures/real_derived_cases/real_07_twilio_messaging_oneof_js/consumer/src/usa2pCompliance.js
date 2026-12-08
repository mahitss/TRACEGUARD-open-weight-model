import axios from "axios";

export async function listUsa2p(messagingServiceSid) {
  const res = await axios.get(
    `https://messaging.twilio.com/v1/Services/${messagingServiceSid}/Compliance/Usa2p`
  );
  return res.data;
}
