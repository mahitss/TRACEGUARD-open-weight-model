declare const twilio: { chat: { v2: { services: { list: (opts: { pageSize: number }) => Promise<unknown> } } } };
export async function listChatServices() {
  return twilio.chat.v2.services.list({ pageSize: 100 });
}
