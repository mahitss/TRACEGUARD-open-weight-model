export async function deleteArchivedCall(archiveDate: string, callSid: string): Promise<Response> {
  return fetch(`https://voice.twilio.com/v1/Archives/${archiveDate}/Calls/${callSid}`, {
    method: "DELETE",
  });
}
