  private readonly apiUrl: string

  constructor(private readonly cfg: TwilioConfig) {
    if (!cfg.accountSid) throw new Error('Twilio: account_sid is required')
    if (!cfg.authToken) throw new Error('Twilio: auth_token is required')
    this.fetch = cfg.fetch ?? globalThis.fetch
    this.apiUrl = (cfg.apiUrl || DEFAULT_TWILIO_API_URL).replace(/\/+$/, '')
  }

  async send(msg: SmsMessage): Promise<string | void> {
    const form = new URLSearchParams({ To: e164(msg.to), Body: msg.body })
    if (this.cfg.messageServiceSid) form.set('MessagingServiceSid', this.cfg.messageServiceSid)
    const res = await this.fetch(`${this.apiUrl}/2010-04-01/Accounts/${encodeURIComponent(this.cfg.accountSid)}/Messages.json`, {
      method: 'POST',
      headers: {
        authorization: `Basic ${btoa(`${this.cfg.accountSid}:${this.cfg.authToken}`)}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    })
    // Twilio answers 201 for an accepted message; the body carries the sid and
    // status, or `code` + `message` for a refusal.
    let body: { sid?: string; code?: number; message?: string } = {}
    try {
      body = (await res.json()) as typeof body
    } catch {
      /* non-JSON error body */
    }
    if (!res.ok) {
      // The reason without the message body, which carries the OTP.
      const detail = body.message ? ` ${body.message}` : ''
      const code = body.code ? ` (${body.code})` : ''
