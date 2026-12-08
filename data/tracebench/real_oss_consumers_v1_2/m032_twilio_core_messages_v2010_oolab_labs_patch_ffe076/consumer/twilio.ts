    if (!E164_RE.test(from)) {
      throw new Error(
        `Invalid 'from' phone number: must be E.164 format, got: ${from}`,
      );
    }
    const formBody = new URLSearchParams();
    formBody.set("To", params.to);
    formBody.set("From", from);
    formBody.set("Body", params.body);

    const result = await this.apiCall(
      async () => {
        const res = await fetch(
          `${BASE_URL}/2010-04-01/Accounts/${tokens.accountSid}/Messages.json`,
          {
            method: "POST",
            headers: {
              ...this.buildHeaders(),
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: formBody.toString(),
          },
        );
        if (!res.ok) throw res;
        return res.json() as Promise<TwilioMessage>;
      },
      { nonIdempotent: true },
    );
    if ("error" in result) throw new Error(result.error.message);
    return result.data as TwilioMessage;
  }

  async listMessages(
    params: {
      to?: string;
      from?: string;
      dateSent?: string;
      limit?: number;
    } = {},
  ): Promise<TwilioMessageListResult> {
    const tokens = this.tokens ?? loadTokens();
    if (!tokens) throw new Error("Twilio not connected");
    this.tokens = tokens;
    const qs = new URLSearchParams();
    qs.set("PageSize", String(params.limit ?? 20));
    if (params.to) qs.set("To", params.to);
    if (params.from) qs.set("From", params.from);
    if (params.dateSent) qs.set("DateSent", params.dateSent);

    const result = await this.apiCall(async () => {
      const res = await fetch(
        `${BASE_URL}/2010-04-01/Accounts/${tokens.accountSid}/Messages.json?${qs}`,
        { headers: this.buildHeaders() },
      );
      if (!res.ok) throw res;
      return res.json() as Promise<TwilioMessageListResult>;
    });
    if ("error" in result) throw new Error(result.error.message);
    return result.data as TwilioMessageListResult;
  }

  async getMessage(messageSid: string): Promise<TwilioMessage> {
    const tokens = this.tokens ?? loadTokens();
    if (!tokens) throw new Error("Twilio not connected");
    this.tokens = tokens;
    const result = await this.apiCall(async () => {
