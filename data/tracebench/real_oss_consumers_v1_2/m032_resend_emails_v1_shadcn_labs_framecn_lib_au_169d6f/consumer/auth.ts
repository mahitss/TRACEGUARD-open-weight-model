    return "Sign-in is not configured: add RESEND_API_KEY and EMAIL_FROM, or configure a Google OAuth client.";
  }
  if (process.env.RESEND_API_KEY && !process.env.EMAIL_FROM) {
    return "Email sign-in is not configured: set EMAIL_FROM to a verified Resend sender.";
  }
  return null;
};

const sendSignInCode = async (email: string, otp: string) => {
  if (!isEmailSignInEnabled()) {
    throw new Error("Email sign-in is not configured");
  }
  const response = await fetch("https://api.resend.com/emails", {
    body: JSON.stringify({
      from: process.env.EMAIL_FROM,
      html: `<div style="background:#f5f4ef;padding:32px;font-family:Arial,sans-serif;color:#18181b"><div style="border:1px solid #18181b;padding:32px;max-width:460px;margin:auto"><p>SHADCN LABS / FRAMECN</p><h1>Your sign-in code</h1><p style="background:#f06292;padding:20px;font-size:36px;letter-spacing:8px">${otp}</p><p>This code expires in 10 minutes. If you did not request it, you can safely ignore this email.</p></div></div>`,
      subject: `${otp} is your framecn sign-in code`,
      text: `Your framecn sign-in code is ${otp}. It expires in 10 minutes. If you did not request this code, ignore this email.\n\nframecn by Shadcn Labs`,
      to: [email],
    }),
    headers: {
      Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
      "Content-Type": "application/json",
    },
    method: "POST",
  });
  if (!response.ok) {
    throw new Error(
      "The email provider could not deliver your code. Check the configured sender and try again."
    );
  }
};

const createAuth = () =>
  betterAuth({
    advanced: {
      // Vercel sets x-forwarded-for to the client IP; rate limits key on it.
      ipAddress: { ipAddressHeaders: ["x-forwarded-for"] },
