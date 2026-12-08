        "to": recipients,
        "subject": subject,
        "html": html_body,
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post('https://api.resend.com/emails', json=payload, headers=headers) as response:
                if response.status == 200:
                    data = await response.json()
                    current_app.logger.info(f"Email sent via Resend. ID: {data.get('id')}")
                else:
                    text = await response.text()
                    current_app.logger.error(f"Resend API error: {response.status}, {text}")
    except Exception as e:
        current_app.logger.error(f"Failed to send via Resend: {e}", exc_info=True)


async def send_async_email_with_smtp(sender, recipients, subject, text_body, html_body):
    import aiosmtplib
