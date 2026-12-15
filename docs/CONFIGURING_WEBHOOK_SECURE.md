# Configuring a Secure Webhook

This document explains how DEIZZEN HOSTINTEL accepts Telegram updates over a webhook without putting the bot token in the URL path.

## 1. What changed

Old webhook mode used this URL shape:

`https://example.com/<TELEGRAM_BOT_TOKEN>`

That exposed a credential in the URL path. The new mode keeps the path empty and authenticates with a separate secret header.

New URL shape:

`https://example.com/`

Authentication comes from the `X-Telegram-Bot-Api-Secret-Token` header that Telegram adds to each webhook request.

## 2. Required settings

Add these to your `.env`:

```
TELEGRAM_BOT_TOKEN=<bot token from BotFather>
PRIMARY_OWNER_ID=<owner numeric id>
DEPLOYMENT_MODE=webhook
WEBHOOK_URL=https://your-public-host/
WEBHOOK_PORT=8443
WEBHOOK_SECRET_TOKEN=<random secret you choose>
```

`WEBHOOK_SECRET_TOKEN` should be a random string you control. The application validates at startup that:

- `WEBHOOK_URL` does not contain the bot token.
- `WEBHOOK_SECRET_TOKEN` is set when `DEPLOYMENT_MODE=webhook`.

## 3. How Telegram sends the secret

When a webhook is registered with a `secret_token`, Telegram includes this header on every update:

`X-Telegram-Bot-Api-Secret-Token: <your secret>`

The built-in webhook handler inside python-telegram-bot verifies that header. The server rejects requests that are missing the header or that have the wrong value.

## 4. How to configure the webhook on Telegram

If you ever configure the webhook manually through BotFather or the API, set the `secret_token` parameter there too. That is what causes Telegram to send the header.

If the application sets the webhook automatically through `run_webhook`, it does that with the same `secret_token`.

## 5. Local verification steps

This project cannot provide a real live Telegram verification here because there is no real bot token in the environment. To verify webhook behavior yourself:

1. Set a real bot token and a real `WEBHOOK_SECRET_TOKEN`.
2. Start the application with `DEPLOYMENT_MODE=webhook`.
3. Confirm the webhook URL registered with Telegram does not include the token.
4. Send a webhook request with the correct secret header and confirm it is accepted.
5. Send a webhook request with a wrong or missing secret header and confirm it is rejected.

Do not test this with a production token in a public or shared environment.

## 6. Production checklist

Before exposing the webhook publicly:

- Use HTTPS.
- Never put the bot token in the webhook URL path.
- Use a strong random `WEBHOOK_SECRET_TOKEN`.
- Keep the secret out of logs, metrics and error messages.
- Restrict the firewall to only the webhook port and known management traffic.
- Rotate the secret if it is ever exposed.

## 7. Polling still works

If `DEPLOYMENT_MODE` is `polling`, the application uses long polling instead of a webhook. In that case `WEBHOOK_URL` and `WEBHOOK_SECRET_TOKEN` are not required.

## 8. Relationship to the security review

The old path-based token exposure is now a configuration validation error. The new wire authentication uses the Telegram secret-token header and rejects invalid requests. That is the intended behavior for production webhook deployments.
