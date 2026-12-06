<!-- Filter text: Stripe (stack: stripe). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: stripe
title: Stripe

## logic
- Check the webhook signature is verified over the raw body.
- Check each event is handled once, whatever order events arrive in.

## leaks
- Check secret keys (sk_, rk_) appear only on the server.

## verify
- Treat pk_ keys as public by design.
