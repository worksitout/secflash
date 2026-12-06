<!-- Filter text: Webhooks (feature: webhooks). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: webhooks
title: Webhooks

## logic
- Check every inbound webhook verifies its sender over the raw body.
- Check a replayed webhook is refused.

## leaks
- Check webhook and automation trigger addresses are not shipped in the website.
