<!-- Filter text: Cloudflare (stack: cloudflare). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: cloudflare
title: Cloudflare

## input
- Check cache rules cannot store one user's page for the next; proving it is attack-style.

## leaks
- Check the origin server cannot be reached around Cloudflare.

## verify
- Treat a Cloudflare block page as Cloudflare's answer, not the app's.
