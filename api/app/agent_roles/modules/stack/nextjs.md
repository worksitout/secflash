<!-- Filter text: Next.js (stack: nextjs). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: nextjs
title: Next.js

## access
- Check routes are not guarded only by middleware.
- Check each server action and route handler checks the caller itself.

## input
- Check the image helper and rewrites cannot fetch any address.

## leaks
- Check no secret sits in a NEXT_PUBLIC_ variable.
- Check page data does not carry whole records the page does not show.
- Check a self-hosted Next.js version against CVE-2025-29927.

## verify
- Treat NEXT_PUBLIC_ values as public by design unless they are secrets.
