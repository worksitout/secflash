<!-- Filter text: Preview hosting (shared) (stack: vercel, netlify). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: vercel, netlify
title: Preview hosting (shared)

## vars
- provider value vercel: Vercel
- provider value netlify: Netlify
- previews value vercel: preview and old deployments
- previews value netlify: deploy previews and branch deploys

## logic
- [values vercel] Check cron routes check their secret.

## leaks
- Check {provider} {previews} are not public with live data.
- [values netlify] Check functions check the caller is signed in.
