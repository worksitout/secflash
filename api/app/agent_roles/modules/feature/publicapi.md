<!-- Filter text: Public API (feature: publicapi). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: publicapi
title: Public API

## access
- Call each operation signed out, as account A and as account B.

## input
- Check documented parameters and content types; GraphQL depth and batching tests are attack-style.

## logic
- Check rate limits per key and per user.

## leaks
- Check no answer carries fields the caller should not get.
- Check the API docs and introspection are closed when the API is private.
