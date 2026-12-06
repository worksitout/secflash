<!-- Filter text: Two user accounts (access: user2), for targets web, api. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: access
values: user2
targets: web, api
title: Two user accounts

## access
- Read the visit's cross-account result: each account's own addresses asked as the other account.

## logic
- Compare what account B got for each address in account A's flow.

## verify
- Confirm an access finding only when a second account got what belongs to the first.
