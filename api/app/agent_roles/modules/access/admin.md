<!-- Filter text: Admin account (access: admin), for targets web, api. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: access
values: admin
targets: web, api
title: Admin account

## map
- Ask the person which test account slot is the admin, and note it.

## plan
- Plan one item per admin-only page or route the map lists.

## access
- Compare what the user slot got on admin-only pages and routes with what the admin slot got.
