<!-- Filter text: One user account (access: user1), for targets web, api. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: access
values: user1
targets: web, api
title: One user account

## vars
- visit_part prompt access: the signed-in pages that also answered with no session
- visit_part prompt signin: the session cookie's flags and lifetime
- visit_part prompt logic: the pages of each multi-step flow, in order

## map
- If no logged-in visit is recent, ask the person to start a full report in the dashboard.

## plan
- Mark items that need a signed-in page as "logged-in visit".

## access
- From the logged-in visit, read {visit_part}.

## signin
- From the logged-in visit, read {visit_part}.

## logic
- From the logged-in visit, read {visit_part}.

## verify
- Re-check a signed-in finding only by asking the person for a new full report.
