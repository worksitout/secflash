<!-- Filter text: Teams / multiple customers (feature: teams). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: teams
title: Teams / multiple customers

## access
- Check one customer cannot see another's records, files or search results.
- Check the tenant comes from the session, never from a value the browser sends.

## signin
- Check a session from one tenant is refused on another tenant's subdomain.

## logic
- Check who may invite whom to which role, and that the server checks role changes.
