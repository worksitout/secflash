<!-- Filter text: Admin panel (feature: adminpanel). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: adminpanel
title: Admin panel

## access
- Check a normal account cannot reach admin pages or their API.

## signin
- Check admin sign-in requires two-factor.

## leaks
- Check admin and developer dashboards do not answer signed out.
