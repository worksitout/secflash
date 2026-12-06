<!-- Filter text: Sign-in (feature: signin). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: signin
title: Sign-in

## access
- Check signed-in pages and API routes refuse a signed-out request.

## signin
- Check session lifetime, logout and reset links.
- Check lockout and two-factor settings; password tries are for the person to start.

## mobile
- Find where the app keeps the sign-in token on the device.
