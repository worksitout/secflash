<!-- Filter text: Safe tests with a harmless marker (push: marker), for targets web, api. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: push
values: marker
targets: web, api
title: Safe tests with a harmless marker

## plan
- Mark items a direct request can settle as "direct", with the number of requests each needs.
- Give sign-in, reset and sign-up addresses no direct requests.

## access
- Send direct requests as GET or HEAD, signed out, at most one a second, within the count, with {marker} as the only test value.
- Record each one's method, address, status and the first 200 characters of the answer.

## input
- Send direct requests as GET or HEAD, signed out, at most one a second, within the count, with {marker} as the only test value.
- Record each one's method, address, status and the first 200 characters of the answer.

## logic
- Send direct requests as GET or HEAD, signed out, at most one a second, within the count, with {marker} as the only test value.
- Record each one's method, address, status and the first 200 characters of the answer.

## leaks
- Send direct requests as GET or HEAD, signed out, at most one a second, within the count, with {marker} as the only test value.
- Record each one's method, address, status and the first 200 characters of the answer.

## verify
- Repeat one recorded direct request once, exactly as it was first sent, to re-check it.
