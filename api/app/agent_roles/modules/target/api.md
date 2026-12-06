<!-- Filter text: API only (target: api). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: api
title: API only

## scope
- Confirm the base URL {base_url} and ask for the address of the API description.

## map
- List every operation in the API description, and mark routes seen elsewhere as undocumented.

## plan
- Plan one item per operation; the logged-in step becomes api_test against the description, started by the person.

## access
- Call each operation signed out, as account A and as account B, using the visit's or api_test's results.

## signin
- Check token lifetime, audience and revocation, and where the API takes the caller's identity from.

## input
- Leave out page checks (DOM, framing, CSP); check content types, parsers and documented parameters instead.

## logic
- Find which calls create what other calls need, and what happens when a call comes out of order or twice.

## leaks
- Look for fields the caller should not get, open introspection and detailed error bodies.
