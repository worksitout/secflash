<!-- Filter text: Codebase only (target: code). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: code
title: Codebase only

## scope
- Take the repo and branch as the whole scope; there are no addresses.

## map
- List routes, handlers and input points by file, the checks on each, and the data stores.

## access
- Check every lookup is limited to the signed-in user or tenant, by file and line.

## signin
- Read session, reset and token code by file: expiry, renewal, signing and randomness.

## input
- Trace each input to a query, command, template or fetch by file, without sending anything.

## logic
- Read steps, prices and state changes in the code, and find steps that can be skipped or repeated.

## leaks
- Search the repo and its history for secrets and debug code; served bundles are not seen.
