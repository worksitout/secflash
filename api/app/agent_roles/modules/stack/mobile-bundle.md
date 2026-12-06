<!-- Filter text: Mobile bundles (shared) (stack: expo, flutter). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: expo, flutter
title: Mobile bundles (shared)

## vars
- bundle value expo: the JavaScript bundle
- bundle value flutter: the compiled Dart bundle

## mobile
- List what {bundle} carries: addresses, keys and feature switches.
- Check what {bundle} writes to device storage.
- [values expo] Check over-the-air updates are signed.
- [values expo] List the EXPO_PUBLIC_ values.

## verify
- [values expo] Treat EXPO_PUBLIC_ values as public by design unless they are secrets.
