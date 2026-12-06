<!-- Filter text: WordPress (stack: wordpress). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: wordpress
title: WordPress

## signin
- Check the xmlrpc login endpoint and the user listing are closed; login tries are for the person to start.

## leaks
- List plugin and theme versions and check them against advisories.
- Check debug.log and copies of wp-config are not served.
