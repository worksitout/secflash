<!-- Filter text: Server login (access: serverlogin), for targets server. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: access
values: serverlogin
targets: server
title: Server login

## map
- Read the inside audit: packages, users, services and settings.

## signin
- From the inside audit, list users with a login shell, sudo rights or SSH keys.

## leaks
- From the inside audit, list readable files that hold secrets and services that listen on every address.
