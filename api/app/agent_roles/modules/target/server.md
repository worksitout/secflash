<!-- Filter text: Server (target: server). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: server
title: Server

## scope
- Pick the server from get_servers and ask which services must not be touched.

## map
- List ports, services, versions and protections from the newest server audit.

## signin
- Read SSH password login and root login from the audit; trying default service logins is the person's job.

## leaks
- Report open ports, service banners with versions, and packages with advisories, from the audit.
