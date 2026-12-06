<!-- Filter text: VPS with Docker (stack: docker). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: docker
title: VPS with Docker

## leaks
- Check the Docker socket is not reachable and only intended ports are published.
- Check compose files carry no secrets.

## verify
- Treat headers the reverse proxy sets as the proxy's, not the app's.
