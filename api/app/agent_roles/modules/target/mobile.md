<!-- Filter text: Mobile app (target: mobile). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: mobile
title: Mobile app

## scope
- Confirm the build in scope is {build_file}; its backend gets an API run of its own.

## map
- List components, deep links and permissions from the build.
- List the backend addresses the build calls and hand them to the person for an API run.
