<!-- Filter text: Planner: which specialists run (shared) (chain: none). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: chain
values: none
title: Planner: which specialists run (shared)

## plan
- Turn on only the specialists these picks give work: {picked}.
- List every other specialist as skipped, with why.
