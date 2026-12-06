<!-- Filter text: Attack-style (started by the person) (push: attack), for targets web, api. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: push
values: attack
targets: web, api
title: Attack-style (started by the person)

## plan
- Mark items that need an attack-style check as "person" and name the check (zap_full, api_test, load_test).

## access
- For a "person" item, ask the person to start it in the dashboard, or call run_attack_check if it is in your tool list and they asked for it in this conversation.

## signin
- For a "person" item, ask the person to start it in the dashboard, or call run_attack_check if it is in your tool list and they asked for it in this conversation.

## input
- For a "person" item, ask the person to start it in the dashboard, or call run_attack_check if it is in your tool list and they asked for it in this conversation.

## logic
- For a "person" item, ask the person to start it in the dashboard, or call run_attack_check if it is in your tool list and they asked for it in this conversation.

## verify
- Ask the person to press re-check in the dashboard for issues from attack-style checks.
