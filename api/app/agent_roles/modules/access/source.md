<!-- Filter text: Source code (access: source), for targets web, api, mobile, server, cloud. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: access
values: source
targets: web, api, mobile, server, cloud
title: Source code

## vars
- code_purpose prompt access: the ownership or role check on each route
- code_purpose prompt signin: session, reset and token handling
- code_purpose prompt input: where each input lands
- code_purpose prompt logic: the order and checks of each flow's steps
- code_purpose prompt leaks: secrets, debug switches and what errors print
- code_purpose prompt mobile: what the source stores, logs and trusts

## map
- Read the code's routes, handlers and checks, and tie each entry point to a file and line.
- Mark anything you inferred rather than read as inferred.

## plan
- Add method (c), the code, to each item a file can prove or disprove.

## access
- Read the code for {code_purpose}, by file and line.

## signin
- Read the code for {code_purpose}, by file and line.

## input
- Read the code for {code_purpose}, by file and line.

## logic
- Read the code for {code_purpose}, by file and line.

## leaks
- Read the code for {code_purpose}, by file and line.

## mobile
- Read the code for {code_purpose}, by file and line.

## verify
- Walk the six-item proof list against the code for each candidate.
- Mark a candidate unconfirmed if any proof item is unknown.
