<!-- Filter text: Targets proved from records (shared) (target: mobile, server, code, cloud). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: mobile, server, code, cloud
title: Targets proved from records (shared)

## vars
- methods target mobile: (a) existing evidence and (c) the code
- methods target server: (a) existing evidence and (b) look-only checks
- methods target code: (c) the code
- methods target cloud: (a) the hosting check findings
- plan_rule target mobile: Put every item that needs the app running on a phone under not tested
- plan_rule target server: Mark every item that signs in to a service as the person's
- plan_rule target code: Name the files for every item
- proof target mobile: a file and line in the build
- proof target server: the server audit
- proof target code: all six proof items, each shown by file and line
- proof target cloud: the hosting check finding
- recheck target mobile: Do not re-check against a running app
- recheck target server: Re-check once with run_server_audit
- recheck target code: Do not re-check against a running app; there is none
- recheck target cloud: Re-check once by asking the person for a fresh hosting check

## plan
- Use only methods {methods}.
- {plan_rule}.

## verify
- Accept as proof only {proof}.
- {recheck}.
