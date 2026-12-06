<!-- Filter text: Cloud account (target: cloud). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: cloud
title: Cloud account

## scope
- Pick the provider account from the cloud list in get_servers.

## map
- List resources, public things, members and tokens from the hosting checks.

## access
- Find members, tokens and service accounts with more access than their job needs.

## signin
- Check members have two-factor and no old tokens are still valid, from the hosting checks.

## leaks
- Report public buckets, public preview deployments and an origin reachable around the CDN.
