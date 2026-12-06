<!-- Filter text: Children's data (COPPA / age-appropriate design) (compliance: coppa). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: compliance
values: coppa
title: Children's data (COPPA / age-appropriate design)

## logic
- Check sign-up asks for age before anything else, and under-age sign-ups wait for a parent.
- Check new child accounts start private: profile hidden, location off, messages from strangers off.

## leaks
- [targets web] Check pages for children load no ad pixel, analytics with ad ids, or session replay.
- List each outside host a child's profile data is sent to, and the kind of data.

## mobile
- List the ad, analytics and location kits in the build and the permissions they ask for.
- Check no ad or analytics host is contacted before the parent consent step, from the start-up code.
