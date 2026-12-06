<!-- Filter text: Firebase (stack: firebase). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: firebase
title: Firebase

## vars
- rules_how target web: from the hosting checks for the project the site's config names
- rules_how target api: from the hosting checks for the project the API uses
- rules_how target mobile: for the project the build's config names
- rules_how target code: in firestore.rules, database.rules.json and storage.rules

## access
- Check database and storage rules are not open to everyone or to any signed-in user, {rules_how}.

## signin
- Check, from the code, the config or SecFlash's records and never by signing up, whether accounts can be made straight against Firebase when the app offers no sign-up.

## mobile
- Check database and storage rules are not open to everyone or to any signed-in user, {rules_how}.

## verify
- Treat the web config (apiKey, projectId) as public by design.
