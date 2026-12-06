<!-- Filter text: Sends email (feature: email). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: email
title: Sends email

## signin
- Check reset and magic-link emails cannot be pointed at another site.

## input
- Check user text in emails is escaped.

## logic
- Check site forms cannot send mail to strangers.
