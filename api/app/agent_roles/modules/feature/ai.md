<!-- Filter text: AI features (feature: ai). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: ai
title: AI features

## access
- Check the assistant's tools and document search act with the asking user's rights.

## input
- Check text saved by one user cannot steer the assistant for another user.
- Check assistant replies are shown escaped.

## logic
- Check AI endpoints have a spending limit per user.

## leaks
- Check the model key is not in the browser and the standing instructions hold no secrets.
- Check the AI endpoint does not answer anyone who is not a user of the app.
