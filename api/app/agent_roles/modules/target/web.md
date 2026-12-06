<!-- Filter text: Website or web app (target: web). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: target
values: web
title: Website or web app

## scope
- Take the addresses in scope from get_app.
- Ask the person for the key pages under {base_url} and whether previews are in scope.

## map
- List pages, forms and the API calls the pages make, from the crawl and the surface map.
- Add what the logged-in visit saw, if it ran after the last deploy.
