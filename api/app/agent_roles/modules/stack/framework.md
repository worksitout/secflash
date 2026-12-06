<!-- Filter text: Server frameworks (shared) (stack: rails, django, laravel, express, spring, dotnet). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: rails, django, laravel, express, spring, dotnet
title: Server frameworks (shared)

## vars
- authz value rails: parameter permits name each field, with no blanket permit
- authz value django: Django REST Framework's default permission is not AllowAny
- authz value laravel: a policy or gate covers each controller action
- authz value express: a guard covers each route or controller, not only the router
- authz value spring: method security covers each controller
- session value express: proxy trust names the real proxy and session cookies are Secure and HttpOnly
- session value dotnet: cookie and antiforgery settings are on
- debug value django: DEBUG
- debug value laravel: APP_DEBUG
- debug value dotnet: the developer exception page and detailed errors
- secrets value rails: config/master.key and the credentials files
- secrets value laravel: the APP_KEY value
- secrets value dotnet: appsettings files
- panels value rails: mounted dashboards (Sidekiq, admin engines)
- panels value django: the Django admin
- panels value laravel: Telescope, Horizon and Ignition
- panels value spring: management endpoints other than /health and /info
- deploy value django: manage.py check --deploy

## access
- Check {authz}.

## signin
- Check {session}.

## leaks
- Check {debug} is off on the live app.
- Check {secrets} are not in the repo or served by the app.
- Check {panels} do not answer signed out.
- Check each item of {deploy} holds on the live site.
