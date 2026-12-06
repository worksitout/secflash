<!-- Filter text: Supabase (stack: supabase), for targets web, api, mobile, code. Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: stack
values: supabase
targets: web, api, mobile, code
title: Supabase

## vars
- rls_how target web: by reading SecFlash's readable-tables result for {supabase_url} (table names and row counts only); the agent sends no request with the key itself
- rls_how target api: by reading SecFlash's readable-tables result for {supabase_url} (table names and row counts only); the agent sends no request with the key itself
- rls_how target code: by reading the migrations and policies
- rule_how target web: by reading the logged-in visit's cross-account result for the data API at {supabase_url}; the agent never signs in itself
- rule_how target api: by reading the logged-in visit's cross-account result for the data API at {supabase_url}; the agent never signs in itself
- rule_how target code: by reading each policy by file and line
- key_place target web: the JavaScript the site serves
- key_place target api: any answer or document the API serves
- key_place target mobile: the build's bundle or resources
- key_place target code: browser code, the repo or its history

## access
- Check every table has row rules, {rls_how}.
- Check each row rule ties rows to the signed-in user, {rule_how}.
- Check storage buckets are private unless meant to be public, and read their file rules.

## signin
- Check roles and paid flags are not kept in user-editable metadata.

## leaks
- Check the service role key is not in {key_place}.
- Check views and database functions do not skip the row rules.

## mobile
- Check the service role key is not in {key_place}.

## verify
- Treat the anon key and the project URL as public by design.
