<!-- Filter text: Health data (HIPAA) (compliance: hipaa). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: compliance
values: hipaa
title: Health data (HIPAA)

## vars
- hd_how target web: from the requests the pages send
- hd_how target api: from error bodies and the logging code
- hd_how target mobile: from the kits' settings in the build
- hd_how target code: from every log, analytics and error-tracker call

## access
- Check each health record opens only for the account it belongs to and the roles the person names.
- [code] Check every read or change of a health record writes an audit entry.

## signin
- Check signed-in sessions end after a set idle time.

## leaks
- [targets web] Check pages that name a condition, appointment or medicine load no ad pixel, analytics or session replay.
- Check health fields do not go into logs, error reports or analytics, {hd_how}.

## mobile
- List the health, analytics and ad kits in the build and what each is sent.
