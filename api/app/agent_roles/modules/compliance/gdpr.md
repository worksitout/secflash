<!-- Filter text: EU privacy (GDPR) (compliance: gdpr). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: compliance
values: gdpr
title: EU privacy (GDPR)

## vars
- pd_how target web: reading the tracker and error-report requests the pages send
- pd_how target api: reading error bodies and the logging code
- pd_how target mobile: reading the analytics and crash kits' settings in the build
- pd_how target code: reading every log, analytics and error-tracker call
- del_how target web: from a deletion the person runs on a test account
- del_how target api: from a deletion the person runs on a test account
- del_how target code: by reading the delete handler against every table that holds the user's data

## logic
- Check account deletion removes the account's records, files and public profile everywhere, {del_how}.
- Check the data export holds the requesting user's data and nobody else's.
- Check marketing boxes start unticked and the server treats a missing answer as no.

## leaks
- Check emails, names, IPs and user ids do not go into logs, error reports or analytics, by {pd_how}.
- [targets web] Check no tracker cookie or request fires before the visitor answers the consent banner, or after "reject".
- Check personal data and tokens stay out of page and API addresses.
- [code] Check uploads, logs and exports are deleted on a schedule: lifecycle rules, log rotation or a cleanup job.

## mobile
- Check no analytics or ad kit starts before the person agrees, from the build's start-up code and manifest.
