<!-- Filter text: File uploads (feature: uploads). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: uploads
title: File uploads

## access
- Check one user cannot read or overwrite another user's files (signed links, bucket rules).

## input
- Check the server limits upload type, size, file name and path.
- Check files are served back with a safe content type.

## leaks
- Check uploaded files cannot be read signed out or listed.
