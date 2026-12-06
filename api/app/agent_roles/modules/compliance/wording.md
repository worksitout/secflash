<!-- Filter text: Every compliance pick (shared) (compliance: gdpr, pci, hipaa, coppa). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: compliance
values: gdpr, pci, hipaa, coppa
title: Every compliance pick (shared)

## vars
- rule value gdpr: GDPR
- rule value pci: PCI DSS
- rule value hipaa: HIPAA
- rule value coppa: COPPA and age-appropriate design rules

## verify
- Confirm a {rule} finding only by the code, setting or answer that conflicts with the rule.

## report
- Under {rule}, list each conflicting code path, setting or answer; never write that the app is or is not compliant.
