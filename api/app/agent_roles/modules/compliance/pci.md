<!-- Filter text: Card payments (PCI DSS) (compliance: pci). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: compliance
values: pci
title: Card payments (PCI DSS)

## vars
- pci_search target web: the app's own requests during a test-mode payment
- pci_search target api: the API's request and answer schemas
- pci_search target mobile: the build's network and storage code
- pci_search target code: log calls, database schemas and request handlers

## input
- [targets web] List every script on payment pages, with its source and whether a content policy or integrity hash covers it.

## leaks
- [targets web, mobile] Check the card fields come from the payment provider's own frame or kit, so the number never passes the app's page or server.
- Search {pci_search} for anything shaped like a card number, expiry or security code.

## mobile
- Search {pci_search} for anything shaped like a card number, expiry or security code.
- Check card entry uses the payment provider's kit, not the app's own text fields.
