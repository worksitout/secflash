<!-- Filter text: Payments (feature: payments). Lines go under the prompts named
     by the ## headings; [targets ...], [values ...] and [code] limit a line; {name} is a placeholder.
     Uses: nothing. Used by: app.agent_roles.compose. -->
group: feature
values: payments
title: Payments

## access
- Check invoices, orders and billing pages open only for their own customer.

## logic
- Check the server sets the price, not the browser.
- Check the thank-you page unlocks nothing by itself.
- Check coupons and trials work once per customer.

## leaks
- Check card numbers never reach the app's own pages, server or logs.
- List the scripts that load on payment pages.

## mobile
- Check the server confirms in-app purchases with the store.
