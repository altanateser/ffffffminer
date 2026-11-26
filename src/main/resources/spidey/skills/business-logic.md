---
id: business-logic
name: Business Logic and Value Tampering
version: 1
owasp: ["WSTG-BUSL-01", "API6:2023"]
match:
  all:
    - endpoint.state_changing: true
  any:
    - request.param_matches: '(?i)^(price|amount|total|subtotal|cost|fee|qty|quantity|count|currency|discount|coupon|voucher|promo|credit|credits|points|balance|rate|percent|percentage|shipping|tax|weight|duration|days|months|seats|licenses|step|stage|status)$'
    - request.json_path_matches: '(?i)(^|\.)(price|unitPrice|unit_price|amount|total|subtotal|cost|fee|qty|quantity|currency|discount|coupon|voucher|promoCode|promo_code|credits|balance|points|rate|shipping|tax|seats|step|stage|status)$'
    - request.path_matches: '(?i)/(checkout|cart|order|orders|payment|payments|purchase|subscribe|subscription|transfer|withdraw|redeem|refund|coupon|voucher|topup|top-up|invoice|billing)(/|$)'
references:
  - https://portswigger.net/web-security/logic-flaws
checklist:
  - id: negative-and-zero
    title: Negative or zero values accepted
    rationale: A negative quantity on a refundable line item is the oldest e-commerce bug
      there is, and it survives because validation checks the type, not the range.
    impact: 5
    effort: 1
    likelihood: 0.5
    expect: "The order or transfer goes through with the negative or zero value - a credit instead of a charge, or an item for nothing."
    payloads:
      - {name: negative quantity, value: "-1"}
      - {name: zero, value: "0"}
      - {name: negative amount, value: "-100.00"}
      - {name: negative with decimals, value: "-0.01"}
  - id: numeric-limits
    title: Overflow, precision and scientific notation
    rationale: Values that survive JSON but break the arithmetic downstream.
    impact: 4
    effort: 1
    likelihood: 0.4
    expect: "The server stores or charges something other than what you sent - a wrapped-around number, a rounded total, or 1e3 read as 1000."
    payloads:
      - {name: int overflow, value: "2147483648"}
      - {name: long overflow, value: "9223372036854775808"}
      - {name: scientific, value: "1e10"}
      - {name: many decimals, value: "0.000000001"}
      - {name: string number, value: "\"100\""}
      - {name: leading zeros, value: "0100"}
  - id: client-side-price
    title: The client supplies a value the server should own
    rationale: If price or total arrives in the request, the server is trusting the buyer to
      state what they owe.
    impact: 5
    effort: 1
    likelihood: 0.8
    expect: "The total in the response, or in the next step, uses the price you sent instead of the catalogue price."
    payloads:
      - {name: one cent, value: "0.01"}
      - {name: free, value: "0"}
  - id: currency-substitution
    title: Change the currency without changing the amount
    impact: 4
    effort: 1
    likelihood: 0.3
    expect: "The same number is charged in the cheaper currency."
    payloads:
      - {name: weaker currency, value: "IDR"}
      - {name: weaker currency, value: "VND"}
      - {name: unsupported code, value: "XXX"}
  - id: coupon-reuse
    title: A single-use discount can be applied more than once
    rationale: Usually a missing uniqueness constraint, and often a race rather than a logic
      error - worth trying both.
    impact: 4
    effort: 2
    likelihood: 0.4
    expect: "The discount applies again - the total drops a second time, or the code works on a second order."
    payloads:
      - {name: repeat application, value: "(apply the same code twice sequentially)"}
      - {name: stacked codes, value: "(apply two codes in one request)"}
      - {name: concurrent application, value: "(send N identical requests simultaneously)"}
  - id: workflow-skip
    title: Skip or reorder a step in a multi-stage flow
    rationale: Where each step trusts that the previous one happened, going straight to the
      last one is free.
    impact: 5
    effort: 2
    likelihood: 0.35
    expect: "The later step succeeds without the earlier one - an order confirmed without payment, an account active without verification."
    payloads:
      - {name: jump to final step, value: "step=confirm"}
      - {name: set terminal status, value: "status=completed"}
      - {name: set terminal status, value: "status=paid"}
  - id: race-on-value
    title: Race the balance or quota check
    rationale: A check followed by a separate deduction is a window, and these endpoints are
      exactly where it pays.
    impact: 5
    effort: 3
    likelihood: 0.3
    expect: "More of the simultaneous requests succeed than the balance or quota allows."
    payloads:
      - {name: parallel identical requests, value: "(send 20 copies in one TCP window)"}
---

You are analysing a **transactional endpoint that carries value-bearing parameters**.

1. **Which numbers does the client send that the server should already know?** A `price` or
   `total` in a request body is the finding by itself - name it and quote it. A `quantity` is
   legitimately client-supplied and needs a range test instead.
2. **What is the flow around it?** Look through the other endpoints for the steps before and
   after this one - cart, checkout, confirm, capture. A step that can be reached directly is
   worth more than any single parameter.
3. **Where does the same value appear twice?** A price quoted at add-to-cart and re-sent at
   checkout is the classic tampering point.

Propose only tests grounded in parameters actually present. Say plainly when the endpoint
merely looks transactional by its path but carries no value-bearing fields.
