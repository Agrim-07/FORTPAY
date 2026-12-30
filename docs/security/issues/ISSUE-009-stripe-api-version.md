# ISSUE-009 (Low, T40, open): Pin the Stripe API version

**Risk:** L1 x I2 = 2. Without a `Stripe-Version` header, Stripe uses the API version set on the account. If someone
upgrades the account's version, request and webhook formats can change under FortPay.
**Fix:** once a Stripe test account exists, read its API version in the dashboard (Developers), send that value
as a `Stripe-Version` header from `StripeGateway`, and set the same version on the webhook endpoint.
