# ISSUE-020 (Low, T103, open): saved card tokens are encrypted with the authenticator-secret key

**Risk:** L1 x I2 = 2. `SavedCardRepository` encrypts gateway tokens with `SecretCipher`, the same AES-256-GCM key
(`FORTPAY_TOTP_ENCRYPTION_KEY`) that protects authenticator secrets. Each value has its own random IV and its own
associated data (`saved-card:<id>`), so a value can't be moved between rows or tables. But one leaked key exposes
both kinds of secret, and rotating it means re-encrypting both.
**Why it was done:** no new secret to configure in part 8; the token alone can't charge anyone without FortPay's
gateway secret key.
**Fix:** a separate key per purpose (`FORTPAY_CARD_TOKEN_KEY`), or envelope encryption with a KMS data key per
purpose in AWS (the Terraform already has a KMS key for app secrets). Rotate on a schedule (PCI DSS 3.6, 3.7).
**When:** before saved cards hold real customers' tokens.
