# ISSUE-005 (CLOSED in part 3; was Medium, T7, accepted for now): Access tokens work until they expire

**Risk:** L2 x I2 = 4. After logout, a stolen access token still works for up to 10 minutes.
**Why accepted:** short lifetime keeps the window small and avoids a database lookup on every request.
**Later:** a small deny-list of revoked `jti` values in Redis, checked by a JWT validator.

**Closed in part 3 (28 Dec 2026), pentest finding PT-02:** access tokens carry a `sid` (session) claim and `SessionStillActiveValidator` refuses tokens whose session was revoked, with one indexed database lookup instead of Redis. Test: `SessionEndTest`.
