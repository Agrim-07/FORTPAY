# FortPay secure build checklist (Module 2)

Each control from the FortPay plan's Module 2, where it lives in the code, and the test that proves it.

| Control | Where | Proved by |
|---------|-------|-----------|
| Passwords never stored: email one-time codes + optional TOTP | `auth/OtpService`, `auth/TotpGenerator`, `auth/MfaService` | `AuthFlowTest` (all tests) |
| Codes stored as HMAC with a server pepper, 5-min expiry, 5 tries, 3 per 15 min | `auth/OtpService`, `OtpChallengeRepository` | `codeLocksAfterFiveWrongTries...`, `codeExpiresAfterFiveMinutesAndWorksOnlyOnce`, `onlyThreeCodesPerFifteenMinutes` |
| Constant-time comparison of every secret | `common/Crypto.constantTimeEquals` | used by OTP, TOTP, webhook checks |
| TOTP secrets encrypted at rest (AES-256-GCM, user id as AAD) | `auth/SecretCipher` | `SecretCipherTest` |
| TOTP replay blocked | `UserRepository.claimTotpStep` | `authenticatorAppMfaFlowWithReplayProtection` |
| JWT with short expiry (10 min), issuer check | `config/JwtConfig`, `auth/TokenService` | `tamperedOrMissingJwtIsRejected` |
| Refresh-token rotation with reuse detection | `auth/TokenService`, `RefreshTokenRepository` | `refreshTokenRotatesAndReuseLogsEveryoneOut`, `logoutRevokesRefreshToken` |
| Idempotency keys on every money-moving POST | `wallet/IdempotencyService` | `retryWithSameIdempotencyKeyPaysOnce`, `parallelRetriesWithOneIdempotencyKeyPayOnce` |
| Parameterised SQL only | every `*Repository` / `JdbcClient` call | code review rule; no string-built SQL with input |
| Output encoding | JSON only, written by Jackson (escapes `<`, quotes...); no HTML is rendered | `errorsNeverLeakInternals` |
| CSP and other security headers | `config/SecurityConfig` | `responsesCarrySecurityHeaders` |
| HMAC-verified webhooks with a replay window | `payment/WebhookSignature`, `WebhookService` | `WebhookSignatureTest`, `TopUpWebhookTest` |
| Money correctness: double entry, locks, DB guards | `ledger/*`, `V1__wallet_schema.sql` | `ConcurrencyTest`, `DatabaseGuardsTest`, `LedgerAuditor` after each flow |
| IDOR protection | queries filtered by JWT user id | `idorStrangersCannotRefundOrReadOthersTopUps` |
| Rate limiting on login endpoints | `config/AuthRateLimitFilter` (part 3: replaced, see below) | `AuthRateLimitFilterTest` (part 3: replaced) |
| Fail fast on missing/weak secrets | `config/FortPayProperties` (@Validated), `config/SecretKeys` | app refuses to start |
| Dev-only code really off in other profiles | `@Profile("dev")` on `ConsoleOtpSender`, `DevGatewaySimulator` | `devGatewaySimulatorDoesNotExistOutsideDevProfile` |
| Audit trail, append-only, no log injection | `audit/AuditLog`, trigger `audit_append_only` | `historyIsAppendOnly` |
| Container runs as non-root, DB not published | `Dockerfile`, `docker-compose.yml` | review |
| Static analysis clean | Checkstyle, PMD (+CPD duplicate check), SpotBugs in `mvn verify` | 0 violations on 28 Dec 2026 |

## Part 2 additions (28 Dec 2026)

| Control | Where | Proved by |
|---------|-------|-----------|
| Login codes emailed over SMTP, only after the DB commit, off the request thread | `auth/OtpDelivery`, `auth/SmtpOtpSender`, `auth/OtpEmail` | `EmailLoginFlowTest`, `SmtpOtpSenderTest` |
| No email header injection | strict address parsing in `SmtpOtpSender` | `anAddressCarryingExtraHeadersIsRefusedNotSent` |
| Login code never logged on the email path | `OtpIssued.toString()`, Semgrep rule | `theCodeInTheEmailLogsTheUserIn` (checks captured log) |
| STARTTLS required for SMTP in prod | `application-prod.yml` | review |
| Gateway calls with timeouts, outside DB transactions, no gateway text leaked to clients | `payment/gateway/GatewayHttp`, `payment/TopUpService` | `aSlowGatewayTimesOutInsteadOfHangingTheRequest`, `aGatewayOutageIsACleanBadGatewayAndNothingIsStored` |
| Test-mode keys only | `payment/gateway/TestModeKeys`, `StripeWebhook` (livemode) | `refusesToStartWithALiveKey` (both gateways), `liveModeEventsAreRefusedEvenWhenSigned` |
| Real gateway webhook signatures (Razorpay HMAC, Stripe timestamped HMAC) | `RazorpayWebhook`, `StripeWebhook`, `TimestampedHmac` | `RazorpayWebhookTest`, `StripeWebhookTest`, both `*TopUpFlowTest` |
| Our Stripe request matches Stripe's published API | `StripeGateway` | `StripeMockContractTest` (stripe-mock container) |
| Prod refuses laptop-only settings | `config/ProdSafetyCheck` | `ProdSafetyCheckTest` |
| SAST, secrets, SCA, IaC gates in CI | `.github/workflows/security.yml`, `semgrep-rules/`, `.gitleaks.toml`, `.checkov.yaml` | `scripts/security-scan.sh`; results in `SCAN-RESULTS-2026-12-28.md` |
| DAST against the running app | `.github/workflows/dast.yml`, `scripts/dast-scan.sh`, `.zap/rules.tsv`, `docs/openapi.yaml` | ZAP API scan: 114 pass, 0 fail (28 Dec) |
| SBOM for every build, signed image + signed SBOM per release | `pom.xml` (CycloneDX), `release.yml` (Syft, cosign) | `scripts/sign-local.sh` steps run locally (see scan results) |


## Part 3 additions (28 Dec 2026): controls added after the pentest

| Control | Where | Proved by |
|---------|-------|-----------|
| Rate limits attached to routes (decoded path), not raw URL text: login per IP, webhooks per IP, money POSTs per user | `config/RateLimitInterceptor`, `RateLimitPolicy`, `WebConfig`, `common/RateBuckets` | `RateLimitInterceptorTest`, `RateLimitBypassTest`, `AbuseLimitsTest.moneyRequestsArePerUserPerMinute` (replaces `AuthRateLimitFilter` and its test) |
| Logout and token theft end access tokens at once (`sid` claim checked on every request) | `auth/SessionStillActiveValidator`, `TokenService`, `config/JwtConfig` | `SessionEndTest` |
| Unknown-recipient allowance (no account lookups through transfers) | `wallet/RecipientProbeGuard`, `RecipientLookup` | `AbuseLimitsTest` |
| Cap on unpaid top-ups (gateway orders) | `payment/TopUpService.checkOpenTopUps`, `V3__pentest_fixes.sql` | `AbuseLimitsTest.unpaidTopUpsAreCappedAndPayingOneFreesASlot` |
| Request body size limit (64 KB) | `config/RequestSizeLimitFilter` | `RequestSizeLimitFilterTest`, `StrictInputTest` |
| Strict whole numbers in JSON (no rounding, no text-to-number) | `config/JsonConfig` | `StrictInputTest` |
| Same response time for known and unknown emails | `auth/ResponseTimeFloor`, `AuthService` | `OtpTimingTest` |
| No actuator index page | `application.yml` (`management.endpoints.web.discovery.enabled: false`) | `StrictInputTest.actuatorHasNoIndexPage` |
| Prod refuses keys published in the repository | `config/ProdSafetyCheck` | `ProdSafetyCheckTest.refusesThePublishedDevKeysAndNamesEachOne` |
| The attacks themselves, repeatable | `pentest/attack.py` (40 cases) | `pentest/results/after-fixes.json`: 38 pass, 2 informational |
