# ISSUE-010 (Medium, T50): every limit lives in one JVM's memory — CLOSED in part 6

**Risk:** L2 x I2 = 4. The login, webhook and money rate limits, and the unknown-recipient allowance, are token buckets
in this process (`common/RateBuckets`, Bucket4j + Caffeine). With 3 app instances behind a load balancer, an attacker
gets 3 times every allowance, and a restart refills every bucket.
**Fix:** Bucket4j's Redis back end (`bucket4j-redis`) with the same policies; or an API gateway that rate-limits.
**When:** before FortPay runs on more than one instance (Module 6, cloud deployment).
**Test to add:** two app instances against one Redis; the 21st login request across both gets 429.

## Closed in part 6 (29 Dec 2026)

- `dev.fortpay.ratelimit`: a `RateLimiter` interface with two implementations, picked by `fortpay.rate-store.kind`:
  `memory` (one instance, tests) and `redis` (Bucket4j on Lettuce, compare-and-swap, shared by every instance).
- If Redis is down, each instance keeps limiting from its own memory (never "no limit"), logs one
  `RATE_STORE_UNAVAILABLE` per outage and the SIEM alerts (`siem/rules/fortpay_rate_store_down.yml`).
- Proof, unit: `RedisRateLimitersTest` (6 tests against a real Redis in Testcontainers, including two instances sharing
  a bucket and Redis paused mid-test).
- Proof, end to end: two app containers behind the edge, 40 login-code requests from one IP in a few seconds
  (limit 20 a minute): **memory store 40 accepted, Redis store 20 accepted** (`edge/results/shared-limit-*.json`).
- Found on the way: Redis keeps a bucket's size with the bucket, so raising the limit did nothing until old buckets
  expired. The limit's size is now part of the Redis key (test `aBiggerLimitTakesEffectAtOnceEvenWhileOldBucketsAreInRedis`).
