# ISSUE-016 (Medium, T82, open): the app encrypts its database connection but doesn't check who answers

**Risk:** L1 x I3 = 3. In the AWS setup the app connects with `sslmode=require`: the connection is encrypted and RDS
refuses anything else (`rds.force_ssl=1`), but the app doesn't verify the database's certificate. Someone who could
redirect traffic inside the VPC (a hijacked DNS answer, a compromised host on the path) could pose as the database.
**Fix:** put Amazon's RDS CA bundle (`global-bundle.pem`) into the app image and use
`sslmode=verify-full&sslrootcert=/app/rds-global-bundle.pem`.
**Why not now:** the bundle is downloaded from AWS at image build time, which this build machine can't do, and nothing
could be tested without a real RDS instance.
**Done when:** a test against a PostgreSQL with a certificate from a different CA fails to connect.
