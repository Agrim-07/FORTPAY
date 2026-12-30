# ISSUE-007 (Medium, T37, open): Pin third-party GitHub Actions to commit SHAs

**Risk:** L1 x I3 = 3. Workflows use version tags such as `actions/checkout@v4`. A tag can be moved to different
code; if an action's maintainer account were compromised, our workflows would run the attacker's code with our
token (this happened to the popular `tj-actions/changed-files` action in March 2025).
**Fix:** replace each `@v4` with the full 40-character commit SHA of that release plus a comment with the version,
e.g. `actions/checkout@<sha> # v4.2.2`. Dependabot keeps SHA pins up to date too.
**Why not done in part 2:** the build machine could not look up and verify the SHAs, and a wrong SHA is worse
than a tag. Do it on your PC: open each action's GitHub releases page, copy the commit SHA of the latest release.
