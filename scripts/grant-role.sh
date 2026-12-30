#!/usr/bin/env bash
# ======================================================================================
# grant-role.sh (part 4): gives a FortPay account a role, straight in the database.
#   ./scripts/grant-role.sh someone@example.com ADMIN      (roles: CUSTOMER, SUPPORT, ADMIN)
# This is how the FIRST admin is made: the ops API can only be used by an admin, so someone with access to the
# database server has to create the first one. After that, admins change roles through PUT /api/ops/users/{id}/role,
# which is audited and alerted on. This script writes an audit row too, so the first grant is in the trail as well.
# The person must log in again afterwards (with their authenticator app on) for the new role to be in their token.
# Uses the "db" service of docker-compose.yml.
# ======================================================================================
set -euo pipefail
email="${1:?usage: grant-role.sh EMAIL ROLE}"
role="${2:?usage: grant-role.sh EMAIL ROLE}"
case "$role" in CUSTOMER|SUPPORT|ADMIN) ;; *) echo "role must be CUSTOMER, SUPPORT or ADMIN" >&2; exit 2 ;; esac
# psql variables (:'email', :'role') are sent as quoted literals: no SQL injection through the arguments
docker compose exec -T db psql -v ON_ERROR_STOP=1 -U fortpay -d fortpay -v email="${email,,}" -v role="$role" <<'SQL'
WITH changed AS (
    UPDATE users SET role = :'role' WHERE email = :'email' RETURNING id
)
INSERT INTO audit_events (at, user_id, event, ip, detail)
SELECT now(), id, 'ROLE_CHANGED', NULL, 'by=grant-role.sh to=' || :'role' FROM changed;
SQL
echo "done: log in again as $email to use the new role"
