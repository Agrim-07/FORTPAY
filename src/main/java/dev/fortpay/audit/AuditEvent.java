package dev.fortpay.audit;

/**
 * The fixed list of things we write to the audit trail.
 * Fits in: an enum (not free text) means the SIEM rules can match exact names,
 * e.g. "10 x LOGIN_OTP_FAILED from one IP in 5 minutes = brute force" (siem/rules/).
 * Part 4: each event also carries two Elastic Common Schema (ECS) labels that AuditLog writes into the JSON log line:
 * category (what area of security it belongs to) and outcome (did the action succeed). SIEM searches and Kibana
 * filters use them, e.g. "every failed authentication event in the last hour".
 */
public enum AuditEvent {
    USER_REGISTERED(Category.IAM, Outcome.SUCCESS),
    LOGIN_OTP_SENT(Category.AUTHENTICATION, Outcome.SUCCESS),
    LOGIN_OTP_DELIVERY_FAILED(Category.AUTHENTICATION, Outcome.FAILURE),
    LOGIN_OTP_FAILED(Category.AUTHENTICATION, Outcome.FAILURE),
    LOGIN_SUCCEEDED(Category.AUTHENTICATION, Outcome.SUCCESS),
    LOGIN_BLOCKED_FROZEN(Category.AUTHENTICATION, Outcome.FAILURE),   // part 4: correct code, but the account is frozen
    MFA_REQUIRED(Category.AUTHENTICATION, Outcome.UNKNOWN),
    MFA_FAILED(Category.AUTHENTICATION, Outcome.FAILURE),
    TOTP_ENABLED(Category.IAM, Outcome.SUCCESS),
    REFRESH_ROTATED(Category.SESSION, Outcome.SUCCESS),
    REFRESH_REUSE_DETECTED(Category.SESSION, Outcome.FAILURE),
    LOGGED_OUT(Category.SESSION, Outcome.SUCCESS),
    TOKEN_REJECTED(Category.AUTHENTICATION, Outcome.FAILURE),         // part 4 (ISSUE-011): log line only, no table row
    ACCESS_DENIED(Category.IAM, Outcome.FAILURE),                     // part 4: logged in, but not allowed (log line only)
    TOPUP_CREATED(Category.PAYMENT, Outcome.SUCCESS),
    TOPUP_GATEWAY_FAILED(Category.PAYMENT, Outcome.FAILURE),
    TOPUP_CAPTURED(Category.PAYMENT, Outcome.SUCCESS),
    TOPUP_REJECTED(Category.PAYMENT, Outcome.FAILURE),
    WEBHOOK_SIGNATURE_INVALID(Category.PAYMENT, Outcome.FAILURE),
    TRANSFER_SENT(Category.PAYMENT, Outcome.SUCCESS),
    RECIPIENT_PROBING_BLOCKED(Category.PAYMENT, Outcome.FAILURE),   // part 3 (PT-03): too many "no such recipient" answers
    TOPUP_OPEN_LIMIT_REACHED(Category.PAYMENT, Outcome.FAILURE),    // part 3 (PT-04): too many unpaid top-ups for one user
    REFUND_SENT(Category.PAYMENT, Outcome.SUCCESS),
    MONEY_BLOCKED_FROZEN(Category.PAYMENT, Outcome.FAILURE),        // part 4: a frozen account tried to move money
    ACCOUNT_FROZEN(Category.IAM, Outcome.SUCCESS),                  // part 4: ops actions (user id = the TARGET user;
    ACCOUNT_UNFROZEN(Category.IAM, Outcome.SUCCESS),                //   the admin who did it is in the detail)
    SESSIONS_REVOKED(Category.SESSION, Outcome.SUCCESS),
    ROLE_CHANGED(Category.IAM, Outcome.SUCCESS),                    // part 4: a "privilege change", always alerted on
    FRAUD_CHALLENGED(Category.PAYMENT, Outcome.FAILURE),            // part 5: transfer held until a second factor
    FRAUD_BLOCKED(Category.PAYMENT, Outcome.FAILURE),               // part 5: transfer refused by the fraud check
    STEP_UP_PASSED(Category.AUTHENTICATION, Outcome.SUCCESS),       // part 5: right authenticator code for a held transfer
    STEP_UP_FAILED(Category.AUTHENTICATION, Outcome.FAILURE),       // part 5: wrong code for a held transfer
    FRAUD_SCORE_UNAVAILABLE(Category.PAYMENT, Outcome.UNKNOWN),     // part 5: risk model down/slow (log line only)
    RATE_STORE_UNAVAILABLE(Category.CONFIGURATION, Outcome.FAILURE), // part 6: Redis limits down, per-instance now
    ASSISTANT_INPUT_REFUSED(Category.WEB, Outcome.FAILURE),        // part 7: a question looked like prompt injection
    ASSISTANT_OUTPUT_BLOCKED(Category.WEB, Outcome.FAILURE),       // part 7: an answer leaked the instructions
    ASSISTANT_TOOL_REFUSED(Category.WEB, Outcome.FAILURE),         // part 7: the model asked for a tool it may not use
    ASSISTANT_DRAFT_CREATED(Category.PAYMENT, Outcome.SUCCESS),     // part 7: the assistant prepared a payment
    ASSISTANT_DRAFT_CONFIRMED(Category.PAYMENT, Outcome.SUCCESS),   // part 7: the user confirmed it (a transfer follows)
    CARD_DATA_REFUSED(Category.WEB, Outcome.FAILURE),              // part 8: a request carried a card number (log only)
    CARD_SAVED(Category.PAYMENT, Outcome.SUCCESS),                 // part 8: a gateway card token was saved
    CARD_REMOVED(Category.PAYMENT, Outcome.SUCCESS),               // part 8: ...and deleted
    DATA_EXPORTED(Category.IAM, Outcome.SUCCESS),                  // part 8 (DPDP): a customer downloaded their data
    ACCOUNT_CLOSED(Category.IAM, Outcome.SUCCESS),                 // part 8 (DPDP): personal data wiped, ledger kept
    RETENTION_RUN(Category.DATABASE, Outcome.SUCCESS);             // part 8: old rows deleted (counts in the detail)

    /** event.category values. AUTHENTICATION, SESSION and IAM are standard ECS words; ECS has no word for money
     * movements, so PAYMENT is FortPay's own label (Elasticsearch stores it like any other keyword). */
    public enum Category {
        AUTHENTICATION, SESSION, IAM, PAYMENT, CONFIGURATION, WEB, DATABASE;

        public String ecsName() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    /** ECS event.outcome values. */
    public enum Outcome {
        SUCCESS, FAILURE, UNKNOWN;

        public String ecsName() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    private final Category category;
    private final Outcome outcome;

    AuditEvent(Category category, Outcome outcome) {
        this.category = category;
        this.outcome = outcome;
    }

    public Category category() {
        return category;
    }

    public Outcome outcome() {
        return outcome;
    }

    /** True for events that are only written to the log (never to the audit_events table), see AuditLog.signal(). */
    public boolean logOnly() {
        return this == TOKEN_REJECTED || this == ACCESS_DENIED || this == FRAUD_SCORE_UNAVAILABLE
                || this == RATE_STORE_UNAVAILABLE || this == ASSISTANT_INPUT_REFUSED
                || this == ASSISTANT_OUTPUT_BLOCKED || this == ASSISTANT_TOOL_REFUSED || this == CARD_DATA_REFUSED;
    }
}
