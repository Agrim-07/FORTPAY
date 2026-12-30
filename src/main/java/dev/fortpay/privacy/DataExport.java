package dev.fortpay.privacy;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import dev.fortpay.card.SavedCard;
import dev.fortpay.wallet.WalletDtos.Activity;

/**
 * Part 8 (DPDP Act section 11, right to access): everything FortPay holds about one customer, as one JSON document.
 * Not in here, on purpose: secrets (the authenticator secret, token hashes, card tokens) and other customers' data
 * beyond what is already theirs to see (the email of the person a payment went to or came from).
 */
public record DataExport(
        OffsetDateTime exportedAt,
        Profile profile,
        long balancePaise,
        List<Activity> transactions,
        List<TopUp> topUps,
        List<SavedCard> savedCards,
        List<Draft> assistantDrafts,
        List<Device> devices,
        List<AuditEntry> auditTrail,
        String retention) {

    public DataExport {
        transactions = List.copyOf(transactions);
        topUps = List.copyOf(topUps);
        savedCards = List.copyOf(savedCards);
        assistantDrafts = List.copyOf(assistantDrafts);
        devices = List.copyOf(devices);
        auditTrail = List.copyOf(auditTrail);
    }

    public record Profile(UUID id, String email, String displayName, String role, boolean authenticatorOn,
            OffsetDateTime createdAt) {
    }

    public record TopUp(UUID id, String provider, long amountPaise, String status, OffsetDateTime createdAt) {
    }

    public record Draft(UUID id, String toEmail, long amountPaise, String note, String status, OffsetDateTime createdAt) {
    }

    /** A device only by when it was first and last used to pay: its id is stored hashed and means nothing outside. */
    public record Device(OffsetDateTime firstSeen, OffsetDateTime lastSeen) {
    }

    public record AuditEntry(OffsetDateTime at, String event, String ip, String detail) {
    }
}
