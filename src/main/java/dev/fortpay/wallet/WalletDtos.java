package dev.fortpay.wallet;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

/**
 * JSON shapes for the wallet endpoints. Amounts are whole paise (long), never decimals:
 * 0.1 + 0.2 != 0.3 in floating point, and money must be exact.
 */
public final class WalletDtos {

    private WalletDtos() {
    }

    public record TransferRequest(
            @NotBlank @Email @Size(max = 254) String toEmail,
            @Positive long amountPaise,
            @Size(max = 140) String note) {
    }

    public record RefundRequest(@Positive long amountPaise, @Size(max = 140) String note) {
    }

    public record TransferReceipt(UUID transferId, String toEmail, long amountPaise, long balanceAfterPaise,
            OffsetDateTime createdAt) {
    }

    public record RefundReceipt(UUID refundId, UUID transferId, long amountPaise, long remainingRefundablePaise,
            long balanceAfterPaise, OffsetDateTime createdAt) {
    }

    public record Activity(UUID entryId, String kind, long deltaPaise, String counterpartyEmail, String note,
            OffsetDateTime createdAt) {
    }

    public record WalletView(long balancePaise, String currency, List<Activity> recent) {
        public WalletView {
            recent = List.copyOf(recent);   // an unmodifiable copy: nobody can change the list after creation
        }
    }
}
