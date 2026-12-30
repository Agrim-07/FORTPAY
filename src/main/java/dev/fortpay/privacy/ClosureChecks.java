package dev.fortpay.privacy;

import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.fortpay.auth.TotpVerifier;
import dev.fortpay.auth.User;
import dev.fortpay.auth.UserRepository;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.EmailAddress;
import dev.fortpay.wallet.WalletQueries;

/**
 * Part 8: may this account be closed now? Closing can't be undone, so it is guarded like a payment:
 * - the customer types their email again (a click on a forged page can't do that);
 * - an authenticator code, if they use one (a stolen session alone can't wipe the account);
 * - the wallet is empty (money can't be erased: it would be stranded) and no top-up is still open (the gateway
 *   could otherwise credit a closed wallet).
 */
@Component
public class ClosureChecks {

    private final UserRepository users;
    private final TotpVerifier totp;
    private final WalletQueries wallet;
    private final PrivacyRepository privacy;

    public ClosureChecks(UserRepository users, TotpVerifier totp, WalletQueries wallet, PrivacyRepository privacy) {
        this.users = users;
        this.totp = totp;
        this.wallet = wallet;
        this.privacy = privacy;
    }

    void requireAllowed(UUID userId, String confirmEmail, String authenticatorCode) {
        User user = users.findById(userId).orElseThrow(() -> ApiException.notFound("user_not_found", "User not found"));
        requireConfirmed(user, confirmEmail, authenticatorCode);
        requireNoMoneyLeft(userId);
    }

    private void requireConfirmed(User user, String confirmEmail, String authenticatorCode) {
        if (confirmEmail == null || !EmailAddress.normalize(confirmEmail).equals(user.email())) {
            throw ApiException.badRequest("confirmation_mismatch", "Type your account's email to confirm");
        }
        if (user.totpEnabled() && (authenticatorCode == null || !totp.verifyAndClaim(user.id(), authenticatorCode))) {
            throw ApiException.forbidden("authenticator_required", "Closing the account needs your authenticator code");
        }
    }

    private void requireNoMoneyLeft(UUID userId) {
        if (wallet.view(userId, 1).balancePaise() != 0) {
            throw ApiException.conflict("balance_not_zero", "Send or spend your balance before closing the account");
        }
        if (privacy.hasOpenTopUps(userId)) {
            throw ApiException.conflict("topups_pending", "Wait until your open top-ups finish before closing the account");
        }
    }
}
