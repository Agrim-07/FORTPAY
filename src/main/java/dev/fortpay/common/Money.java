package dev.fortpay.common;

import java.util.Locale;

/** Paise and rupees. FortPay stores and moves whole paise only (part 1); rupees are for showing people. */
public final class Money {

    public static final long PAISE_PER_RUPEE = 100;

    private Money() {
    }

    /** 25000 -> "250", 9950 -> "99.50". */
    public static String rupees(long paise) {
        return paise % PAISE_PER_RUPEE == 0 ? String.valueOf(paise / PAISE_PER_RUPEE)
                : String.format(Locale.ROOT, "%d.%02d", paise / PAISE_PER_RUPEE, Math.abs(paise % PAISE_PER_RUPEE));
    }
}
