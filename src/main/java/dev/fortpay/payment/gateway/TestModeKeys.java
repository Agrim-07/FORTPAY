package dev.fortpay.payment.gateway;

/**
 * FortPay is a learning project, so it must only ever hold TEST-mode gateway keys. Both gateways put the mode
 * in the key itself: Razorpay "rzp_test_..." vs "rzp_live_...", Stripe "sk_test_..." vs "sk_live_...".
 * Fits in: each real gateway calls require() in its constructor, so the app refuses to START with a live key
 * (fail fast) instead of discovering it when real money moves. Taking live payments needs the PCI DSS work of
 * Module 8 first.
 */
public final class TestModeKeys {

    private TestModeKeys() {
    }

    /** @return the value, if it is present and starts with the test-mode prefix */
    public static String require(String settingName, String value, String testPrefix) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(settingName + " is required for the selected payment gateway");
        }
        if (!value.startsWith(testPrefix)) {
            throw new IllegalStateException(settingName + " must be a TEST-mode key starting with '" + testPrefix
                    + "'. FortPay refuses live keys.");
        }
        return value;
    }

    /** For secrets that carry no mode marker (webhook secrets): only presence can be checked. */
    public static String requirePresent(String settingName, String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(settingName + " is required for the selected payment gateway");
        }
        return value;
    }
}
