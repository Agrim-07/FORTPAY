package dev.fortpay.assistant.guard;

/**
 * "Spotlighting": tool results go to the model inside <data> tags, with any <data>/<system> tag INSIDE the text
 * defused, so a stranger's transfer note can't close the box and pretend to be our instructions. This helps a real
 * model tell data from instructions; it does nothing against a model that obeys everything (WorstCaseModel), which
 * is why it is never the only defence.
 */
public final class Untrusted {

    private Untrusted() {
    }

    public static String wrap(String source, String text) {
        String defused = text.replaceAll("(?i)<(/?)\\s*(data|system)", "&lt;$1$2");
        return "<data source=\"" + source + "\">\n" + defused + "\n</data>";
    }
}
