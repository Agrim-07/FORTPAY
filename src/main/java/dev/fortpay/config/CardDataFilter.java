package dev.fortpay.config;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.common.CardNumbers;
import dev.fortpay.common.ClientIp;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Part 8 (PCI DSS scope): refuses any API request that carries a payment card number, in the body or the query.
 * Why: FortPay is built so that card numbers never reach it (cards are typed into the gateway's own page and FortPay
 * only ever sees a token). But people paste card numbers into free text: a transfer note ("rent, card 4242..."), a
 * question to the assistant. One such note stored in the ledger would bring the whole database into PCI DSS scope
 * (requirement 3: protect stored account data), and the ledger is append-only, so it could never be removed.
 * Refusing at the door keeps the promise "FortPay stores no card data" true, and tells the customer why.
 * Runs right after RequestSizeLimitFilter (so the body is at most 64 KB) and before Spring Security, so even a
 * request without a token is checked. Gateway webhooks are skipped: they are signed by the gateway, may carry long
 * numbers of their own, and never hold a full card number.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class CardDataFilter extends OncePerRequestFilter {

    private static final String REFUSED_BODY = "{\"error\":\"card_number_not_allowed\",\"message\":"
            + "\"Please don't send card numbers to FortPay. To pay by card, use the payment page or a saved card.\"}";

    private static final String UNREADABLE_BODY =
            "{\"error\":\"bad_request\",\"message\":\"The request body could not be read\"}";

    private static final Pattern JSON_UNICODE_ESCAPE = Pattern.compile("\\\\u([0-9a-fA-F]{4})");
    private static final int HEX = 16;

    private final AuditLog audit;

    public CardDataFilter(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return !path.startsWith("/api/") || path.startsWith("/api/webhooks/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        byte[] body;
        try {
            body = request.getInputStream().readAllBytes();   // at most 64 KB: RequestSizeLimitFilter ran first
        } catch (IOException tooBigOrBroken) {
            // the same answer Spring gave before this filter existed for a chunked body over the limit (part 3)
            writeError(response, UNREADABLE_BODY);
            return;
        }
        if (carriesCardNumber(new String(body, StandardCharsets.UTF_8), request.getQueryString())) {
            // the number itself is never logged: only that one arrived, where, and from which address
            audit.signal(AuditEvent.CARD_DATA_REFUSED, null, ClientIp.of(request),
                    "path=" + request.getRequestURI() + " method=" + request.getMethod());
            writeError(response, REFUSED_BODY);
            return;
        }
        chain.doFilter(new ReadAgainRequest(request, body), response);
    }

    /**
     * Checks the text as sent AND as the app will read it: a JSON body may write a digit as a unicode escape
     * (backslash, u, 0034 means "4") and a query may write spaces as "+" or "%20". Found while documenting part 8:
     * the first version only checked the raw text, so "4242+4242+4242+4242" in a URL got through.
     */
    static boolean carriesCardNumber(String body, String query) {
        String decodedQuery = query == null ? null : decodeQuery(query);
        return CardNumbers.containsCardNumber(body) || CardNumbers.containsCardNumber(unescapeJson(body))
                || CardNumbers.containsCardNumber(query) || CardNumbers.containsCardNumber(decodedQuery);
    }

    private static String decodeQuery(String query) {
        try {
            return URLDecoder.decode(query, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException badEscape) {
            return query;   // a broken %-escape: Spring will refuse the request itself
        }
    }

    /** Turns JSON's unicode escapes (backslash, u, four hex digits) back into characters; nothing else changes. */
    private static String unescapeJson(String body) {
        Matcher escapes = JSON_UNICODE_ESCAPE.matcher(body);
        StringBuilder out = new StringBuilder();
        while (escapes.find()) {
            char decoded = (char) Integer.parseInt(escapes.group(1), HEX);
            escapes.appendReplacement(out, Matcher.quoteReplacement(String.valueOf(decoded)));
        }
        escapes.appendTail(out);
        return out.toString();
    }

    private static void writeError(HttpServletResponse response, String json) throws IOException {
        response.setStatus(HttpStatus.BAD_REQUEST.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(json);
    }

    /** The same request, with the body we already read handed out again to Spring. */
    private static final class ReadAgainRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        ReadAgainRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body.clone();
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream bytes = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public int read() {
                    return bytes.read();
                }

                @Override
                public int read(byte[] buffer, int offset, int length) {
                    return bytes.read(buffer, offset, length);
                }

                @Override
                public boolean isFinished() {
                    return bytes.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    throw new UnsupportedOperationException("FortPay reads request bodies synchronously");
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }
}
