package dev.fortpay.config;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Refuses request bodies bigger than fortpay.limits.max-request-body-bytes (part 3, pentest finding PT-05).
 * Why: the webhook endpoint is public and reads the whole body into a String to check its signature. The pentest sent
 * it 5 MB and the app read all of it before saying 401; a few hundred such requests at once could use up the
 * memory. Spring Boot limits FORM uploads by default but not JSON bodies.
 * How: runs first of all filters. A declared Content-Length that is too big gets 413 at once without reading anything.
 * A body with no length (chunked upload) is read through a counting stream that fails as soon as it passes the limit;
 * Spring then answers 400, because it can't tell that failure from any other unreadable body.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestSizeLimitFilter extends OncePerRequestFilter {

    private static final String TOO_LARGE_BODY = "{\"error\":\"payload_too_large\",\"message\":\"Request body is too large\"}";

    private final long maxBytes;

    public RequestSizeLimitFilter(FortPayProperties properties) {
        this.maxBytes = properties.limits().maxRequestBodyBytes();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getContentLengthLong() > maxBytes) {
            response.setStatus(HttpStatus.CONTENT_TOO_LARGE.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(TOO_LARGE_BODY);
            return;
        }
        chain.doFilter(new LimitedBodyRequest(request, maxBytes), response);
    }

    /** The same request, but its body can't be read past maxBytes. */
    private static final class LimitedBodyRequest extends HttpServletRequestWrapper {

        private final long maxBytes;
        private final AtomicLong readSoFar = new AtomicLong();   // shared by every stream handed out for this request

        LimitedBodyRequest(HttpServletRequest request, long maxBytes) {
            super(request);
            this.maxBytes = maxBytes;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            return new LimitedInputStream(super.getInputStream(), maxBytes, readSoFar);
        }

        @Override
        public BufferedReader getReader() throws IOException {
            String encoding = getCharacterEncoding();
            Charset charset = encoding == null ? StandardCharsets.UTF_8 : Charset.forName(encoding);
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }
    }

    /** Counts bytes as they are read and fails once there are more than allowed. */
    private static final class LimitedInputStream extends ServletInputStream {

        private final ServletInputStream body;
        private final long maxBytes;
        private final AtomicLong readSoFar;

        LimitedInputStream(ServletInputStream body, long maxBytes, AtomicLong readSoFar) {
            this.body = body;
            this.maxBytes = maxBytes;
            this.readSoFar = readSoFar;
        }

        @Override
        public int read() throws IOException {
            int next = body.read();
            if (next != -1) {
                count(1);
            }
            return next;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int read = body.read(buffer, offset, length);
            if (read > 0) {
                count(read);
            }
            return read;
        }

        private void count(int bytes) throws IOException {
            if (readSoFar.addAndGet(bytes) > maxBytes) {
                throw new IOException("Request body is larger than " + maxBytes + " bytes");
            }
        }

        @Override
        public boolean isFinished() {
            return body.isFinished();
        }

        @Override
        public boolean isReady() {
            return body.isReady();
        }

        @Override
        public void setReadListener(ReadListener listener) {
            body.setReadListener(listener);
        }
    }
}
