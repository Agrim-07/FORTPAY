package dev.fortpay.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import dev.fortpay.support.TestProperties;
import jakarta.servlet.FilterChain;

/**
 * Unit test for pentest finding PT-05: a declared too-big body gets 413 without the chain running; a body that
 * doesn't declare its length (chunked) fails as soon as reading passes the limit. The limit in TestProperties is 64 KB.
 */
class RequestSizeLimitFilterTest {

    private static final int LIMIT = 65_536;

    private final RequestSizeLimitFilter filter = new RequestSizeLimitFilter(TestProperties.withAuthLimit(20));

    @Test
    void declaredTooBigBodyIsRefusedBeforeAnythingReadsIt() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/webhooks/gateway");
        request.setContent(new byte[LIMIT + 1]);
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chainRan = new AtomicBoolean();
        filter.doFilter(request, response, (req, res) -> chainRan.set(true));
        assertThat(response.getStatus()).isEqualTo(413);
        assertThat(chainRan).isFalse();
    }

    @Test
    void bodyWithoutALengthStopsAtTheLimit() {
        MockHttpServletRequest chunked = new MockHttpServletRequest("POST", "/api/webhooks/gateway") {
            @Override
            public long getContentLengthLong() {
                return -1;   // like "Transfer-Encoding: chunked": the size is unknown until the end
            }
        };
        chunked.setContent(new byte[LIMIT + 10]);
        FilterChain readEverything = (req, res) -> req.getInputStream().readAllBytes();
        assertThatThrownBy(() -> filter.doFilter(chunked, new MockHttpServletResponse(), readEverything))
                .isInstanceOf(IOException.class).hasMessageContaining("larger than " + LIMIT);
    }

    @Test
    void normalBodyPassesUntouched() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/transfers");
        request.setContent("{\"amountPaise\":100}".getBytes());
        byte[][] seen = new byte[1][];
        filter.doFilter(request, new MockHttpServletResponse(), (req, res) -> seen[0] = req.getInputStream().readAllBytes());
        assertThat(new String(seen[0])).isEqualTo("{\"amountPaise\":100}");
    }
}
