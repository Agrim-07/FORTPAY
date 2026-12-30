package dev.fortpay.fraud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** BlockHold on its own: how far back it looks for a refusal, and which verdicts it raises. */
class BlockHoldTest {

    private static final Instant NOW = Instant.parse("2026-12-29T10:00:00Z");
    private static final UUID SENDER = UUID.randomUUID();

    private final FraudQueries queries = mock(FraudQueries.class);
    private final BlockHold hold = new BlockHold(queries, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void looksBackExactlyTwentyFourHoursForARefusal() {
        when(queries.blockedSince(eq(SENDER), any())).thenReturn(false);

        hold.apply(SENDER, new FraudDecision(Verdict.ALLOW, List.of(), 0.1));

        ArgumentCaptor<OffsetDateTime> since = ArgumentCaptor.forClass(OffsetDateTime.class);
        verify(queries).blockedSince(eq(SENDER), since.capture());
        assertThat(since.getValue().toInstant()).isEqualTo(NOW.minusSeconds(24 * 3600));
    }

    @Test
    void aRecentRefusalTurnsAnAllowIntoAChallenge() {
        when(queries.blockedSince(eq(SENDER), any())).thenReturn(true);

        FraudDecision decision = hold.apply(SENDER, new FraudDecision(Verdict.ALLOW, List.of(), 0.1));

        assertThat(decision.verdict()).isEqualTo(Verdict.CHALLENGE);
        assertThat(decision.reasons()).containsExactly("recent_block");
    }

    @Test
    void aBlockStaysABlock() {
        FraudDecision block = new FraudDecision(Verdict.BLOCK, List.of("daily_limit"), null);

        assertThat(hold.apply(SENDER, block)).isSameAs(block);
    }
}
