package dev.fortpay.ledger;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;

import dev.fortpay.support.IntegrationTest;

/**
 * Race conditions on money (OWASP "business logic" bugs): many requests at the same instant.
 * Also prints a throughput figure used in the README (measured on the build machine).
 */
class ConcurrencyTest extends IntegrationTest {

    @Test
    void parallelTransfersCanNotSpendTheSameMoneyTwice() throws Exception {
        TestUser payer = signUp("racer");
        TestUser payee = signUp("payee");
        topUp(payer, 10_000);                       // Rs 100

        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int i = 0; i < 20; i++) {              // 20 x Rs 10 at once = Rs 200 asked for, only Rs 100 exists
            attempts.add(() -> transferStatus(payer, payee.email(), 1_000, newKey()));
        }
        List<Integer> statuses = runAll(attempts, 20);

        assertThat(statuses).filteredOn(s -> s == 201).hasSize(10);
        assertThat(statuses).filteredOn(s -> s == 422).hasSize(10);
        assertThat(balance(payer)).isZero();
        assertThat(balance(payee)).isEqualTo(10_000);
        assertThat(ledgerAuditor.findProblems()).isEmpty();
    }

    @Test
    void parallelRetriesWithOneIdempotencyKeyPayOnce() throws Exception {
        TestUser payer = signUp("retrier");
        TestUser payee = signUp("payee");
        topUp(payer, 10_000);
        String key = newKey();

        List<Callable<Integer>> retries = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            retries.add(() -> transferStatus(payer, payee.email(), 1_000, key));
        }
        assertThat(runAll(retries, 10)).containsOnly(201);
        assertThat(balance(payee)).isEqualTo(1_000);
    }

    @Test
    void randomTransferStormKeepsLedgerBalanced() throws Exception {
        int users = 10;
        int transfers = 400;
        List<TestUser> people = new ArrayList<>();
        for (int i = 0; i < users; i++) {
            TestUser person = signUp("storm" + i);
            topUp(person, 100_000);
            people.add(person);
        }
        Random random = new Random(42);             // fixed seed: the same "random" run every time
        List<Callable<Integer>> work = new ArrayList<>();
        for (int i = 0; i < transfers; i++) {
            TestUser from = people.get(random.nextInt(users));
            TestUser to = people.get((people.indexOf(from) + 1 + random.nextInt(users - 1)) % users);
            long amount = 1 + random.nextInt(20_000);
            work.add(() -> transferStatus(from, to.email(), amount, newKey()));
        }

        long started = System.nanoTime();
        List<Integer> statuses = runAll(work, 16);
        double seconds = (System.nanoTime() - started) / 1e9;

        long total = 0;
        for (TestUser person : people) {
            long balance = balance(person);
            assertThat(balance).isNotNegative();
            total += balance;
        }
        assertThat(total).isEqualTo(users * 100_000L);        // money only moved, never appeared or vanished
        assertThat(statuses).allMatch(s -> s == 201 || s == 422);
        assertThat(ledgerAuditor.findProblems()).isEmpty();
        System.out.printf("MEASURED: %d concurrent transfers (16 threads, %d accounts) in %.2f s = %.0f transfers/s, "
                + "%d succeeded, ledger balanced%n", transfers, users, seconds, transfers / seconds,
                statuses.stream().filter(s -> s == 201).count());
    }

    private int transferStatus(TestUser from, String toEmail, long amount, String key) throws Exception {
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/transfers")
                .contentType("application/json")
                .header("Authorization", from.bearer())
                .header("Idempotency-Key", key)
                .content(json.writeValueAsString(java.util.Map.of("toEmail", toEmail, "amountPaise", amount))))
                .andReturn().getResponse().getStatus();
    }

    private static List<Integer> runAll(List<Callable<Integer>> tasks, int threads) throws Exception {
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            List<Integer> results = new ArrayList<>();
            for (Future<Integer> future : pool.invokeAll(tasks)) {
                results.add(future.get());
            }
            return results;
        }
    }
}
