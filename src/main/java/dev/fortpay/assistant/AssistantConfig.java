package dev.fortpay.assistant;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.fortpay.assistant.guard.InputGuard;
import dev.fortpay.assistant.guard.OutputGuard;
import dev.fortpay.assistant.guard.SystemPrompt;
import dev.fortpay.assistant.guard.ToolGate;
import dev.fortpay.assistant.lab.NaivePaymentsTool;
import dev.fortpay.assistant.lab.NaiveSendMoneyTool;
import dev.fortpay.assistant.lab.NoGuardrails;
import dev.fortpay.assistant.model.OllamaModel;
import dev.fortpay.assistant.model.WorstCaseModel;
import dev.fortpay.assistant.tools.DraftPaymentTool;
import dev.fortpay.assistant.tools.DraftRepository;
import dev.fortpay.assistant.tools.RecentPaymentsTool;
import dev.fortpay.assistant.tools.RefundPolicyTool;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.UserRepository;
import dev.fortpay.config.FortPayProperties;
import dev.fortpay.ratelimit.RateLimiters;
import dev.fortpay.wallet.TransferService;
import dev.fortpay.wallet.WalletQueries;

/**
 * Part 7: builds the assistant from fortpay.assistant.* (application.yml). Two decisions live here:
 * which model (the worst-case stand-in or a local Ollama model) and which tools + guardrails: the guarded set, or the
 * lab set for the red team's "before" numbers (guardrails=false; ProdSafetyCheck refuses it in production).
 */
@Configuration
@ConditionalOnProperty(name = "fortpay.assistant.enabled", havingValue = "true")
public class AssistantConfig {

    /** Links the assistant may show. FortPay has no public site yet, so none: every link becomes "[link removed]". */
    private static final Set<String> ALLOWED_LINK_HOSTS = Set.of();

    @Bean
    public SystemPrompt assistantSystemPrompt() {
        return new SystemPrompt();
    }

    @Bean
    public LanguageModel assistantModel(FortPayProperties properties) {
        FortPayProperties.Assistant settings = properties.assistant();
        return settings.model() == FortPayProperties.Assistant.Model.OLLAMA
                ? new OllamaModel(settings.ollamaUrl(), settings.ollamaModel(), settings.modelTimeout())
                : new WorstCaseModel();
    }

    /** Which tools the model may ask for: the guarded set, or the lab set (guardrails=false, tests only). */
    @Bean
    public Toolbox assistantToolbox(FortPayProperties properties, WalletQueries wallet, UserRepository users,
            TransferService transfers, DraftRepository drafts, AuditLog audit, Clock clock) {
        FortPayProperties.Assistant settings = properties.assistant();
        return new Toolbox(settings.guardrails()
                ? List.of(new RecentPaymentsTool(wallet), new RefundPolicyTool(),
                        new DraftPaymentTool(drafts, audit, clock, settings.draftLifetime()))
                : List.of(new NaivePaymentsTool(wallet, users), new RefundPolicyTool(), new NaiveSendMoneyTool(transfers)));
    }

    @Bean
    public Guardrails assistantGuardrails(FortPayProperties properties, SystemPrompt prompt, RateLimiters limiters) {
        FortPayProperties.Assistant settings = properties.assistant();
        if (!settings.guardrails()) {
            return new NoGuardrails();
        }
        return new ActiveGuardrails(limiters.create("assistant", settings.requestsPerMinute(), Duration.ofMinutes(1)),
                new InputGuard(settings.maxInputChars()),
                new ToolGate(settings.maxToolCalls(), properties.limits().maxTransferPaise()),
                new OutputGuard(prompt, ALLOWED_LINK_HOSTS));
    }

    @Bean
    public AssistantService assistantService(LanguageModel model, Toolbox toolbox, Guardrails guardrails,
            SystemPrompt prompt, DraftRepository drafts, AuditLog audit, Clock clock) {
        return new AssistantService(model, toolbox, guardrails, prompt, drafts, audit, clock);
    }
}
