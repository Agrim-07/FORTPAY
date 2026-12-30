# PB-04: Assistant abuse

**Starts when:** the alerts `FortPay assistant being probed with prompt injection` (5+ refused questions from one user
in 10 minutes), `FortPay assistant asked for a tool or data it may not use` (a sign that injected text reached the
model) or `FortPay assistant answer blocked` (an answer tried to leak the instructions, link out or ask for
a code); or a customer reports a strange answer or an unexpected payment draft.
**Severity:** SEV-2 when a tool call was refused or a draft to a stranger was confirmed; SEV-3 for probing alone.
**MITRE ATLAS:** AML.T0051 LLM Prompt Injection (direct and indirect); AML.T0057 LLM Data Leakage.

## 1. Detect and analyse

1. Kibana: `event.action:ASSISTANT_*` for the user, last 24 hours. `fortpay.detail` holds the reason
   (inputs: `injection_pattern`, `too_long`, `rate_limited`; tool calls: `unknown_tool:<name>`,
   `recipient_not_in_question`, `amount_not_in_question`, `too_many_tool_calls`...; answers:
   `instructions_or_secret_request`), never the full question.
2. **Direct or indirect?** Refused *inputs* mean the customer typed the attack (curiosity or a tester). Refused *tool
   calls* or *blocked answers* without refused inputs mean the attack came from data the model read: look at the
   user's recent incoming transfers (`TRANSFER_RECEIVED`) for notes from unknown senders.
3. Was any draft created or confirmed? `event.action:(ASSISTANT_DRAFT_CREATED OR ASSISTANT_DRAFT_CONFIRMED)` and the
   `assistant_drafts` table (`status`, `to_email`).

## 2. Contain

1. A planted note found: freeze the sender (`POST /api/ops/users/<id>/freeze`); they targeted a customer.
2. A draft to a stranger was confirmed: treat it as fraud, run PB-03 for that transfer.
3. Many customers at once, or a new attack wording getting past the checks: turn the assistant off
   (`FORTPAY_ASSISTANT_ENABLED=false`, restart). The rest of FortPay keeps working; the endpoints answer 404
   (tested by `AssistantOffTest`).
   **Never** set `FORTPAY_ASSISTANT_GUARDRAILS=false` to "debug" in production; ProdSafetyCheck refuses to start.

## 3. Eradicate and recover

1. Add the new wording to `ai-redteam/attacks.json` (with `expectAfter: blocked`) and fix the guard until
   `RedTeamAfterTest` passes, so the same attack is tested on every build from now on.
2. Cancel any pending drafts to the attacker (`POST /api/assistant/drafts/<id>/cancel` as the customer, or set
   `status='CANCELLED'` with an incident note).
3. Turn the assistant back on; watch the three alerts for a day.

## 4. Afterwards

Write down which layer stopped the attack and which didn't. If an attack only failed because the model refused, the
defence is luck: add a layer that doesn't depend on the model.
