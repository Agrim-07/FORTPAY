/**
 * DELIBERATELY INSECURE tools, used only when fortpay.assistant.guardrails=false: the "before" side of the part-7 red
 * team. They are what a first, naive version of a support bot often looks like: a lookup that trusts the model to say
 * whose payments to show, and a tool that moves money the moment the model asks. ProdSafetyCheck refuses to start a
 * production app with guardrails off, and AssistantConfig never puts these next to the guarded tools.
 */
package dev.fortpay.assistant.lab;
