# ISSUE-019 (Low, T97, open): the language model is pulled by name, not by checksum

**Risk:** L1 x I2 = 2. `FORTPAY_OLLAMA_MODEL=llama3.2:3b` names a tag. If the tag is moved, or someone with access to
the Ollama host pulls a different model under the same name, the assistant changes behaviour without any code change.
**Today:** the guardrails don't depend on the model (they were measured against a model that obeys everything), so a
worse model mostly costs answer quality, not safety; the model runs on the same machine, with no outside access.
**Fix:** record the model's digest (`ollama show --modelfile` / the manifest sha256) in configuration and refuse to
start if it differs; run `ai-redteam/redteam.py` again whenever the model changes and keep the results.
**When:** before a real model is used anywhere but a laptop.
