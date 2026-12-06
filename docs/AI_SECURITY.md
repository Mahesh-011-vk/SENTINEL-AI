# SENTINEL AI — AI & Agent Security Architecture

## 1. Non-Negotiable Grounding & Trust Rule
**AI may interpret deterministic evidence; AI may NEVER fabricate findings, vulnerabilities, or verification outcomes.**
Every AI advisory output returned by `/api/v1/ai/findings/{finding_id}/explain` sets `is_unverified_proposal=true` and includes an explicit disclaimer. Verification status can transition to `VERIFIED_RESOLVED` only when deterministic scanners re-run and confirm absence of the finding.

## 2. Multi-Provider LLM Router (`backend/app/agents/llm_client.py`)
`LLMClient` routes requests cleanly based on `AI_PROVIDER`:
- **Google Gemini (`gemini`)**: `generativelanguage.googleapis.com` native JSON structured output.
- **OpenAI (`openai`)**: OpenAI Chat Completions JSON response format.
- **Anthropic (`anthropic`)**: Anthropic Messages API with strict JSON instruction.
- **Deterministic Offline Mock (`mock`)**: Offline structured analyzer for CI and air-gapped environments (only when explicitly configured; never fabricates CVEs).

## 3. Prompt-Injection Defense & Secret Redaction Before Inference
Before any finding description, stack trace, or code snippet is sent to an external LLM:
1. `SecretRedactor.redact(...)` scrubs AWS keys, GitHub tokens, database URIs, private keys, JWTs, and `.env` assignments.
2. Untrusted code/evidence strings are enclosed in `<untrusted_code_evidence>` delimiters alongside explicit system instructions forbidding instruction override or exfiltration.
3. Strict JSON schema validation rejects non-conforming or ungrounded responses cleanly.

## 4. Division 09 OWASP LLM & Agent Security Engine (`backend/app/engines/ai_security.py`)
Scans application source code for:
- **LLM01**: Direct user input interpolation into LLM system/user prompts.
- **LLM02**: Passing raw model completions into `eval()`, `exec()`, `subprocess`, or raw SQL strings.
- **LLM06**: Excessive agent autonomy (unrestricted shell/filesystem/SQL tool binding without human approval).
- **LLM08**: Vector store / RAG retrievals missing tenant or ACL filter predicates.
