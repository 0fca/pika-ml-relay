# Execution V1 response generation policy (M2.1-E.1)

Optional top-level request property `responseProfile`: `concise`, `balanced`, or `detailed`. Exact case-sensitive names; unknown or null values are rejected. Omitted defaults to concise, including older Execution V1 clients. This does not change legacy chat or X-Rag:1.

| Profile | Output cap (tokens) | Temperature | Repeat penalty |
|---|---:|---:|---:|
| concise | 512 | 0.1 | 1.15 |
| balanced | 1024 | 0.2 | 1.1 |
| detailed | 4096 | 0.2 | 1.1 |

Effective num_predict is min(requested maxOutputTokens, profile cap). Existing request bounds still apply. The effective budget is used before context assembly, allowing more evidence to fit for concise requests. Profile instructions are appended to the agent system prompt, together with grounding rules for knowledge requests. Positive evidence remains useful with incomplete retrieval; absence cannot be inferred merely from a retrieval miss. Thinking defaults false and the existing explicit think flag is honored. Profile settings are execution-plane constants; no arbitrary caller temperature or stop sequence is accepted. Structured response schemas are deferred until the structured profile contract and output validation are defined (legacy NoteAsk structured inference remains unchanged).

PMR emits a sanitized Execution V1 policy log with the actual applied limit, temperature, repetition penalty, number of selected sources and coverage flag. No prompt, evidence or credentials are logged. Inference terminal frames are forwarded without manufacturing a successful completion. A client must continue rejecting truncated output.

Deployment: deploy PMR first; old API requests use concise automatically. Deploy the updated API next to select the profile explicitly. Existing requests need no changes.

Integration verification: test omitted profile, each supported profile, unknown/null profile rejected with HTTP 400, requested output limit lower than profile cap, no-provider request, combined providers, incomplete retrieval, successful terminal stop, exhausted output budget and legacy NoteAsk regression. Compare PMR policy logs and API completion logs. No guarantee that every model obeys natural-language length instructions.

## Structured concise knowledge queries

Concise requests with at least one configured knowledge provider use a dedicated stateless grounded system prompt unless an explicitly marked Workspace request supplies complete conversation pairs. Standalone NoteAsk remains stateless. The generic agent system prompt and history are ignored for the structured mode. PMR reserves schema bytes before evidence selection, builds the Ollama format schema using the selected S1..Sn labels, disables thinking and sets temperature to 0.0. Other profiles and concise requests without providers retain free-form streaming. The model response is buffered (64 KiB maximum) and must terminate with stop; PMR validates the inner JSON, status, nonblank answer (up to 600 Unicode code points), unique known citations (up to four), and requires citations for found. It emits one normalized terminal SSE frame with plain answer and validated citation labels appended, preserving the existing API response shape. Knowledge metadata still represents all selected evidence, not just cited passages. No partial structured output is forwarded. Invalid responses fail closed. No change to legacy NoteAsk or X-Rag:1. Model-family sampling presets beyond this structured deterministic mode are deferred.

Run the targeted validator tests on a Linux build host with `make test/execution-structured`. Structured rejection logs classify the failure without emitting model content: invalid_terminal, output_limit, completion_reason, invalid_message, invalid_schema, answer_limit, invalid_citations, allocation. The API still receives a generic PMR failure on rejected structured output.

## Workspace transcript replay

The optional server-side V1 field `workspaceHistory: true` permits complete alternating user/assistant pairs with knowledge providers and the existing user-question-only `conversationContext`. The latter remains bound to the exact retrieval query in provider grants. Chat is responsible for current session, caller, agent revision and prior-source authorization; PMR does not infer authorization from a message or the marker. Without the marker, grounded histories are rejected. Prior assistant messages are conversational data, never current evidence or grant authority. The model may resolve references and transform previously disclosed text; fresh source claims require fresh evidence. Old citation labels are not current source labels. Workspace follow-ups carrying history use the normal profile path (including concise); standalone concise grounding retains the structured validator. PMR reserves capacity for complete recent pairs while allowing evidence to fit, logs only the replayed pair count, and never reconstructs raw tool or reasoning traces.
