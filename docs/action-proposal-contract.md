# M3.3.1 — PMR built-in action proposal wire contract

Default off: set PMR_ACTION_PROPOSALS_ENABLED=1 only in a controlled integration environment. The authenticated Execution V1 request may include an exact actionScope object:
```json
{"mode":"proposalOnly","capabilities":["note.create.v1"]}
```
The scope requires workspaceHistory=true, think=false, no toolScope, no retrievalMode, no executionMemory, and no required tool execution. Existing pre-inference authorized evidence and bounded history may be used. No PTR discovery/dispatch, deferred retrieval, external actions, or target credentials. Omit the scope entirely for legacy and ordinary Workspace requests.

PMR advertises one native Ollama function note_create_v1, mapped to note.create.v1. It requests one non-stream native model exchange, buffers the complete bounded response, and rejects textual simulation, answer text, multiple calls, unknown aliases, malformed arguments, output limit/invalid accounting, thinking output and non-stop completion. Title/content are the sole keys, 120/8192 UTF-8 bytes, with no control characters except body CR/LF/TAB. Chat independently validates exact canonical eligibility, scope and payload. The model never sees an action target or write credential.

After the usual knowledge-sources metadata, success emits exactly one action-proposal event containing:
```json
{"actionId":"note.create.v1","arguments":{"title":"Meeting notes","content":"Plain text body"}}
```
Then usermessage-chk contains message.role=assistant, message.content="", done=true, done_reason=action_proposal, eval_count from the validated model terminal. This is a proposal terminal, not an ordinary answer, approval, execution receipt or write success. On failure no usable proposal is released; callers must discard incomplete or conflicting sequences. No content/arguments in logs. The caller must not forward proposal frames to UI or history until live authorization and durable pending state are implemented.

Integration flag is separate from Chat's global Actions policy. No ordinary user-facing Workspace route is wired to this scope in M3.3.1. No note.create handler executes anything. M3.3.2 target idempotency, M3.3.3 confirmation persistence and M3.3.4 operator acceptance are prerequisites for user-facing activation. Deploy compatible PMR first, keep both flags off; rollback by omitting actionScope and disabling the PMR gate.
