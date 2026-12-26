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

## M3.3.4a — mixed native proposal routing (PMR development stage)

The existing proposalOnly wire contract is unchanged. The new exact optional
scope is:

```json
{"actionScope":{"mode":"agentic","capabilities":["note.create.v1"]}}
```

This scope requires **both** PMR_ACTION_PROPOSALS_ENABLED=1 and
PMR_AGENTIC_ACTION_PROPOSALS_ENABLED=1, workspaceHistory=true, think=false,
and no required Tool or required RAG execution. The second default-off switch
allows rollback of the new mixed inference path without disabling the qualified
isolated proposal pilot. Omit the scope for all legacy/read-only callers; old PMR
versions reject the new scope rather than silently treating it as permission.

In agentic scope the existing bounded agent loop can answer normally, run
query-bound retrieval (onDemand), invoke existing pinned read-only PTR
capabilities, or emit a native proposal. The native schema is appended separately
from discovered PTR schemas; it never becomes a catalog entry, PTR invocation,
tool-status or execution receipt. A factual search may be followed by a native
Note proposal; PTR search/compute sequencing retains existing restrictions.
Existing history and allowed executionMemory remain server-authorized. A
native proposal spends a capability slot and the already bounded round/output
allocation, and terminates the turn (no synthetic tool result / extra round).
Calls after exhausted limits, multiple native calls, duplicate call IDs, malformed
arguments, mixed prose and proposal, unexpected message fields, thinking
output, and textual simulated native JSON are rejected. The precise same
proposal validator, action-proposal event and empty done_reason=action_proposal
terminal as proposalOnly are reused. The terminal eval_count is the sum of
charged rounds. Ordinary answer terminal is unchanged. Metadata precedes a
terminal proposal; an incomplete sequence is not an accepted proposal.

The action scope is not a user authorization token; Chat must determine
eligibility from live identity, agent revision, selected bucket and independent
resource permissions. **This PMR change alone does not integrate the ordinary
Workspace route.** Chat must independently parse the alternative terminal,
reauthorize relevant evidence and tools, persist exactly one immutable Pending
with the existing action store, and show existing explicit review. No automatic
confirmation/reconciliation or target write in PMR. Keep mixed switch disabled
in all operational deployments until API/FE integration and qualification.
No permission change to PTR, Note API, Core, NoteAsk, X-Rag or legacy Note CRUD.

Local regression: complete agent-loop mock matrix (including native-only,
normal answer, search-to-proposal, PTR-to-proposal, duplicate ID, mixed text,
malformed/extra fields, textual simulation, thinking, truncation and gate-off).
Unit contracts added; full CI remains required on the pinned Docker toolchain.
