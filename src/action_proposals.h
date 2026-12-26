#ifndef PMR_ACTION_PROPOSALS_H
#define PMR_ACTION_PROPOSALS_H
#include <stdbool.h>
#include <json-c/json.h>

#define PMR_ACTION_ID "note.create.v1"
#define PMR_ACTION_ALIAS "note_create_v1"
#define PMR_ACTION_RECORD_LIMIT (64U * 1024U)

bool action_proposals_enabled(void);
bool action_scope_valid(json_object *scope);
bool action_agentic_enabled(void);
bool action_agentic_scope_valid(json_object *scope);
const char *action_agentic_policy(void);
/* Owned native Ollama definitions; no scope, credentials, or endpoint. */
json_object *action_native_schema(void);
/* Owned wire event; NULL for any malformed, incomplete or non-native proposal.
 * A success is only a proposal, never a tool result or execution receipt. */
json_object *action_proposal_result(json_object *response, int output_limit);
#endif
