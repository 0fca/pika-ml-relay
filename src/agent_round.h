#ifndef PMR_AGENT_ROUND_H
#define PMR_AGENT_ROUND_H

#include <stdbool.h>
#include <stddef.h>
#include <json-c/json.h>

/* A single bounded native Ollama NDJSON exchange. Content and proposals remain
 * private until a terminal record has been received. Only typed thinking can
 * be sent to a caller-provided progress sink. */
typedef struct agent_round agent_round;
typedef bool (*agent_round_thinking)(void *context, const char *text);

agent_round *agent_round_new(bool thinking_enabled, agent_round_thinking sink, void *context);
/* Mixed native action rounds reject unexpected model message fields before normalization. */
void agent_round_require_closed_message(agent_round *round);
bool agent_round_feed(agent_round *round, const char *bytes, size_t length);
json_object *agent_round_finish(agent_round *round);
void agent_round_free(agent_round *round);

#endif
