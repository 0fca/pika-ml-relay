#ifndef PMR_AGENT_TOOLS_H
#define PMR_AGENT_TOOLS_H

#include <stdbool.h>
#include <stddef.h>
#include <json-c/json.h>
#include "http.h"

#define AGENT_TOOL_ID "fixture.text_stats"
#define AGENT_TOOL_NAME "fixture_text_stats_v1"
#define AGENT_TOOL_MAX_CALLS 3

bool agent_tool_scope_valid(json_object *scope);
json_object *agent_tool_schema(void);
/* Strict JSON, including duplicate-key rejection. Caller owns the result. */
json_object *agent_tool_parse(const char *data, size_t length);
/* 0: no proposal, 1: one approved proposal, -1: invalid. Text is borrowed. */
int agent_tool_proposal(json_object *response, const char **text, size_t *length);
/* Worker thread only; emits only sanitized SSE events and a terminal answer. */
bool agent_tools_run(const char *prepared, http_sse_s *sse, long remaining_ms);

#endif
