#ifndef PMR_AGENT_TOOLS_H
#define PMR_AGENT_TOOLS_H

#include <stdbool.h>
#include <stddef.h>
#include <json-c/json.h>
#include "http.h"

#define AGENT_TOOL_MAX_CALLS 3
#define AGENT_TOOL_ALIAS_SIZE 40

bool agent_tool_scope_valid(json_object *scope);
bool agent_tool_memory_valid(json_object *memory, json_object *scope);
bool agent_tool_catalog_valid(json_object *root);
void agent_tools_catalog_http(http_s *h);
/* Strict JSON, including duplicate-key rejection. Caller owns the result. */
json_object *agent_tool_parse(const char *data, size_t length);
/* 0: no proposal, 1: one approved proposal, -1: invalid. Text is borrowed. */
int agent_tool_proposal(json_object *response, json_object *selected, json_object **entry, json_object **arguments, char alias[AGENT_TOOL_ALIAS_SIZE]);
/* Worker thread only; emits only sanitized SSE events and a terminal answer.
 * Optional failure_code receives a fixed, content-free reason on budget exhaustion. */
bool agent_tools_run(const char *prepared, http_sse_s *sse, long remaining_ms, const char **failure_code);

#endif
