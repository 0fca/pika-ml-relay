#ifndef PMR_EXECUTION_H
#define PMR_EXECUTION_H
#include "http.h"
#include <stdbool.h>
#include <stddef.h>
#include <json-c/json.h>

#define EXECUTION_BODY_LIMIT (256U * 1024U)
#define EXECUTION_RESPONSE_LIMIT (8U * 1024U * 1024U)
#define EXECUTION_SESSION_PREFIX "exec-"

bool execution_enabled(void);
bool execution_authenticate(http_s *h);
bool execution_session_id(const char *id);
bool execution_reserved_id(const char *id);
bool execution_register(http_sse_s *sse);
void execution_unregister(http_sse_s *sse);
void execution_handle_post(http_s *h);
bool execution_validate(const char *body, size_t length);
char *execution_prepare(const char *body, size_t length, http_sse_s *sse, long *remaining_ms, bool *structured, size_t *source_count, bool *tool_mode, bool *action_mode);
json_object *execution_grounded_system(json_object *root, bool tools_available);
json_object *execution_workspace_result_system(json_object *root, bool retrieved, bool tools_available);
void execution_workspace_sampling(json_object *root, json_object *options, bool selecting);
json_object *execution_deferred_retrieve(json_object *root, http_sse_s *sse, long remaining_ms);
/* Returns an owned, normalized terminal frame only for a valid structured answer. */
char *execution_structured_answer(const char *body, size_t length, size_t source_count);
bool start_execution_stream(http_sse_s *sse, const char *request);
void execution_release_slot(void);
#endif
