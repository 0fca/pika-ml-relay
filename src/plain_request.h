#ifndef PMR_PLAIN_REQUEST_H
#define PMR_PLAIN_REQUEST_H

#include <stdbool.h>
#include <stddef.h>

/* Validate and normalize a tool-free Ollama request. Caller frees output. */
bool pmr_plain_request(const char *data, size_t length, char **output);

/* Detect tool-bearing complete JSON responses on inference-only routes. */
bool pmr_plain_response_has_tools(const char *data, size_t length);

#endif
