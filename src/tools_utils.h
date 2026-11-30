#ifndef PMR_TOOLS_UTILS_H
#define PMR_TOOLS_UTILS_H
#include <stdbool.h>
#include <stddef.h>
#include "fiobj.h"
bool execute_tool_argv(const char *engine, const char *name, char *const args[], char *output, size_t capacity);
bool execute_model_tool(const char *engine, const char *name, FIOBJ arguments,
                        const char *token, const char *bucket, bool requires_auth,
                        char *output, size_t capacity);
#endif
