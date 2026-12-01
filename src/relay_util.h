#ifndef PMR_RELAY_UTIL_H
#define PMR_RELAY_UTIL_H

#include <stdbool.h>
#include "fiobj.h"

bool download_tool(const char *tool_url, const char *name, const char *token);
bool supports_tools(char* model);
void extract_model(char** model, char* request);
void load_models_from_ollama(void);
void load_tool_support_from_config(FIOBJ config);
FIOBJ get_models_json(void);

#endif
