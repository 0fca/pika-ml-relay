#include "plain_request.h"

#include <json-c/json.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static struct json_object *parse_object(const char *data, size_t length)
{
    if (!data || !length || length > INT_MAX || memchr(data, '\0', length))
        return NULL;

    struct json_tokener *tokener = json_tokener_new();
    if (!tokener) return NULL;
    json_tokener_set_flags(tokener, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    struct json_object *object = json_tokener_parse_ex(tokener, data, (int)length);
    size_t end = json_tokener_get_parse_end(tokener);
    bool valid = json_tokener_get_error(tokener) == json_tokener_success;
    json_tokener_free(tokener);

    while (end < length && strchr(" \t\r\n", data[end])) end++;
    if (!valid || end != length || !json_object_is_type(object, json_type_object)) {
        json_object_put(object);
        return NULL;
    }
    return object;
}

/* Null and empty arrays are harmless placeholders from existing clients. */
static bool nonempty_field(struct json_object *object, const char *name)
{
    struct json_object *value = NULL;
    if (!json_object_object_get_ex(object, name, &value) || !value)
        return false;
    return !json_object_is_type(value, json_type_array) ||
        json_object_array_length(value) != 0;
}

static bool tool_message(struct json_object *message)
{
    struct json_object *role = NULL;
    return (json_object_object_get_ex(message, "role", &role) &&
            json_object_is_type(role, json_type_string) &&
            json_object_get_string_len(role) == 4 &&
            memcmp(json_object_get_string(role), "tool", 4) == 0) ||
        nonempty_field(message, "tool_calls") || nonempty_field(message, "tools");
}

bool pmr_plain_request(const char *data, size_t length, char **output)
{
    if (!output) return false;
    *output = NULL;
    struct json_object *object = parse_object(data, length);
    if (!object) return false;

    struct json_object *messages = NULL;
    bool valid = !nonempty_field(object, "tools") &&
        !nonempty_field(object, "tool_calls") &&
        json_object_object_get_ex(object, "messages", &messages) &&
        json_object_is_type(messages, json_type_array);

    if (valid) {
        json_object_object_del(object, "tools");
        json_object_object_del(object, "tool_calls");
        for (size_t i = 0; i < json_object_array_length(messages); i++) {
            struct json_object *message = json_object_array_get_idx(messages, i);
            if (!json_object_is_type(message, json_type_object) || tool_message(message)) {
                valid = false;
                break;
            }
            json_object_object_del(message, "tool_calls");
            json_object_object_del(message, "tools");
        }
    }

    if (valid) {
        const char *encoded = json_object_to_json_string_ext(object, JSON_C_TO_STRING_PLAIN);
        if (encoded) {
            size_t size = strlen(encoded) + 1;
            *output = malloc(size);
            if (*output) memcpy(*output, encoded, size);
        }
    }
    json_object_put(object);
    return *output != NULL;
}

bool pmr_plain_response_has_tools(const char *data, size_t length)
{
    struct json_object *object = parse_object(data, length);
    if (!object) return false;
    struct json_object *message = NULL;
    bool has_tools = tool_message(object) ||
        (json_object_object_get_ex(object, "message", &message) &&
         json_object_is_type(message, json_type_object) && tool_message(message));
    json_object_put(object);
    return has_tools;
}
