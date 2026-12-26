#include "agent_round.h"
#include "agent_tools.h"

#include <string.h>
#include <stdlib.h>

#define RECORD_LIMIT (64U * 1024U)
#define ROUND_WIRE_LIMIT (4U * 1024U * 1024U)
#define TEXT_LIMIT (64U * 1024U)

struct agent_round {
    char line[RECORD_LIMIT + 1];
    char content[TEXT_LIMIT + 1];
    size_t line_length, content_length, thinking_length, wire_length;
    bool thinking_enabled, failed, done, closed_message;
    agent_round_thinking sink;
    void *context;
    json_object *calls, *terminal;
};

static bool field(json_object *obj, const char *key, json_object **value)
{
    return json_object_object_get_ex(obj, key, value);
}

static const char *string(json_object *value)
{
    if (!json_object_is_type(value, json_type_string)) return NULL;
    const char *text = json_object_get_string(value);
    return strlen(text) == (size_t)json_object_get_string_len(value) ? text : NULL;
}

agent_round *agent_round_new(bool thinking_enabled, agent_round_thinking sink, void *context)
{
    agent_round *round = calloc(1, sizeof(*round));
    if (round) {
        round->thinking_enabled = thinking_enabled;
        round->sink = sink;
        round->context = context;
    }
    return round;
}

void agent_round_require_closed_message(agent_round *round)
{
    if (round) round->closed_message = true;
}

static bool append_content(agent_round *round, json_object *message)
{
    json_object *value;
    if (field(message, "content", &value)) {
        const char *text = string(value);
        if (!text || strlen(text) > TEXT_LIMIT - round->content_length) return false;
        size_t length = strlen(text);
        memcpy(round->content + round->content_length, text, length);
        round->content_length += length;
    }
    if (field(message, "thinking", &value)) {
        const char *text = string(value);
        if (!text || strlen(text) > TEXT_LIMIT - round->thinking_length) return false;
        if (*text && (!round->thinking_enabled || !round->sink || !round->sink(round->context, text)))
            return false;
        round->thinking_length += strlen(text);
    }
    return true;
}

static bool collect_proposal(agent_round *round, json_object *message)
{
    json_object *calls;
    if (!field(message, "tool_calls", &calls)) return true;
    if (!json_object_is_type(calls, json_type_array)) return false;
    size_t count = json_object_array_length(calls);
    if (!count) return true;
    /* Native Ollama returns an object-valued, complete function proposal.
       Never concatenate fragments or accept two proposals in a single round. */
    if (count != 1 || round->calls) return false;
    round->calls = json_object_get(calls);
    return true;
}

static bool record(agent_round *round)
{
    if (round->line_length && round->line[round->line_length - 1] == '\r') --round->line_length;
    if (!round->line_length) return true;
    if (round->done) return false;
    json_object *root = agent_tool_parse(round->line, round->line_length);
    json_object *message, *role, *done, *ignored;
    bool ok = root && !field(root, "error", &ignored) && !field(root, "tool_calls", &ignored) &&
        field(root, "message", &message) && json_object_is_type(message, json_type_object) &&
        field(message, "role", &role) && string(role) && !strcmp(string(role), "assistant") &&
        !field(message, "tools", &ignored) && field(root, "done", &done) &&
        json_object_is_type(done, json_type_boolean) &&
        collect_proposal(round, message) && append_content(round, message);
    if (ok && round->closed_message) {
        json_object_object_foreach(message, key, value) {
            (void)value;
            if (strcmp(key, "role") && strcmp(key, "content") &&
                strcmp(key, "thinking") && strcmp(key, "tool_calls")) ok = false;
        }
    }
    if (ok && json_object_get_boolean(done)) {
        round->terminal = json_object_get(root);
        round->done = true;
    }
    json_object_put(root);
    return ok;
}

bool agent_round_feed(agent_round *round, const char *bytes, size_t length)
{
    if (!round || round->failed) return false;
    if (length > ROUND_WIRE_LIMIT - round->wire_length) {
        round->failed = true;
        return false;
    }
    round->wire_length += length;
    for (size_t i = 0; i < length; ++i) {
        if (bytes[i] == '\n') {
            if (!record(round)) { round->failed = true; return false; }
            round->line_length = 0;
        } else {
            if (round->line_length == RECORD_LIMIT) { round->failed = true; return false; }
            round->line[round->line_length++] = bytes[i];
        }
    }
    return true;
}

json_object *agent_round_finish(agent_round *round)
{
    if (!round || round->failed || (round->line_length && !record(round)) || !round->done) return NULL;
    json_object *result = json_object_new_object(), *message = json_object_new_object();
    json_object_object_add(message, "role", json_object_new_string("assistant"));
    json_object_object_add(message, "content", json_object_new_string_len(round->content, (int)round->content_length));
    if (round->calls) json_object_object_add(message, "tool_calls", json_object_get(round->calls));
    json_object_object_add(result, "message", message);
    const char *fields[] = {"done", "done_reason", "eval_count", "prompt_eval_count", "prompt_eval_duration", "eval_duration", "load_duration"};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        json_object *value;
        if (field(round->terminal, fields[i], &value)) json_object_object_add(result, fields[i], json_object_get(value));
    }
    return result;
}

void agent_round_free(agent_round *round)
{
    if (!round) return;
    json_object_put(round->calls);
    json_object_put(round->terminal);
    free(round);
}
