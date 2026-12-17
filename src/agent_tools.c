#define _GNU_SOURCE
#include "main.h"
#include "agent_tools.h"
#include "ptr_client.h"

#include <ctype.h>
#include <limits.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>

#define ROUND_BYTES (64U * 1024U)
#define CONTEXT_RESERVE 512U

static json_object *field(json_object *object, const char *key)
{
    json_object *value = NULL;
    return json_object_is_type(object, json_type_object) &&
        json_object_object_get_ex(object, key, &value) ? value : NULL;
}

static bool has(json_object *object, const char *key)
{
    json_object *value = NULL;
    return json_object_is_type(object, json_type_object) &&
        json_object_object_get_ex(object, key, &value);
}

static const char *string(json_object *value)
{
    if (!json_object_is_type(value, json_type_string)) return NULL;
    const char *s = json_object_get_string(value);
    return strlen(s) == (size_t)json_object_get_string_len(value) ? s : NULL;
}

static bool equals(json_object *value, const char *expected)
{
    const char *s = string(value);
    return s && !strcmp(s, expected);
}

static int integer(json_object *value, int min, int max)
{
    if (!json_object_is_type(value, json_type_int)) return -1;
    int64_t n = json_object_get_int64(value);
    return n >= min && n <= max ? (int)n : -1;
}

bool agent_tool_scope_valid(json_object *scope)
{
    return json_object_is_type(scope, json_type_object) &&
        json_object_object_length(scope) == 3 &&
        equals(field(scope, "mode"), "readOnly") &&
        equals(field(scope, "toolId"), AGENT_TOOL_ID) &&
        integer(field(scope, "toolVersion"), 1, 1) == 1;
}

json_object *agent_tool_schema(void)
{
    return json_tokener_parse("[{\"type\":\"function\",\"function\":{"
        "\"name\":\"" AGENT_TOOL_NAME "\","
        "\"description\":\"Count UTF-8 bytes, Unicode code points and LF-delimited lines in supplied text. Read-only; no external access.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}},"
        "\"required\":[\"text\"],\"additionalProperties\":false}}}]");
}

/* json-c validates syntax first. Walk the valid JSON lexemes to reject
 * duplicate decoded member names (including escaped aliases and NUL keys). */
typedef struct { const char *p, *end; } cursor;

static void whitespace(cursor *c)
{
    while (c->p < c->end && strchr(" \r\n\t", *c->p)) c->p++;
}

static bool quoted(cursor *c)
{
    if (c->p == c->end || *c->p++ != '"') return false;
    while (c->p < c->end) {
        char ch = *c->p++;
        if (ch == '"') return true;
        if (ch == '\\') {
            if (c->p == c->end) return false;
            c->p++;
        }
    }
    return false;
}

static bool unique_value(cursor *c, unsigned depth)
{
    whitespace(c);
    if (c->p == c->end || depth > 24) return false;
    if (*c->p == '"') return quoted(c);
    if (*c->p != '{' && *c->p != '[') {
        const char *start = c->p;
        while (c->p < c->end && !strchr(",]} \t\r\n", *c->p)) c->p++;
        return c->p != start;
    }
    bool object = *c->p++ == '{';
    char close = object ? '}' : ']';
    json_object *keys = object ? json_object_new_object() : NULL;
    bool ok = !object || keys;
    whitespace(c);
    if (ok && c->p < c->end && *c->p == close) { c->p++; goto done; }
    while (ok && c->p < c->end) {
        if (object) {
            const char *start = c->p;
            if (!quoted(c)) { ok = false; break; }
            char *raw = strndup(start, (size_t)(c->p - start));
            json_object *key = raw ? json_tokener_parse(raw) : NULL;
            free(raw);
            const char *name = string(key);
            if (!name || has(keys, name) ||
                json_object_object_add(keys, name, json_object_new_boolean(true)) != 0) ok = false;
            json_object_put(key);
            whitespace(c);
            if (!ok || c->p == c->end || *c->p++ != ':') { ok = false; break; }
        }
        if (!unique_value(c, depth + 1)) { ok = false; break; }
        whitespace(c);
        if (c->p == c->end) { ok = false; break; }
        if (*c->p == close) { c->p++; goto done; }
        if (*c->p++ != ',') { ok = false; break; }
        whitespace(c);
    }
    ok = false;
done:
    json_object_put(keys);
    return ok;
}

json_object *agent_tool_parse(const char *data, size_t length)
{
    if (!data || !length || length > INT_MAX || memchr(data, 0, length)) return NULL;
    json_tokener *tok = json_tokener_new_ex(24);
    if (!tok) return NULL;
    json_tokener_set_flags(tok, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    json_object *value = json_tokener_parse_ex(tok, data, (int)length);
    bool ok = json_tokener_get_error(tok) == json_tokener_success;
    json_tokener_free(tok);
    cursor c = {data, data + length};
    ok = ok && json_object_is_type(value, json_type_object) && unique_value(&c, 0);
    whitespace(&c);
    if (!ok || c.p != c.end) { json_object_put(value); return NULL; }
    return value;
}

int agent_tool_proposal(json_object *response, const char **text, size_t *length)
{
    *text = NULL;
    *length = 0;
    json_object *message = field(response, "message");
    if (has(response, "tool_calls") || !equals(field(message, "role"), "assistant") ||
        has(message, "tools")) return -1;
    if (!has(message, "tool_calls")) return 0;
    json_object *calls = field(message, "tool_calls");
    if (!json_object_is_type(calls, json_type_array)) return -1;
    size_t count = json_object_array_length(calls);
    if (count == 0) return 0;
    if (count != 1) return -1;
    json_object *call = json_object_array_get_idx(calls, 0), *fn = field(call, "function");
    if (!json_object_is_type(call, json_type_object) || !json_object_is_type(fn, json_type_object) ||
        json_object_object_length(call) != (has(call, "type") ? 2 : 1) ||
        (has(call, "type") && !equals(field(call, "type"), "function")) ||
        json_object_object_length(fn) != (has(fn, "index") ? 3 : 2) ||
        (has(fn, "index") && integer(field(fn, "index"), 0, 0) != 0) ||
        !equals(field(fn, "name"), AGENT_TOOL_NAME)) return -1;
    json_object *args = field(fn, "arguments");
    if (!json_object_is_type(args, json_type_object) || json_object_object_length(args) != 1) return -1;
    const char *s = string(field(args, "text"));
    if (!s || strlen(s) > PTR_FIXTURE_TEXT_MAX) return -1;
    *text = s;
    *length = strlen(s);
    return 1;
}

typedef struct {
    http_sse_s *sse;
    atomic_bool cancelled, finished;
} turn_state;

static void *watch_disconnect(void *arg)
{
    turn_state *turn = arg;
    while (!atomic_load(&turn->finished)) {
        if (http_sse2uuid(turn->sse) == -1) {
            atomic_store(&turn->cancelled, true);
            break;
        }
        struct timespec delay = {0, 25000000L};
        nanosleep(&delay, NULL);
    }
    return NULL;
}

typedef struct {
    char data[ROUND_BYTES + 1];
    size_t used;
} round_buffer;

static size_t receive(char *data, size_t size, size_t count, void *arg)
{
    round_buffer *buffer = arg;
    if (size && count > SIZE_MAX / size) return 0;
    size_t n = size * count;
    if (n > ROUND_BYTES - buffer->used) return 0;
    memcpy(buffer->data + buffer->used, data, n);
    buffer->used += n;
    return n;
}

static int progress(void *arg, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    turn_state *turn = arg;
    return atomic_load(&turn->cancelled);
}

static json_object *infer(json_object *request, turn_state *turn, int64_t deadline)
{
    int64_t now = ptr_mono_ms();
    if (now < 0 || deadline <= now || atomic_load(&turn->cancelled)) return NULL;
    round_buffer *buffer = calloc(1, sizeof(*buffer));
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/json");
    json_object *result = NULL;
    if (!buffer || !curl || !headers) goto cleanup;
    const char *body = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
    if (!body) goto cleanup;
#define SET(option, value) if (curl_easy_setopt(curl, option, value) != CURLE_OK) goto cleanup
#ifdef PMR_AGENT_TEST
    /* Only the separately compiled test driver may select its loopback mock. */
    SET(CURLOPT_URL, getenv("PMR_TEST_OLLAMA_URL"));
#else
    SET(CURLOPT_URL, OLLAMA_CHAT_ENDPOINT);
#endif
    SET(CURLOPT_HTTPHEADER, headers);
    SET(CURLOPT_POSTFIELDS, body);
    SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)strlen(body));
    SET(CURLOPT_WRITEFUNCTION, receive);
    SET(CURLOPT_WRITEDATA, buffer);
    SET(CURLOPT_XFERINFOFUNCTION, progress);
    SET(CURLOPT_XFERINFODATA, turn);
    SET(CURLOPT_NOPROGRESS, 0L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_CONNECTTIMEOUT_MS, 10000L);
    SET(CURLOPT_TIMEOUT_MS, (long)(deadline - now));
#undef SET
    long status = 0;
    if (curl_easy_perform(curl) == CURLE_OK &&
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK &&
        status == 200 && !atomic_load(&turn->cancelled))
        result = agent_tool_parse(buffer->data, buffer->used);
cleanup:
    if (curl) curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    free(buffer);
    return result;
}

static bool uuid(char out[PTR_ID_SIZE])
{
    unsigned char b[16];
    if (RAND_bytes(b, sizeof(b)) != 1) return false;
    b[6] = (b[6] & 15) | 64;
    b[8] = (b[8] & 63) | 128;
    snprintf(out, PTR_ID_SIZE,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return true;
}

static bool emit(turn_state *turn, const char *event, json_object *data)
{
    const char *body = json_object_to_json_string_ext(data, JSON_C_TO_STRING_PLAIN);
    return body && !atomic_load(&turn->cancelled) &&
        http_sse_write(turn->sse, .event = {.data = (char *)event, .len = strlen(event)},
            .data = {.data = (char *)body, .len = strlen(body)}) == 0;
}

static json_object *counts(ptr_stats stats)
{
    json_object *result = json_object_new_object();
    json_object_object_add(result, "utf8Bytes", json_object_new_int64(stats.utf8_bytes));
    json_object_object_add(result, "codePoints", json_object_new_int64(stats.code_points));
    json_object_object_add(result, "lineCount", json_object_new_int64(stats.line_count));
    return result;
}

static bool tool_event(turn_state *turn, int index, const char *status, json_object *result)
{
    json_object *event = json_object_new_object();
    json_object_object_add(event, "toolId", json_object_new_string(AGENT_TOOL_ID));
    json_object_object_add(event, "toolVersion", json_object_new_int(1));
    json_object_object_add(event, "call", json_object_new_int(index));
    json_object_object_add(event, "status", json_object_new_string(status));
    if (result) json_object_object_add(event, "result", json_object_get(result));
    bool ok = emit(turn, "tool-status", event);
    json_object_put(event);
    return ok;
}

static bool fits(json_object *request, int ctx, int remaining)
{
    const char *s = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
    return s && ctx > remaining + (int)CONTEXT_RESERVE &&
        strlen(s) <= (size_t)(ctx - remaining - CONTEXT_RESERVE);
}

/* Retain only the validated call, never arbitrary model fields or reasoning. */
static void append_call(json_object *messages, const char *text, size_t length)
{
    json_object *assistant = json_object_new_object(), *calls = json_object_new_array();
    json_object *call = json_object_new_object(), *fn = json_object_new_object();
    json_object *args = json_object_new_object();
    json_object_object_add(args, "text", json_object_new_string_len(text, (int)length));
    json_object_object_add(fn, "name", json_object_new_string(AGENT_TOOL_NAME));
    json_object_object_add(fn, "arguments", args);
    json_object_object_add(call, "function", fn);
    json_object_array_add(calls, call);
    json_object_object_add(assistant, "role", json_object_new_string("assistant"));
    json_object_object_add(assistant, "content", json_object_new_string(""));
    json_object_object_add(assistant, "tool_calls", calls);
    json_object_array_add(messages, assistant);
}

static void append_result(json_object *messages, json_object *result)
{
    json_object *message = json_object_new_object();
    json_object_object_add(message, "role", json_object_new_string("tool"));
    json_object_object_add(message, "tool_name", json_object_new_string(AGENT_TOOL_NAME));
    json_object_object_add(message, "content", json_object_new_string(
        json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN)));
    json_object_array_add(messages, message);
}

bool agent_tools_run(const char *prepared, http_sse_s *sse, long remaining_ms)
{
    bool ok = false;
    json_object *request = agent_tool_parse(prepared, strlen(prepared)), *response = NULL;
    json_object *options = field(request, "options"), *messages = field(request, "messages");
    int ctx = integer(field(options, "num_ctx"), 2048, 32768);
    int remaining = integer(field(options, "num_predict"), 128, 8192), evaluated = 0;
    int64_t now = ptr_mono_ms(), deadline = now + remaining_ms;
    ptr_config config;
    char correlation[PTR_ID_SIZE];
    turn_state turn = {.sse = sse};
    atomic_init(&turn.cancelled, false);
    atomic_init(&turn.finished, false);
    pthread_t watcher;
    if (!request || ctx < 0 || remaining < 0 || now < 0 || remaining_ms <= 0 ||
        !json_object_is_type(messages, json_type_array) ||
        ptr_config_init(&config) != PTR_OK || !uuid(correlation) ||
        pthread_create(&watcher, NULL, watch_disconnect, &turn) != 0) goto cleanup;

    ptr_status status = ptr_discover(&config, deadline, &turn.cancelled);
    if (status != PTR_OK) goto stop;

    for (int calls = 0; calls <= AGENT_TOOL_MAX_CALLS; calls++) {
        if (remaining < 1 || atomic_load(&turn.cancelled) || ptr_mono_ms() >= deadline) break;
        json_object_object_add(options, "num_predict", json_object_new_int(remaining));
        /* No fourth capability is advertised. A fourth proposal is still rejected. */
        if (calls == AGENT_TOOL_MAX_CALLS) json_object_object_del(request, "tools");
        if (!fits(request, ctx, remaining)) break;
        response = infer(request, &turn, deadline);
        if (!response || has(response, "error") ||
            !json_object_is_type(field(response, "done"), json_type_boolean) ||
            !json_object_get_boolean(field(response, "done")) ||
            !equals(field(response, "done_reason"), "stop")) break;
        int used = integer(field(response, "eval_count"), 1, remaining);
        if (used < 0) break;
        remaining -= used;
        evaluated += used;
        const char *text = NULL;
        size_t length = 0;
        int proposal = agent_tool_proposal(response, &text, &length);
        if (proposal < 0) break;
        if (!proposal) {
            const char *answer = string(field(field(response, "message"), "content"));
            const char *thinking = string(field(field(response, "message"), "thinking"));
            if (!answer || !*answer || (thinking && *thinking)) break;
            json_object *frame = json_object_new_object(), *message = json_object_new_object();
            json_object_object_add(message, "role", json_object_new_string("assistant"));
            json_object_object_add(message, "content", json_object_new_string(answer));
            json_object_object_add(frame, "message", message);
            json_object_object_add(frame, "done", json_object_new_boolean(true));
            json_object_object_add(frame, "done_reason", json_object_new_string("stop"));
            json_object_object_add(frame, "eval_count", json_object_new_int(evaluated));
            ok = emit(&turn, "usermessage-chk", frame);
            json_object_put(frame);
            break;
        }
        if (calls == AGENT_TOOL_MAX_CALLS || remaining < 128) break;
        append_call(messages, text, length);
        /* Reserve room for maximum result and message wrapper before dispatch. */
        if (!fits(request, ctx, remaining + 256)) break;
        char id[PTR_ID_SIZE];
        if (!uuid(id) || !tool_event(&turn, calls + 1, "running", NULL)) break;
        ptr_stats stats;
        status = ptr_execute_fixture(&config, id, correlation, text, length,
            deadline, &turn.cancelled, &stats);
        if (status != PTR_OK) {
            /* No retry. Independent bounded cancellation after ambiguous transport failure. */
            if (status == PTR_TIMEOUT || status == PTR_CANCELLED || status == PTR_TRANSPORT) {
                int64_t cancel_now = ptr_mono_ms();
                if (cancel_now >= 0) (void)ptr_cancel(&config, id, cancel_now + 1000, NULL);
            }
            (void)tool_event(&turn, calls + 1, "failed", NULL);
            log_warn("M3 tool invocation failed: %s", ptr_status_name(status));
            break;
        }
        json_object *result = counts(stats);
        append_result(messages, result);
        bool sent = tool_event(&turn, calls + 1, "completed", result);
        json_object_put(result);
        json_object_put(response);
        response = NULL;
        if (!sent) break;
    }
stop:
    atomic_store(&turn.finished, true);
    pthread_join(watcher, NULL);
cleanup:
    json_object_put(response);
    json_object_put(request);
    return ok;
}
