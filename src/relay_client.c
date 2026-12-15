#include "main.h"
#include "execution.h"
#include <openssl/crypto.h>
#include <stdint.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <curl/curl.h>
#include <curl/easy.h>
#include <pthread.h>

// Per-request context — replaces former static globals to support concurrent sessions.
typedef struct {
    char *req_handle;
    bool rag_request;
    http_sse_s *hssi;
    char *user_token;
    char *bucket_id;
    FIOBJ session_container;
    volatile intptr_t fd;
} relay_context_t;

fio_lock_i lock, redis_lock, dwn_lock;

void is_tool_header_present(http_s *h, char **toolname)
{
    FIOBJ headers = h->headers;
    FIOBJ r = http_req2str(h);
    FIOBJ tool_header_key = fiobj_str_new("x-tool", 6);
    int is_present = fiobj_hash_haskey(headers, tool_header_key);
    log_debug("TOOL-HDR: %d", is_present);
    if (is_present)
    {
        FIOBJ tool_header_value = fiobj_hash_get(headers, tool_header_key);
        if (fiobj_type_is(tool_header_value, FIOBJ_T_STRING) == 1)
        {
            char *tool_header_value_str = fiobj_obj2cstr(tool_header_value).data;
            log_debug("TOOL-HDR-VAL: %s", tool_header_value_str);
            *toolname = malloc(strlen(tool_header_value_str) + 1);
            if (*toolname != NULL)
            {
                strcpy(*toolname, tool_header_value_str);
                log_debug("TOOL-NAME-R: %s", *toolname);
            }
            else
            {
                log_error("MEM-ALLOC-FAIL");
            }
        }
        // Don't free tool_header_value — it's a reference into the headers hash (not dup'd)
    }
    fiobj_free(tool_header_key);
}

static bool handle_tool_calls_from_response(const char *response_data, size_t response_len, relay_context_t *ctx);
char* extract_header(http_s *h, char *header_name, size_t header_name_len);

static relay_context_t *ctx_from_udata(http_s *h) {
    FIOBJ container = *((FIOBJ *)h->udata);
    return (relay_context_t *)fiobj_ptr_unwrap(
        fiobj_hash_get(container, fiobj_str_new("ctx", 3)));
}

void *parse_chunked_response(void *arg)
{
    relay_context_t *ctx = (relay_context_t *)arg;
    char *ptid = malloc(16);
    sprintf(ptid, "%s", "chunked_handler");
    char *buffer = calloc(CHUNK_BUFFER_SIZE, 1);
    if (!buffer) {
        log_error("Failed to allocate chunk buffer");
        return ptid;
    }
    ssize_t len = 0;

    while (true)
    {
        len = fio_read(ctx->fd, buffer, CHUNK_BUFFER_SIZE);
        if (len > 0)
        {
            char *buffcpy = malloc(len + 1);
            memcpy(buffcpy, buffer, len);
            buffcpy[len] = '\0';
            char *buffcpy_orig = buffcpy;
            if (ctx->hssi != NULL)
            {
                char *read = NULL;
                while ((read = read_until_delim(&buffcpy, '{', '\r')) != NULL)
                {

                    if (!ctx->rag_request && contains_substring(read, "\"tool_calls\"") &&
                        handle_tool_calls_from_response(read, strlen(read), ctx))
                    {
                        log_debug("HTTP-RELAY::STREAM::TOOL_CALLS detected");
                        log_debug("HTTP-RELAY::STREAM::HALT (tool call handled)");
                        free(read);
                        free(buffcpy_orig);
                        free(buffer);
                        return ptid;
                    }
                    http_sse_write(ctx->hssi, .id = {.data = ctx->hssi->udata, .len = strlen(ctx->hssi->udata)}, .data = {.data = read, .len = strlen(read)}, .event = {.data = "usermessage-chk", .len = 15});
                    free(read);
                }

            }
            free(buffcpy_orig);
            memset(buffer, 0, CHUNK_BUFFER_SIZE);
        }
        else if (len < 0)
        {
            log_debug("HTTP-RELAY::STREAM::CONNECTION_CLOSED");
            break;
        }
        else
        {
            usleep(1000);
        }
    }
    free(buffer);
    return ptid;
}

/* Borrowed value; the temporary lookup key is released immediately. */
static FIOBJ field(FIOBJ obj, const char *name)
{
    if (fiobj_type_is(obj, FIOBJ_T_HASH) != 1) return FIOBJ_INVALID;
    FIOBJ key = fiobj_str_new(name, strlen(name));
    FIOBJ value = fiobj_hash_get(obj, key);
    fiobj_free(key);
    return value;
}

static void put_field(FIOBJ obj, const char *name, FIOBJ value)
{
    FIOBJ key = fiobj_str_new(name, strlen(name));
    fiobj_hash_set(obj, key, value);
    fiobj_free(key);
}

static const char *string_field(FIOBJ obj, const char *name)
{
    FIOBJ value = field(obj, name);
    return fiobj_type_is(value, FIOBJ_T_STRING) == 1 ? fiobj_obj2cstr(value).data : NULL;
}

static bool parse_full_json(const char *data, size_t length, FIOBJ *out)
{
    size_t consumed = fiobj_json2obj(out, data, length);
    if (*out == FIOBJ_INVALID || !consumed || consumed > length) return false;
    while (consumed < length && strchr(" \r\n\t", data[consumed]) && data[consumed]) consumed++;
    return consumed == length;
}

static int emit_tool_event(relay_context_t *ctx, const char *type, const char *data, size_t length)
{
    return http_sse_write(ctx->hssi, .event = {.data = (char *)type, .len = strlen(type)},
                          .data = {.data = (char *)data, .len = length});
}

static void tool_error(relay_context_t *ctx, const char *message)
{
    emit_tool_event(ctx, CTL_MSG, message, strlen(message));
    log_warn("Tool orchestration failed.");
}

/* Only tools actually advertised to the model for this invocation may run. */
static FIOBJ resolve_tool(FIOBJ request, FIOBJ session, const char *name)
{
    FIOBJ advertised = field(request, "tools");
    FIOBJ registered = field(session, "cmds");
    if (!name || !*name || fiobj_type_is(advertised, FIOBJ_T_ARRAY) != 1 ||
        fiobj_type_is(registered, FIOBJ_T_ARRAY) != 1) return FIOBJ_INVALID;
    bool allowed = false;
    for (size_t i = 0; i < fiobj_ary_count(advertised); i++) {
        const char *candidate = string_field(field(fiobj_ary_index(advertised, i), "function"), "name");
        if (candidate && strcmp(candidate, name) == 0) { allowed = true; break; }
    }
    if (!allowed) return FIOBJ_INVALID;
    for (size_t i = 0; i < fiobj_ary_count(registered); i++) {
        FIOBJ tool = fiobj_ary_index(registered, i);
        const char *candidate = string_field(tool, "name");
        if (candidate && strcmp(candidate, name) == 0) return tool;
    }
    return FIOBJ_INVALID;
}

#define MAX_TOOL_CALLS 8
#define TOOL_FOLLOWUP_LIMIT (1024U * 1024U)

typedef struct {
    char *data;
    size_t used;
} followup_buffer_t;

static size_t collect_followup(char *ptr, size_t size, size_t nmemb, void *udata)
{
    followup_buffer_t *b = udata;
    if (size && nmemb > (TOOL_FOLLOWUP_LIMIT - b->used) / size) return 0;
    size_t n = size * nmemb;
    memcpy(b->data + b->used, ptr, n);
    b->used += n;
    b->data[b->used] = '\0';
    return n;
}

static int followup_progress(void *udata, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    return http_sse2uuid((http_sse_s *)udata) == -1;
}

/* One follow-up for the entire batch, never mutate ctx->req_handle.
 * Preserve the legacy text/user-message and JSON/data-message contract. */
static bool send_tool_followup(relay_context_t *ctx, FIOBJ request)
{
    put_field(request, "stream", fiobj_false());
    FIOBJ options = field(request, "options");
    if (fiobj_type_is(options, FIOBJ_T_HASH) != 1) {
        put_field(request, "options", fiobj_hash_new());
        options = field(request, "options");
    }
    put_field(options, "temperature", fiobj_num_new(0));
    /* Further calls require an explicit future bounded multi-round workflow. */
    FIOBJ tools_key = fiobj_str_new("tools", 5);
    fiobj_hash_delete(request, tools_key);
    fiobj_free(tools_key);
    FIOBJ body = fiobj_obj2json(request, 0);
    fio_str_info_s payload = fiobj_obj2cstr(body);
    followup_buffer_t b = {.data = malloc(TOOL_FOLLOWUP_LIMIT + 1)};
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/json");
    bool ok = false;
    if (curl && b.data && headers && payload.data) {
        curl_easy_setopt(curl, CURLOPT_URL, OLLAMA_CHAT_ENDPOINT);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.data);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)payload.len);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect_followup);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &b);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 180L);
        curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, followup_progress);
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, ctx->hssi);
        long status = 0;
        CURLcode code = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        FIOBJ parsed = FIOBJ_INVALID;
        if (code == CURLE_OK && status == 200 && parse_full_json(b.data, b.used, &parsed) &&
            field(parsed, "error") == FIOBJ_INVALID) {
            const char *content = string_field(field(parsed, "message"), "content");
            if (content && *content)
                ok = emit_tool_event(ctx, USR_MSG, b.data, b.used) == 0;
            else {
                tool_error(ctx, "EMPTY RESP");
                ok = true; /* Error already emitted. */
            }
        }
        fiobj_free(parsed);
    }
    if (curl) curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    free(b.data);
    fiobj_free(body);
    return ok;
}

static bool handle_tool_calls_from_response(const char *response_data, size_t response_len, relay_context_t *ctx)
{
    if (ctx->rag_request) return false;
    FIOBJ response = FIOBJ_INVALID;
    if (!parse_full_json(response_data, response_len, &response)) {
        fiobj_free(response);
        return false;
    }
    FIOBJ message = field(response, "message");
    FIOBJ calls = field(message, "tool_calls");
    if (fiobj_type_is(calls, FIOBJ_T_ARRAY) != 1 || fiobj_ary_count(calls) == 0) {
        fiobj_free(response);
        return false;
    }
    FIOBJ request = FIOBJ_INVALID;
    if (!parse_full_json(ctx->req_handle, strlen(ctx->req_handle), &request) ||
        fiobj_ary_count(calls) > MAX_TOOL_CALLS ||
        fiobj_type_is(field(request, "messages"), FIOBJ_T_ARRAY) != 1) {
        tool_error(ctx, "Invalid or excessive tool calls");
        goto cleanup;
    }
    /* Validate the entire batch before executing any external operation. */
    for (size_t i = 0; i < fiobj_ary_count(calls); i++) {
        FIOBJ function = field(fiobj_ary_index(calls, i), "function");
        const char *name = string_field(function, "name");
        FIOBJ tool = resolve_tool(request, ctx->session_container, name);
        if (tool == FIOBJ_INVALID || !string_field(tool, "tool_engine") ||
            fiobj_type_is(field(function, "arguments"), FIOBJ_T_HASH) != 1 ||
            (field(tool, "requires_authorization") == fiobj_true() &&
             (!ctx->user_token || !*ctx->user_token))) {
            tool_error(ctx, "Unregistered, invalid or unauthorized tool call");
            goto cleanup;
        }
    }

    FIOBJ messages = field(request, "messages");
    fiobj_ary_push(messages, fiobj_dup(message));
    bool needs_followup = false;
    for (size_t i = 0; i < fiobj_ary_count(calls); i++) {
        FIOBJ function = field(fiobj_ary_index(calls, i), "function");
        const char *name = string_field(function, "name");
        FIOBJ tool = resolve_tool(request, ctx->session_container, name);
        if (http_sse2uuid(ctx->hssi) == -1) goto cleanup;
        emit_tool_event(ctx, CTL_MSG, "await tool call", 15);
        char *output = calloc(16384, 1);
        if (!output || !execute_model_tool(string_field(tool, "tool_engine"), name,
                field(function, "arguments"), ctx->user_token, ctx->bucket_id,
                field(tool, "requires_authorization") == fiobj_true(), output, 16384)) {
            free(output);
            tool_error(ctx, "Tool execution failed");
            goto cleanup;
        }
        size_t length = strlen(output);
        FIOBJ json = FIOBJ_INVALID;
        bool structured = parse_full_json(output, length, &json);
        fiobj_free(json);
        if (structured) emit_tool_event(ctx, DATA_MSG, output, length);
        else needs_followup = true;
        FIOBJ result = fiobj_hash_new();
        put_field(result, "role", fiobj_str_new("tool", 4));
        put_field(result, "name", fiobj_str_new(name, strlen(name)));
        put_field(result, "tool_name", fiobj_str_new(name, strlen(name)));
        put_field(result, "content", fiobj_str_new(output, length));
        fiobj_ary_push(messages, result);
        free(output);
    }
    if (needs_followup && !send_tool_followup(ctx, request))
        tool_error(ctx, "Tool follow-up inference failed");

cleanup:
    fiobj_free(request);
    fiobj_free(response);
    return true;
}

static void on_response(http_s *h)
{
    relay_context_t *ctx = ctx_from_udata(h);
    if (h->status_str == FIOBJ_INVALID)
    {
        h->method = fiobj_str_new("POST", 4);
        FIOBJ data_container = *((FIOBJ *)h->udata);
        FIOBJ session_container = fiobj_hash_get(data_container, fiobj_str_new("session_container", 17));
        char* toolname = fiobj_ptr_unwrap(fiobj_hash_get(data_container, fiobj_str_new("tool_name", 9)));
        ctx->session_container = fiobj_dup(session_container);
        char* token = fiobj_ptr_unwrap(fiobj_hash_get(data_container, fiobj_str_new("token", 5)));
        if (token != NULL) {
            ctx->user_token = strdup(token);
        }
        char* bucket_id = fiobj_ptr_unwrap(fiobj_hash_get(data_container, fiobj_str_new("bucket_id", 9)));
        if (bucket_id != NULL) {
            ctx->bucket_id = strdup(bucket_id);
        }
        log_debug("SESSION-CONT-KEY_COUNT: %d", fiobj_hash_count(ctx->session_container));
        ctx->hssi = (http_sse_s *)fiobj_ptr_unwrap(fiobj_hash_get(data_container, fiobj_str_new("hssi", 4)));
        if (fiobj_hash_count(ctx->session_container) > 0)
            apnd_syssec2req(ctx->session_container, &ctx->req_handle);
        char *model = malloc(MODEL_NAME_L);
        memset(model, 0, MODEL_NAME_L);
        extract_model(&model, ctx->req_handle);
        log_debug("Model: %s", model);
        if (!ctx->rag_request && (toolname != NULL || supports_tools(model) == true))
        {
            log_debug("%s supports tools (or tool explicitly requested: %s)", model, toolname);
            log_debug("TOOL-RQST: %s", toolname);

            apnd_toolsec2req(ctx->session_container, &ctx->req_handle, toolname, token);
        }
        char *is_stream_request = strstr(ctx->req_handle, "\"stream\":false");
        http_send_body(h, ctx->req_handle, strlen(ctx->req_handle));
        if (is_stream_request == NULL)
        {
            ctx->fd = http_hijack(h, NULL);
            fio_thread_new(&parse_chunked_response, ctx);
        }
        free(token);
        return;
    }

    log_debug("FD: %d", ctx->fd);

    fio_str_info_s ollama_res = fiobj_obj2cstr(h->body);
    if (ctx->hssi != NULL)
    {
        log_debug("%s", "ON-RESP :: HSSI ok, response received");
        if (!handle_tool_calls_from_response(ollama_res.data, strlen(ollama_res.data), ctx))
        {
            http_sse_write(ctx->hssi, .id = {.data = ctx->hssi->udata, .len = strlen(ctx->hssi->udata)}, .data = ollama_res, .event = {.data = USR_MSG, .len = strlen(USR_MSG)});
        }
    }
}

static void on_cached_session_get(fio_pubsub_engine_s *e, FIOBJ reply, void *container)
{
    if (reply == FIOBJ_INVALID)
    {
        log_error("RPLY-INVALID -> ABORT");
        return;
    }
    fio_str_info_s rsinfo = fiobj_obj2cstr(reply);
    log_debug("CACHE-OUT-LEN: %d", rsinfo.len);
    char *url_decode_dst = malloc(rsinfo.len);
    http_decode_url(url_decode_dst, rsinfo.data, rsinfo.len);
    replace_char(url_decode_dst, '+', ' ');
    fiobj_json2obj(container, url_decode_dst, strlen(url_decode_dst));
    free(url_decode_dst);
    fio_unlock(&redis_lock);
}


/* RAG has no tools or session memory. Let libcurl decode HTTP framing and
 * accumulate complete NDJSON records across arbitrary network reads. */
#define RAG_RECORD_LIMIT (1024U * 1024U)
typedef struct {
    http_sse_s *sse;
    char *request;
    char *line;
    size_t used;
    bool done;
    bool failed;
    bool execution;
    bool structured;
    size_t source_count;
    size_t output_bytes;
} rag_stream_t;

static int rag_emit(rag_stream_t *stream, const char *event, const char *data, size_t len)
{
    return http_sse_write(stream->sse, .event = {.data = (char *)event, .len = strlen(event)},
        .data = {.data = (char *)data, .len = len});
}

static bool rag_record(rag_stream_t *stream)
{
    while (stream->used && (stream->line[stream->used-1] == '\r' ||
           stream->line[stream->used-1] == ' ' || stream->line[stream->used-1] == '\t'))
        stream->used--;
    if (!stream->used) return true;
    stream->line[stream->used] = '\0';
    FIOBJ obj = FIOBJ_INVALID;
    size_t consumed = fiobj_json2obj(&obj, stream->line, stream->used);
    if (consumed != stream->used || fiobj_type(obj) != FIOBJ_T_HASH) {
        fiobj_free(obj);
        return false;
    }
    FIOBJ error_key = fiobj_str_new("error", 5);
    FIOBJ done_key = fiobj_str_new("done", 4);
    FIOBJ message_key = fiobj_str_new("message", 7);
    bool error = fiobj_hash_haskey(obj, error_key);
    if (stream->execution) {
        FIOBJ tool_key = fiobj_str_new("tool_calls", 10);
        FIOBJ message = fiobj_hash_get(obj, message_key);
        error = error || fiobj_hash_haskey(obj, tool_key) ||
            (fiobj_type(message) == FIOBJ_T_HASH && fiobj_hash_haskey(message, tool_key));
        fiobj_free(tool_key);
        if (stream->used > EXECUTION_RESPONSE_LIMIT - stream->output_bytes) error = true;
        else stream->output_bytes += stream->used;
    }
    bool done = fiobj_hash_get(obj, done_key) == fiobj_true();
    bool valid = fiobj_type(fiobj_hash_get(obj, message_key)) == FIOBJ_T_HASH;
    fiobj_free(error_key); fiobj_free(done_key); fiobj_free(message_key);
    fiobj_free(obj);
    if (error || !valid) return false;
    if (rag_emit(stream, "usermessage-chk", stream->line, stream->used) != 0)
        return false;
    stream->done = done;
    stream->used = 0;
    return true;
}

static size_t rag_write(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    rag_stream_t *stream = userdata;
    if (size && nmemb > SIZE_MAX / size) return 0;
    size_t len = size * nmemb;
    if (stream->structured) {
        if (len > 65536U - stream->used) { stream->failed = true; return 0; }
        memcpy(stream->line + stream->used, ptr, len);
        stream->used += len;
        return len;
    }
    for (size_t i = 0; i < len; i++) {
        if (stream->done) return len;
        if (ptr[i] == '\n') {
            if (!rag_record(stream)) { stream->failed = true; return 0; }
            stream->used = 0;
        } else {
            if (stream->used >= RAG_RECORD_LIMIT) { stream->failed = true; return 0; }
            stream->line[stream->used++] = ptr[i];
        }
    }
    return len;
}

static int rag_progress(void *userdata, curl_off_t dltotal, curl_off_t dlnow,
                        curl_off_t ultotal, curl_off_t ulnow)
{
    (void)dltotal; (void)dlnow; (void)ultotal; (void)ulnow;
    rag_stream_t *stream = userdata;
    return http_sse2uuid(stream->sse) == -1;
}

static void *rag_worker(void *arg)
{
    rag_stream_t *stream = arg;
    long remaining_ms = 240000;
    if (stream->execution) {
        size_t length = strlen(stream->request);
        char *prepared = execution_prepare(stream->request, length, stream->sse, &remaining_ms, &stream->structured, &stream->source_count);
        OPENSSL_cleanse(stream->request, length);
        free(stream->request);
        stream->request = prepared;
        if (!prepared) {
            const char *error = "Knowledge retrieval or context preparation failed.";
            rag_emit(stream, "errmessage", error, strlen(error));
            http_sse_free(stream->sse);
            execution_release_slot();
            free(stream);
            return NULL;
        }
    }
    CURL *curl = curl_easy_init();
    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/json");
    stream->line = malloc(RAG_RECORD_LIMIT + 1);
    CURLcode result = CURLE_FAILED_INIT;
    long status = 0;
    if (curl && headers && stream->line) {
        curl_easy_setopt(curl, CURLOPT_URL, OLLAMA_CHAT_ENDPOINT);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, stream->request);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)strlen(stream->request));
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, rag_write);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, stream);
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, rag_progress);
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, stream);
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, remaining_ms);
        curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
        result = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (stream->structured) {
            if (result == CURLE_OK && status == 200 && !stream->failed) {
                char *frame = execution_structured_answer(stream->line, stream->used, stream->source_count);
                if (frame) {
                    stream->done = rag_emit(stream, "usermessage-chk", frame, strlen(frame)) == 0;
                    free(frame);
                }
                if (!stream->done) {
                    stream->failed = true;
                    log_warn("Execution V1 structured answer rejected (invalid schema, citations or termination).");
                }
            }
        } else if (result == CURLE_OK && !stream->done && stream->used)
            stream->failed = !rag_record(stream);
    }
    if (!stream->done || stream->failed || result != CURLE_OK || status != 200) {
        log_warn("RAG Ollama stream incomplete: curl=%d HTTP=%ld done=%d", (int)result, status, stream->done);
        const char *error = "Ollama inference failed or ended without a terminal record.";
        if (!stream->done) rag_emit(stream, "errmessage", error, strlen(error));
    } else {
        log_info("RAG Ollama stream completed.");
    }
    if (curl) curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    free(stream->line);
    free(stream->request);
    http_sse_free(stream->sse);
    if (stream->execution) execution_release_slot();
    free(stream);
    return NULL;
}

static bool start_stream(http_sse_s *sse, const char *request, bool execution)
{
    rag_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return false;
    stream->request = strdup(request);
    if (!stream->request) { free(stream); return false; }
    stream->execution = execution;
    stream->sse = http_sse_dup(sse);
    if (!stream->sse) { free(stream->request); free(stream); return false; }
    pthread_t thread;
    if (pthread_create(&thread, NULL, rag_worker, stream) != 0) {
        http_sse_free(stream->sse);
        free(stream->request);
        free(stream);
        return false;
    }
    pthread_detach(thread);
    return true;
}

static bool start_rag_stream(http_sse_s *sse, const char *request) { return start_stream(sse, request, false); }
bool start_execution_stream(http_sse_s *sse, const char *request) { return start_stream(sse, request, true); }

void pass_chat_message(char *sess_id, char *request, char **response, http_sse_s *hssi, http_s *h)
{
    *response = "no_id";
    char *rag_mode = extract_header(h, "x-rag", 5);
    bool is_rag = rag_mode && strcmp(rag_mode, "1") == 0;
    free(rag_mode);
    if (is_rag) {
        if (!hssi || !start_rag_stream(hssi, request)) return;
        *response = "{\"accepted\":true}";
        return;
    }
    log_debug("%d", strlen(request));
    relay_context_t *ctx = calloc(1, sizeof(relay_context_t));
    if (!ctx) {
        log_error("Failed to allocate relay context");
        *response = "no_id";
        return;
    }
    char *rag_header = extract_header(h, "x-rag", 5);
    ctx->rag_request = rag_header != NULL && strcmp(rag_header, "1") == 0;
    free(rag_header);
    ctx->req_handle = malloc(strlen(request) + 1);
    memset(ctx->req_handle, 0, strlen(request) + 1);
    strncpy(ctx->req_handle, request, strlen(request) + 1);
    size_t sesslen = strlen(sess_id);
    char *session_cache_id = malloc(sesslen + 16); // 16 for "_session_store" and null terminator
    sprintf(session_cache_id, "%s_%s", sess_id, "session_store");
    bool store_exists = redis_contains_key(session_cache_id);

    log_debug("SSHE-HNDL: %p", hssi);
    if (hssi == NULL)
    {
        log_fatal("SSE-HNDL: BROKEN -> ABORT");
        *response = "no_id";
        free(session_cache_id);
        return;
    }
    log_debug("STORE-EXSTS: %d", store_exists);
    FIOBJ session_container = fiobj_hash_new();
    if (!store_exists && !ctx->rag_request)
    {
        log_warn("FALLBACK: Reason=%s,sessid: %s", "Server fell back, no store exists for session", sess_id);
        http_sse_write(hssi, .id = {.data = sess_id, .len = strlen(sess_id)},
                       .data = {.data = "reason: NO-STORE", .len = 16},
                       .event = {.data = ERR_MSG, .len = strlen(ERR_MSG)});
        free(session_cache_id);
        return;
    }

    if (store_exists) {
    FIOBJ get_session_command = fiobj_ary_new();
    FIOBJ hget = fiobj_str_new(GET, GET_L);
    FIOBJ value_name = fiobj_str_new(session_cache_id, strlen(session_cache_id));
    FIOBJ data_field = fiobj_str_new("data", 4);
    fiobj_ary_push(get_session_command, hget);
    fiobj_ary_push(get_session_command, value_name);
    fiobj_ary_push(get_session_command, data_field);
    log_debug("SESS-CACHE-ID: %s", session_cache_id);
    fio_trylock(&redis_lock);

    redis_engine_send(FIO_PUBSUB_DEFAULT, get_session_command, on_cached_session_get, &session_container);
    await_for_lock(&redis_lock);
    }

    http_sse_write(hssi, .id = {.data = sess_id, .len = strlen(sess_id)},
                   .data = {.data = sess_id, .len = strlen(sess_id)},
                   .event = {.data = "ctlmessage", .len = 10});
    FIOBJ on_resp_data = fiobj_hash_new();
    char* token = extract_auth_header(h);
    char* bucket_id = extract_header(h, (char *)"x-bucket-id", (size_t)11);
    log_debug("BUCKET-ID: %s", bucket_id);
    fiobj_hash_set(on_resp_data, fiobj_str_new("session_container", 17), session_container);
    fiobj_hash_set(on_resp_data, fiobj_str_new("hssi", 4), fiobj_ptr_wrap(hssi));
    fiobj_hash_set(on_resp_data, fiobj_str_new("token", 5), fiobj_ptr_wrap(token));
    fiobj_hash_set(on_resp_data, fiobj_str_new("bucket_id", 9), fiobj_ptr_wrap(bucket_id));
    char *toolname = NULL;
    is_tool_header_present(h, &toolname);
    log_debug("TOOL-NAME: %s", toolname);
    int tool_name_res = fiobj_hash_set(on_resp_data, fiobj_str_new("tool_name", 9), fiobj_ptr_wrap(toolname));
    log_debug("TOOL-NAME-RES: %d", tool_name_res);
    // Attach per-request context so callbacks can access it via udata
    fiobj_hash_set(on_resp_data, fiobj_str_new("ctx", 3), fiobj_ptr_wrap(ctx));
    FIOBJ *onrptr = fio_malloc(sizeof(*onrptr));
    *onrptr = on_resp_data;
    intptr_t status = http_connect(OLLAMA_CHAT_ENDPOINT, NULL, .on_response = on_response, .udata = onrptr);
    FIOBJ hash = fiobj_hash_new();
    FIOBJ key = fiobj_str_new("process_id", 11);
    if (status != -1)
    {
        FIOBJ value = fiobj_str_new(sess_id, strlen(sess_id));
        int res = fiobj_hash_set(hash, key, value);
        if (res == -1)
        {
            fiobj_free(key);
            fiobj_free(hash);
            return;
        }
        *response = fiobj_obj2cstr(fiobj_obj2json(hash, 1)).data;
    }
    else
    {
        FIOBJ value = FIOBJ_INVALID;
        int res = fiobj_hash_set(hash, key, value);
        if (res == -1)
        {
            fiobj_free(key);
            fiobj_free(hash);
            free(session_cache_id);
            return;
        }
        *response = fiobj_obj2cstr(fiobj_obj2json(hash, 1)).data;
    }
    free(session_cache_id);
    fiobj_free(key);
    fiobj_free(hash);
    // free(req_handle);
    // free(request);
    // req_handle = NULL;
}

/**
 * Extracts the Authorization header value from an HTTP request.
 * 
 * @param h HTTP request struct
 * @return Dynamically allocated string containing the Authorization header value, 
 *         or NULL if the header isn't present. Caller must free this memory.
 */
char* extract_auth_header(http_s *h) {
    if (!h || h->headers == FIOBJ_INVALID) {
        log_debug("HTTP request or headers are invalid.");
        return NULL;
    }
    log_debug("Extracting Authorization header...");
    FIOBJ r = http_req2str(h); // Ensure the request is parsed and headers are available.
    FIOBJ auth_key = fiobj_str_new("authorization", 13);
    if (!fiobj_hash_haskey(h->headers, auth_key)) {
        fiobj_free(auth_key);
        return NULL;
    }
    log_debug("Authorization header found in request.");
    FIOBJ auth_value = fiobj_hash_get(h->headers, auth_key);
    
    if (auth_value == FIOBJ_INVALID || fiobj_type_is(auth_value, FIOBJ_T_STRING) != 1) {
        return NULL;
    }
    log_debug("Authorization header found.");
    fio_str_info_s auth_str = fiobj_obj2cstr(auth_value);
    if (auth_str.len == 0) {
        return NULL;
    }
    
    char *result = malloc(auth_str.len + 1);
    if (result == NULL) {
        log_error("MEM-ALLOC-FAIL for Authorization header");
        return NULL;
    }
    memcpy(result, auth_str.data, auth_str.len);
    result[auth_str.len] = '\0';
    fiobj_free(auth_key);
    return result;
}

char* extract_header(http_s *h, char *header_name, size_t header_name_len) {
    if (!h || h->headers == FIOBJ_INVALID) {
        return NULL;
    }
    FIOBJ hdr_key = fiobj_str_new(header_name, header_name_len);
    if (!fiobj_hash_haskey(h->headers, hdr_key)) {
        fiobj_free(hdr_key);
        return NULL;
    }
    FIOBJ hdr_value = fiobj_hash_get(h->headers, hdr_key);
    if (hdr_value == FIOBJ_INVALID || fiobj_type_is(hdr_value, FIOBJ_T_STRING) != 1) {
        fiobj_free(hdr_key);
        return NULL;
    }
    fio_str_info_s hdr_str = fiobj_obj2cstr(hdr_value);
    if (hdr_str.len == 0) {
        fiobj_free(hdr_key);
        return NULL;
    }
    char *result = malloc(hdr_str.len + 1);
    if (result == NULL) {
        fiobj_free(hdr_key);
        return NULL;
    }
    memcpy(result, hdr_str.data, hdr_str.len);
    result[hdr_str.len] = '\0';
    fiobj_free(hdr_key);
    return result;
}
