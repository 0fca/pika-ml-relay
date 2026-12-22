#include "main.h"
#include "execution.h"
#include "agent_tools.h"
#include "action_proposals.h"
#include "execution_metrics.h"
#include "plain_request.h"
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
    http_sse_s *hssi;
    FIOBJ session_container;
    volatile intptr_t fd;
} relay_context_t;

fio_lock_i lock, redis_lock;

char* extract_header(http_s *h, char *header_name, size_t header_name_len);

static bool refuse_tool_response(relay_context_t *ctx, const char *data, size_t length)
{
    if (!pmr_plain_response_has_tools(data, length)) return false;
    const char *message = "Tool calls are not supported on the legacy chat route.";
    log_warn("Unexpected tool call on legacy chat route rejected.");
    http_sse_write(ctx->hssi, .event = {.data = "errmessage", .len = 10},
                   .data = {.data = (char *)message, .len = strlen(message)});
    return true;
}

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

                    if (refuse_tool_response(ctx, read, strlen(read)))
                    {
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

static void on_response(http_s *h)
{
    relay_context_t *ctx = ctx_from_udata(h);
    if (h->status_str == FIOBJ_INVALID)
    {
        h->method = fiobj_str_new("POST", 4);
        FIOBJ data_container = *((FIOBJ *)h->udata);
        FIOBJ session_container = fiobj_hash_get(data_container, fiobj_str_new("session_container", 17));
        ctx->session_container = fiobj_dup(session_container);
        log_debug("SESSION-CONT-KEY_COUNT: %d", fiobj_hash_count(ctx->session_container));
        ctx->hssi = (http_sse_s *)fiobj_ptr_unwrap(fiobj_hash_get(data_container, fiobj_str_new("hssi", 4)));
        if (fiobj_hash_count(ctx->session_container) > 0)
            apnd_syssec2req(ctx->session_container, &ctx->req_handle);
        char *is_stream_request = strstr(ctx->req_handle, "\"stream\":false");
        http_send_body(h, ctx->req_handle, strlen(ctx->req_handle));
        if (is_stream_request == NULL)
        {
            ctx->fd = http_hijack(h, NULL);
            fio_thread_new(&parse_chunked_response, ctx);
        }
        return;
    }

    log_debug("FD: %d", ctx->fd);

    fio_str_info_s ollama_res = fiobj_obj2cstr(h->body);
    if (ctx->hssi != NULL)
    {
        log_debug("%s", "ON-RESP :: HSSI ok, response received");
        if (!refuse_tool_response(ctx, ollama_res.data, ollama_res.len))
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
    bool tool_mode;
    bool action_mode;
    size_t source_count;
    size_t output_bytes;
    size_t answer_bytes;
    int64_t accepted;
    json_object *terminal;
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
    bool error = fiobj_hash_haskey(obj, error_key) ||
        pmr_plain_response_has_tools(stream->line, stream->used);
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
    if (stream->execution && em_enabled()) {
        json_object *root = agent_tool_parse(stream->line, stream->used), *message = NULL, *value = NULL;
        if (root && json_object_object_get_ex(root, "message", &message)) {
            if (json_object_object_get_ex(message, "thinking", &value) &&
                json_object_is_type(value, json_type_string) && json_object_get_string_len(value)) em_thinking();
            if (json_object_object_get_ex(message, "content", &value) &&
                json_object_is_type(value, json_type_string)) stream->answer_bytes += json_object_get_string_len(value);
        }
        if (done) stream->terminal = root;
        else json_object_put(root);
    }
    stream->done = done;
    stream->used = 0;
    return true;
}

static size_t rag_write(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    rag_stream_t *stream = userdata;
    if (size && nmemb > SIZE_MAX / size) return 0;
    size_t len = size * nmemb;
    if (stream->structured || stream->action_mode) {
        if (len > PMR_ACTION_RECORD_LIMIT - stream->used) { stream->failed = true; return 0; }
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
        em_begin(stream->accepted);
        size_t length = strlen(stream->request);
        char *prepared = execution_prepare(stream->request, length, stream->sse, &remaining_ms, &stream->structured, &stream->source_count, &stream->tool_mode, &stream->action_mode);
        OPENSSL_cleanse(stream->request, length);
        free(stream->request);
        stream->request = prepared;
        if (!prepared) {
            const char *error = "Knowledge retrieval or context preparation failed.";
            rag_emit(stream, "errmessage", error, strlen(error));
            em_finish(http_sse2uuid(stream->sse) == -1 ? EM_CANCELLED : EM_FAILED);
            http_sse_free(stream->sse);
            execution_release_slot();
            free(stream);
            return NULL;
        }
    }
    if (stream->tool_mode) {
        const char *failure_code = NULL;
        bool ok = agent_tools_run(stream->request, stream->sse, remaining_ms, &failure_code);
        if (!ok) {
            const char *error = failure_code ? failure_code : "Read-only tool execution or inference failed.";
            rag_emit(stream, "errmessage", error, strlen(error));
        }
        em_finish(ok ? EM_OK : http_sse2uuid(stream->sse) == -1 ? EM_CANCELLED : EM_FAILED);
        OPENSSL_cleanse(stream->request, strlen(stream->request));
        free(stream->request);
        http_sse_free(stream->sse);
        execution_release_slot();
        free(stream);
        return NULL;
    }
    int64_t model_start = em_now();
    int budget = -1;
    if (stream->execution && (em_enabled() || stream->action_mode)) {
        json_object *root = agent_tool_parse(stream->request, strlen(stream->request)), *opts = NULL, *value = NULL;
        if (root && json_object_object_get_ex(root, "options", &opts) &&
            json_object_object_get_ex(opts, "num_predict", &value) && json_object_is_type(value, json_type_int))
            budget = json_object_get_int(value);
        json_object_put(root);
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
        if (stream->action_mode) {
            curl_easy_setopt(curl, CURLOPT_PROXY, "");
            curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        }
        result = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (stream->action_mode) {
            /* The entire upstream response is buffered and validated before the
             * proposal is emitted. Never emit native calls, answer text or tool results. */
            if (result == CURLE_OK && status == 200 && !stream->failed &&
                http_sse2uuid(stream->sse) != -1) {
                json_object *root = agent_tool_parse(stream->line, stream->used);
                json_object *proposal = action_proposal_result(root, budget);
                if (proposal) {
                    const char *wire = json_object_to_json_string_ext(proposal, JSON_C_TO_STRING_PLAIN);
                    json_object *count = NULL;
                    json_object_object_get_ex(root, "eval_count", &count);
                    char terminal[256];
                    int n = snprintf(terminal, sizeof(terminal),
                        "{\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"action_proposal\",\"eval_count\":%d}",
                        json_object_get_int(count));
                    stream->done = wire && n > 0 && (size_t)n < sizeof(terminal) &&
                        rag_emit(stream, "action-proposal", wire, strlen(wire)) == 0 &&
                        rag_emit(stream, "usermessage-chk", terminal, (size_t)n) == 0;
                    if (stream->done && em_enabled()) stream->terminal = json_object_get(root);
                }
                json_object_put(proposal);
                json_object_put(root);
            }
            if (!stream->done) {
                stream->failed = true;
                log_warn("Execution V1 action proposal rejected or incomplete.");
            }
        } else if (stream->structured) {
            if (stream->execution && em_enabled() && result == CURLE_OK && status == 200)
                stream->terminal = agent_tool_parse(stream->line, stream->used);
            if (result == CURLE_OK && status == 200 && !stream->failed) {
                char *frame = execution_structured_answer(stream->line, stream->used, stream->source_count);
                if (frame) {
                    stream->done = rag_emit(stream, "usermessage-chk", frame, strlen(frame)) == 0;
                    if (stream->done && em_enabled()) {
                        json_object *normalized = agent_tool_parse(frame, strlen(frame)), *message = NULL, *value = NULL;
                        if (normalized && json_object_object_get_ex(normalized, "message", &message) &&
                            json_object_object_get_ex(message, "content", &value) && json_object_is_type(value, json_type_string))
                            stream->answer_bytes = json_object_get_string_len(value);
                        json_object_put(normalized);
                    }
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
    if (stream->execution && em_enabled()) {
        json_object *reason = NULL, *count = NULL;
        bool stopped = stream->terminal && json_object_object_get_ex(stream->terminal, "done_reason", &reason) &&
            json_object_is_type(reason, json_type_string) && json_object_get_string_len(reason) == 4 &&
            !strcmp(json_object_get_string(reason), "stop");
        em_outcome outcome = http_sse2uuid(stream->sse) == -1 ? EM_CANCELLED :
            result == CURLE_OPERATION_TIMEDOUT ? EM_TIMEOUT :
            stream->done && !stream->failed && result == CURLE_OK && status == 200 && stopped ? EM_OK : EM_FAILED;
        int used = -1;
        if (stream->terminal && json_object_object_get_ex(stream->terminal, "eval_count", &count) &&
            json_object_is_type(count, json_type_int) && json_object_get_int64(count) >= 0 &&
            json_object_get_int64(count) <= budget) used = json_object_get_int(count);
        if (curl && headers && stream->line) em_round(EM_INITIAL, outcome, model_start, budget, budget, 0,
            budget, false, used >= 0 ? budget-used : -1, stream->terminal);
        if (outcome == EM_OK) em_observe(EM_ANSWER, EM_TURN, EM_OK, stream->answer_bytes);
        em_finish(outcome);
        json_object_put(stream->terminal);
    }
    if (curl) curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    if (stream->action_mode) {
        if (stream->line) OPENSSL_cleanse(stream->line, stream->used);
        if (stream->request) OPENSSL_cleanse(stream->request, strlen(stream->request));
    }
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
    stream->accepted = execution && em_enabled() ? em_now() : -1;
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
    if (!store_exists)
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
    fiobj_hash_set(on_resp_data, fiobj_str_new("session_container", 17), session_container);
    fiobj_hash_set(on_resp_data, fiobj_str_new("hssi", 4), fiobj_ptr_wrap(hssi));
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
