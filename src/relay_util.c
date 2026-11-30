#include "main.h"
#include "relay_client.h"
#include <errno.h>
#include <sys/stat.h>

// Dynamic model list loaded from Ollama /api/tags at startup.
// Falls back to config.json "tool_support" if present.
#define MAX_MODELS 64
static char* tool_support_models[MAX_MODELS];
static size_t tool_support_count = 0;
static char* all_model_names[MAX_MODELS];
static size_t all_model_count = 0;

// Curl write callback that appends to a string buffer
struct curl_string_buf {
    char *data;
    size_t len;
    size_t cap;
};

static size_t write_string_callback(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    size_t total = size * nmemb;
    struct curl_string_buf *buf = (struct curl_string_buf *)userdata;
    if (buf->len + total >= buf->cap) return 0; // overflow guard
    memcpy(buf->data + buf->len, ptr, total);
    buf->len += total;
    buf->data[buf->len] = '\0';
    return total;
}

void load_models_from_ollama(void)
{
    CURL *curl = curl_easy_init();
    if (!curl)
    {
        log_error("Failed to init curl for model listing");
        return;
    }

    struct curl_string_buf buf;
    buf.cap = 65536;
    buf.data = calloc(buf.cap, 1);
    buf.len = 0;

    curl_easy_setopt(curl, CURLOPT_URL, OLLAMA_TAGS_ENDPOINT);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_string_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK)
    {
        log_error("Failed to fetch models from Ollama: %s", curl_easy_strerror(res));
        free(buf.data);
        return;
    }

    FIOBJ parsed = FIOBJ_INVALID;
    fiobj_json2obj(&parsed, buf.data, buf.len);
    free(buf.data);

    if (fiobj_type_is(parsed, FIOBJ_T_HASH) != 1)
    {
        log_error("Ollama /api/tags response is not a JSON object");
        fiobj_free(parsed);
        return;
    }

    FIOBJ models_key = fiobj_str_new("models", 6);
    FIOBJ models = fiobj_hash_get(parsed, models_key);
    if (models == FIOBJ_INVALID || fiobj_type_is(models, FIOBJ_T_ARRAY) != 1)
    {
        log_error("Ollama /api/tags has no models array");
        fiobj_free(models_key);
        fiobj_free(parsed);
        return;
    }

    // Clear old model lists
    for (size_t i = 0; i < all_model_count; i++) free(all_model_names[i]);
    all_model_count = 0;

    FIOBJ name_key = fiobj_str_new("name", 4);
    for (size_t i = 0; i < fiobj_ary_count(models) && all_model_count < MAX_MODELS; i++)
    {
        FIOBJ model = fiobj_ary_index(models, (int64_t)i);
        if (fiobj_type_is(model, FIOBJ_T_HASH) != 1) continue;
        FIOBJ name = fiobj_hash_get(model, name_key);
        if (name == FIOBJ_INVALID) continue;
        fio_str_info_s name_str = fiobj_obj2cstr(name);
        if (name_str.data && name_str.len > 0)
        {
            all_model_names[all_model_count] = strndup(name_str.data, name_str.len);
            log_info("Discovered model: %s", all_model_names[all_model_count]);
            all_model_count++;
        }
    }

    // If no tool_support configured from config, default all models as tool-capable
    if (tool_support_count == 0)
    {
        for (size_t i = 0; i < all_model_count && tool_support_count < MAX_MODELS; i++)
        {
            tool_support_models[tool_support_count] = strdup(all_model_names[i]);
            tool_support_count++;
        }
    }

    fiobj_free(name_key);
    fiobj_free(models_key);
    fiobj_free(parsed);
    log_info("Loaded %zu models from Ollama (%zu tool-capable)", all_model_count, tool_support_count);
}

void load_tool_support_from_config(FIOBJ config)
{
    FIOBJ key = fiobj_str_new("tool_support", 12);
    FIOBJ arr = fiobj_hash_get(config, key);
    if (arr != FIOBJ_INVALID && fiobj_type_is(arr, FIOBJ_T_ARRAY) == 1)
    {
        // Clear existing
        for (size_t i = 0; i < tool_support_count; i++) free(tool_support_models[i]);
        tool_support_count = 0;

        for (size_t i = 0; i < fiobj_ary_count(arr) && tool_support_count < MAX_MODELS; i++)
        {
            FIOBJ entry = fiobj_ary_index(arr, (int64_t)i);
            fio_str_info_s s = fiobj_obj2cstr(entry);
            if (s.data && s.len > 0)
            {
                tool_support_models[tool_support_count] = strndup(s.data, s.len);
                log_info("Tool-capable model (config): %s", tool_support_models[tool_support_count]);
                tool_support_count++;
            }
        }
    }
    fiobj_free(key);
}

FIOBJ get_models_json(void)
{
    FIOBJ result = fiobj_hash_new();
    FIOBJ models_arr = fiobj_ary_new();
    for (size_t i = 0; i < all_model_count; i++)
    {
        FIOBJ entry = fiobj_hash_new();
        fiobj_hash_set(entry, fiobj_str_new("name", 4),
                       fiobj_str_new(all_model_names[i], strlen(all_model_names[i])));
        fiobj_hash_set(entry, fiobj_str_new("supports_tools", 14),
                       supports_tools(all_model_names[i]) ? fiobj_true() : fiobj_false());
        fiobj_ary_push(models_arr, entry);
    }
    fiobj_hash_set(result, fiobj_str_new("models", 6), models_arr);
    return result;
}

void extract_model(char** model, char* request)
{
    FIOBJ holder = FIOBJ_INVALID;
    fiobj_json2obj(&holder, request, strlen(request));
    if(fiobj_type_is(holder, FIOBJ_T_HASH) == 1)
    {
        FIOBJ modelkey = fiobj_str_new("model", 5);
        FIOBJ model_str = fiobj_hash_get(holder, modelkey);
        if(model_str != FIOBJ_INVALID)
        {
            *model = fiobj_obj2cstr(model_str).data;
        }
    }
}

bool supports_tools(char* model)
{
    for(size_t i = 0; i < tool_support_count; i++)
    {
        if(strcmp(model, tool_support_models[i]) == 0)
        {
            log_debug("ST: %s", model);
            return true;
        }
    }
    return false;
}

#define TOOL_DOWNLOAD_LIMIT (1024U * 1024U)

typedef struct {
    FILE *file;
    size_t bytes;
} download_context_t;

static size_t write_download_callback(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    download_context_t *ctx = userdata;
    if (!ctx || size == 0 || nmemb > TOOL_DOWNLOAD_LIMIT / size ||
        ctx->bytes > TOOL_DOWNLOAD_LIMIT - size * nmemb)
        return 0;
    size_t written = fwrite(ptr, size, nmemb, ctx->file);
    if (written == nmemb)
        ctx->bytes += size * written;
    return written;
}

static bool valid_tool_filename(const char *name)
{
    return name && *name && strcmp(name, ".") != 0 && strcmp(name, "..") != 0 &&
           name[0] != '-' && !strpbrk(name, "/\\\r\n\t");
}

static bool execute_download(const char *full_url, const char *name, const char *token)
{
    if (!full_url || !*full_url || !valid_tool_filename(name))
        return false;

    size_t name_len = strlen(name);
    if (name_len > 240)
        return false;
    char *temporary_name = malloc(name_len + sizeof(".tmp.XXXXXX"));
    if (!temporary_name)
        return false;
    snprintf(temporary_name, name_len + sizeof(".tmp.XXXXXX"), "%s.tmp.XXXXXX", name);

    int fd = mkstemp(temporary_name);
    if (fd < 0) {
        free(temporary_name);
        return false;
    }
    FILE *file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        unlink(temporary_name);
        free(temporary_name);
        return false;
    }

    CURL *curl = curl_easy_init();
    struct curl_slist *headers = NULL;
    download_context_t download = {.file = file};
    bool ok = false;
    if (curl) {
        bool request_ready = true;
        curl_easy_setopt(curl, CURLOPT_URL, full_url);
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_download_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &download);
        curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)TOOL_DOWNLOAD_LIMIT);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
        curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);

        if (token && *token) {
            size_t token_len = strlen(token);
            size_t header_len = strlen("Authorization: ") + token_len + 1;
            char *auth_header = malloc(header_len);
            if (auth_header) {
                snprintf(auth_header, header_len, "Authorization: %s", token);
                headers = curl_slist_append(NULL, auth_header);
                free(auth_header);
                request_ready = headers != NULL;
                if (request_ready)
                    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
            }
            else
                request_ready = false;
        }

        if (request_ready) {
            CURLcode result = curl_easy_perform(curl);
            long status = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
            ok = result == CURLE_OK && status >= 200 && status < 300 &&
                 download.bytes > 0 && fflush(file) == 0;
        }
        curl_easy_cleanup(curl);
    }
    curl_slist_free_all(headers);
    if (fclose(file) != 0)
        ok = false;
    if (ok && rename(temporary_name, name) != 0)
        ok = false;
    if (!ok)
        unlink(temporary_name);
    free(temporary_name);
    if (!ok)
        log_warn("Tool download failed.");
    return ok;
}

bool download_tool(const char *tool_url, const char *name, const char *token)
{
    return execute_download(tool_url, name, token);
}
