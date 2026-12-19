#include "../src/agent_tools.h"
#include "../src/execution_metrics.h"
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

static atomic_bool disconnected;

#undef http_sse_write
int http_sse_write(http_sse_s *sse, struct http_sse_write_args args)
{
    (void)sse;
    printf("%.*s %.*s\n", (int)args.event.len, args.event.data,
        (int)args.data.len, args.data.data);
    fflush(stdout);
    if (getenv("PMR_TEST_CANCEL") && strstr(args.data.data, "\"status\":\"completed\"")) {
        atomic_store(&disconnected, true);
        return -1;
    }
    return 0;
}
intptr_t http_sse2uuid(http_sse_s *sse) { (void)sse; return atomic_load(&disconnected) ? -1 : 1; }

int main(void)
{
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 2;
    json_object *request = json_tokener_parse(
        "{\"model\":\"mock\",\"stream\":false,\"think\":false,"
        "\"messages\":[{\"role\":\"system\",\"content\":\"Test server policy\"},{\"role\":\"user\",\"content\":\"Count text\"}],"
        "\"options\":{\"num_ctx\":8192,\"num_predict\":1024}}");
    if (getenv("PMR_TEST_THINKING"))
        json_object_object_add(request, "think", json_object_new_boolean(true));
    if (getenv("PMR_TEST_SMALL_CONTEXT"))
        json_object_object_add(json_object_object_get(request, "options"), "num_ctx", json_object_new_int(4096));
    json_object_object_add(request, "_ptrScope", json_tokener_parse("{\"mode\":\"readOnly\",\"capabilities\":[{\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},{\"toolId\":\"fixture.text_reverse\",\"toolVersion\":1,\"digest\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}]}"));
    const char *question = getenv("PMR_TEST_QUESTION");
    if (question) {
        json_object *user = json_object_array_get_idx(json_object_object_get(request, "messages"), 1);
        json_object_object_add(user, "content", json_object_new_string(question));
    }
    const char *budget = getenv("PMR_TEST_BUDGET");
    if (budget) json_object_object_add(json_object_object_get(request, "options"), "num_predict", json_object_new_int(atoi(budget)));
    if (!em_configure()) return 2;
    em_begin(em_now());
    const char *failure_code = NULL;
    bool ok = agent_tools_run(json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN), NULL,
        getenv("PMR_TEST_TIMEOUT") ? 1000 : 10000, &failure_code);
    if (failure_code) fprintf(stderr, "failure_code=%s\n", failure_code);
    em_finish(ok ? EM_OK : atomic_load(&disconnected) ? EM_CANCELLED : EM_FAILED);
    char *metrics = em_render();
    if (metrics) { fputs(metrics, stdout); free(metrics); }
    json_object_put(request);
    curl_global_cleanup();
    return ok ? 0 : 1;
}
