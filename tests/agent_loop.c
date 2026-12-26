#include "../src/agent_tools.h"
#include "../src/execution.h"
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
    if (getenv("PMR_TEST_SINGLE_PTR"))
        json_object_array_del_idx(json_object_object_get(json_object_object_get(request, "_ptrScope"), "capabilities"), 1, 1);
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
    bool ok = false;
    if (getenv("PMR_TEST_DEFERRED") || getenv("PMR_TEST_AGENTIC_ACTION")) {
        const char *body =
            "{\"version\":1,\"model\":\"mock\",\"systemPrompt\":\"Test\",\"question\":\"What is the login?\","
            "\"history\":[],\"workspaceHistory\":true,\"responseProfile\":\"balanced\",\"think\":false,\"retrievalMode\":\"onDemand\","
            "\"knowledgeSources\":[{\"provider\":\"pika-note\",\"scope\":{\"bucketId\":\"00000000-0000-0000-0000-000000000001\"},\"accessToken\":\"ng1.opaque\"}],"
            "\"limits\":{\"contextTokens\":8192,\"maxOutputTokens\":4096,\"maxHistoryTokens\":8192,\"maxEvidenceBytes\":4096,\"timeoutSeconds\":180,\"retrievalTimeoutSeconds\":60}}";
        long left = 0; bool structured = false, tools = false; size_t sources = 0;
        json_object *root = json_tokener_parse(body);
        if (getenv("PMR_TEST_AGENTIC_ACTION")) {
            json_object_object_add(root, "actionScope",
                json_tokener_parse("{\"mode\":\"agentic\",\"capabilities\":[\"note.create.v1\"]}"));
            if (getenv("PMR_TEST_ACTION_DIRECT")) {
                json_object_object_del(root, "retrievalMode");
                json_object_object_add(root, "knowledgeSources", json_object_new_array());
                json_object_object_add(root, "question", json_object_new_string("Create a Note with the result."));
            }
        }
        if (getenv("PMR_TEST_THINKING"))
            json_object_object_add(root, "think", json_object_new_boolean(true));
        const char *profile = getenv("PMR_TEST_PROFILE");
        if (profile) json_object_object_add(root, "responseProfile", json_object_new_string(profile));
        const char *history_prompt = getenv("PMR_TEST_HISTORY_PROMPT");
        if (history_prompt) {
            int length = atoi(history_prompt);
            if (length < 1 || length > 16000) return 2;
            char *prompt = malloc((size_t)length + 1);
            if (!prompt) return 2;
            memset(prompt, 'x', (size_t)length);
            prompt[length] = 0;
            json_object_object_add(root, "systemPrompt", json_object_new_string(prompt));
            free(prompt);
            if (!getenv("PMR_TEST_NO_HISTORY")) json_object_object_add(root, "history", json_tokener_parse(
                "[{\"role\":\"user\",\"content\":\"Find the firmware version.\"},"
                "{\"role\":\"assistant\",\"content\":\"The example version is test333 [S1].\"}]"));
        }
        if (getenv("PMR_TEST_DEFERRED_PTR"))
            json_object_object_add(root, "toolScope", json_object_get(json_object_object_get(request, "_ptrScope")));
        if (getenv("PMR_TEST_DIRECT_HISTORY")) {
            json_object_object_add(root, "question", json_object_new_string("Policz G we wskazanej wersji."));
            json_object_object_add(root, "history", json_tokener_parse(
                "[{\"role\":\"user\",\"content\":\"Znajdz wersje routera.\"},"
                "{\"role\":\"assistant\",\"content\":\"SGF6-pl-03.04.17.17_20.04.21.1 [S1]\"}]"));
            json_object_object_add(root, "executionMemory", json_object_new_array());
        }
        if (getenv("PMR_TEST_MEMORY")) {
            json_object *history = json_object_new_array(), *memory = json_object_new_array();
            for (int i = 1; i <= 7; ++i) {
                json_object_array_add(history, json_tokener_parse("{\"role\":\"user\",\"content\":\"Previous question\"}"));
                json_object_array_add(history, json_tokener_parse("{\"role\":\"assistant\",\"content\":\"Previous answer\"}"));
                json_object *r = json_tokener_parse("{\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"call\":1,\"arguments\":{\"text\":\"prior-operand-sentinel\"},\"result\":{\"utf8Bytes\":22,\"codePoints\":22,\"lineCount\":1}}");
                json_object_object_add(r, "turn", json_object_new_int(i));
                if (getenv("PMR_TEST_MEMORY_STALE"))
                    json_object_object_add(r, "toolVersion", json_object_new_int(7));
                if (getenv("PMR_TEST_MEMORY_SCHEMA"))
                    json_object_object_add(r, "arguments", json_tokener_parse("{\"wrong\":1}"));
                if (!getenv("PMR_TEST_MEMORY_SCHEMA")) {
                    json_object *args = json_object_object_get(r, "arguments");
                    json_object_object_add(args, "needle", json_object_new_string("G"));
                    json_object_object_add(r, "result", json_tokener_parse("{\"count\":0}"));
                    if (i == 7) {
                        json_object_object_add(args, "text", json_object_new_string("SGF6-pl-03.04.17.17_20.04.21.1"));
                        json_object_object_add(r, "result", json_tokener_parse("{\"count\":1}"));
                    }
                }
                json_object_array_add(memory, r);
            }
            json_object_object_add(root, "history", history);
            json_object_object_add(root, "executionMemory", memory);
            json_object_object_add(json_object_object_get(root, "limits"), "contextTokens", json_object_new_int(16384));
        }
        if (getenv("PMR_TEST_REQUIRED"))
            json_object_object_add(root, "requireToolExecution", json_object_new_boolean(true));
        if (getenv("PMR_TEST_REQUIRED_PTR_ONLY")) {
            json_object_object_del(root, "retrievalMode");
            json_object_object_add(root, "knowledgeSources", json_object_new_array());
        }
        if (getenv("PMR_TEST_REQUIRED_NO_WORKSPACE"))
            json_object_object_del(root, "workspaceHistory");
        const char *fresh = getenv("PMR_TEST_FRESH");
        if (fresh) {
            json_object_object_add(root, "retrievalMode", json_object_new_string("required"));
            if (!strcmp(fresh, "no_sources")) json_object_object_add(root, "knowledgeSources", json_object_new_array());
            if (!strcmp(fresh, "no_workspace")) json_object_object_del(root, "workspaceHistory");
        }
        const char *wire = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN);
        bool actions = false;
        char *prepared = execution_prepare(wire, strlen(wire), NULL, &left, &structured, &sources, &tools, &actions);
        json_object_put(root);
        if (fresh && prepared && !tools && !structured) {
            printf("prepared %s\n", prepared);
            ok = true;
        } else if (prepared && tools && !structured)
            ok = agent_tools_run(prepared, NULL, 10000, &failure_code);
        free(prepared);
    } else ok = agent_tools_run(json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN), NULL,
        getenv("PMR_TEST_TIMEOUT") ? 1000 : 10000, &failure_code);
    if (failure_code) fprintf(stderr, "failure_code=%s\n", failure_code);
    em_finish(ok ? EM_OK : atomic_load(&disconnected) ? EM_CANCELLED : EM_FAILED);
    char *metrics = em_render();
    if (metrics) { fputs(metrics, stdout); free(metrics); }
    json_object_put(request);
    curl_global_cleanup();
    return ok ? 0 : 1;
}
