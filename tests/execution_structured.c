#define _POSIX_C_SOURCE 200809L
#include "execution.h"
#include "action_proposals.h"
#include "agent_tools.h"
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* NDEBUG is set by the regular makefile, so do not use assert(). */
static void check(int ok, const char *name)
{
    if (!ok) { fprintf(stderr, "FAILED: %s\n", name); exit(1); }
}
static char *run(const char *inner, const char *reason, size_t count)
{
    json_object *root = json_object_new_object();
    json_object *msg = json_object_new_object();
    json_object_object_add(msg, "content", json_object_new_string(inner));
    json_object_object_add(root, "message", msg);
    json_object_object_add(root, "done", json_object_new_boolean(1));
    json_object_object_add(root, "done_reason", json_object_new_string(reason));
    json_object_object_add(root, "eval_count", json_object_new_int(42));
    const char *body = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN);
    char *result = execution_structured_answer(body, strlen(body), count);
    json_object_put(root);
    return result;
}
static void reject(const char *inner, const char *reason, size_t count, const char *name)
{
    char *out = run(inner, reason, count);
    check(!out, name);
    free(out);
}
static void test_conversation_contract(void)
{
    check(setenv("PMR_PROVIDER_NOTE_URL", "https://notes.example.test/evidence", 1) == 0, "test provider URL");
    const char *base =
        "{\"version\":1,\"model\":\"model\",\"systemPrompt\":\"\",\"question\":\"And day 3?\","
        "\"history\":[],\"knowledgeSources\":[{\"provider\":\"pika-note\",\"scope\":{\"bucketId\":\"00000000-0000-0000-0000-000000000001\"},\"accessToken\":\"ng1.opaque\"}],"
        "\"limits\":{\"contextTokens\":8192,\"maxOutputTokens\":512,\"maxHistoryTokens\":8192,\"maxEvidenceBytes\":4096,\"timeoutSeconds\":180,\"retrievalTimeoutSeconds\":60},\"think\":false";
    char body[8192];
    const char *tool_scope = ",\"toolScope\":{\"mode\":\"readOnly\",\"capabilities\":[{\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
    size_t base_length = strlen(base);
    /* Replace the last false (think) only, preserving the existing contract. */
    snprintf(body, sizeof(body), "%.*strue%s}", (int)(base_length - 5), base, tool_scope);
    check(execution_validate(body, strlen(body)), "tool-mode thinking allowed");
    snprintf(body, sizeof(body), "%s}", base);
    check(execution_validate(body, strlen(body)), "legacy V1 request");
    snprintf(body, sizeof(body), "%s,\"conversationContext\":{\"retrievalQuestion\":\"And day 3? Hunter stew recipe\",\"priorQuestions\":[\"Hunter stew recipe\",\"How long on day 1?\"]}}", base);
    check(execution_validate(body, strlen(body)), "contextual V1 request");
    snprintf(body, sizeof(body), "%s,\"conversationContext\":{\"retrievalQuestion\":\"query\",\"priorQuestions\":[]}}", base);
    check(!execution_validate(body, strlen(body)), "empty context rejected");
    snprintf(body, sizeof(body), "%s,\"conversationContext\":{\"retrievalQuestion\":\"query\",\"priorQuestions\":[{\"role\":\"assistant\",\"content\":\"old facts\"}]}}", base);
    check(!execution_validate(body, strlen(body)), "assistant context rejected");
    /* Replace the empty history array without changing provider/grant fields. */
    const char *empty = strstr(base, "\"history\":[]");
    const char *tail = empty + strlen("\"history\":[]");
    const char *pair = "\"history\":[{\"role\":\"user\",\"content\":\"old question\"},{\"role\":\"assistant\",\"content\":\"old answer\"}]";
    snprintf(body, sizeof(body), "%.*s%s%s,\"conversationContext\":{\"retrievalQuestion\":\"query\",\"priorQuestions\":[\"old question\"]}}",
        (int)(empty - base), base, pair, tail);
    check(!execution_validate(body, strlen(body)), "grounded history requires explicit Workspace contract");
    snprintf(body, sizeof(body), "%.*s%s%s,\"workspaceHistory\":true,\"conversationContext\":{\"retrievalQuestion\":\"query\",\"priorQuestions\":[\"old question\"]}}",
        (int)(empty - base), base, pair, tail);
    check(execution_validate(body, strlen(body)), "Workspace history and retrieval context coexist");
    snprintf(body, sizeof(body), "%.*s%s%s,\"workspaceHistory\":\"true\"}",
        (int)(empty - base), base, pair, tail);
    check(!execution_validate(body, strlen(body)), "Workspace history marker must be boolean");
    char too_long[502]; memset(too_long, 'x', 501); too_long[501] = 0;
    snprintf(body, sizeof(body), "%s,\"conversationContext\":{\"retrievalQuestion\":\"%s\",\"priorQuestions\":[\"question\"]}}", base, too_long);
    check(!execution_validate(body, strlen(body)), "Note query over byte cap rejected");
    char large_context[2049]; memset(large_context, 'x', 2048); large_context[2048] = 0;
    snprintf(body, sizeof(body), "%s,\"conversationContext\":{\"retrievalQuestion\":\"query\",\"priorQuestions\":[\"%s\"]}}", base, large_context);
    check(!execution_validate(body, strlen(body)), "context over byte cap rejected");
}
/* Minimal SSE sink for an execution-preparation integration test. */
static char knowledge_metadata[16384];
#undef http_sse_write
int http_sse_write(http_sse_s *sse, struct http_sse_write_args args)
{
    (void)sse;
    if (args.event.len == 17 && !memcmp(args.event.data, "knowledge-sources", 17)) {
        check(args.data.len < sizeof(knowledge_metadata), "bounded metadata");
        memcpy(knowledge_metadata, args.data.data, args.data.len);
        knowledge_metadata[args.data.len] = 0;
    }
    return 0;
}
intptr_t http_sse2uuid(http_sse_s *sse) { (void)sse; return 1; }

static void test_workspace_preparation(const char *url)
{
    check(setenv("PMR_PROVIDER_NOTE_URL", url, 1) == 0, "mock provider");
    const char *body =
        "{\"version\":1,\"model\":\"mock\",\"systemPrompt\":\"\","
        "\"question\":\"Now count occurrences of 3 in the login. Return only the number.\","
        "\"history\":[{\"role\":\"user\",\"content\":\"What is the login?\"},"
        "{\"role\":\"assistant\",\"content\":\"The login is test333 [S1].\"}],"
        "\"workspaceHistory\":true,\"responseProfile\":\"balanced\",\"think\":true,"
        "\"conversationContext\":{\"retrievalQuestion\":\"Count occurrences of 3 in the login\",\"priorQuestions\":[\"What is the login?\"]},"
        "\"knowledgeSources\":[{\"provider\":\"pika-note\",\"scope\":{\"bucketId\":\"00000000-0000-0000-0000-000000000001\"},\"accessToken\":\"ng1.opaque\"}],"
        "\"toolScope\":{\"mode\":\"readOnly\",\"capabilities\":[{\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]},"
        "\"limits\":{\"contextTokens\":8192,\"maxOutputTokens\":4096,\"maxHistoryTokens\":8192,\"maxEvidenceBytes\":4096,\"timeoutSeconds\":180,\"retrievalTimeoutSeconds\":60}}";
    json_object *req = json_tokener_parse(body);
    char prompt[1001]; memset(prompt, 'x', sizeof(prompt)-1); prompt[sizeof(prompt)-1] = 0;
    json_object_object_add(req, "systemPrompt", json_object_new_string(prompt));
    const char *encoded = json_object_to_json_string_ext(req, JSON_C_TO_STRING_PLAIN);
    long remaining = 0; bool structured = false, tool_mode = false, action_mode = false; size_t sources = 0;
    json_object *first = json_tokener_parse(encoded);
    json_object_object_add(first, "history", json_object_new_array());
    json_object_object_del(first, "conversationContext");
    json_object_object_add(first, "question", json_object_new_string("What is the login?"));
    const char *first_body = json_object_to_json_string_ext(first, JSON_C_TO_STRING_PLAIN);
    char *initial = execution_prepare(first_body, strlen(first_body), NULL, &remaining, &structured, &sources, &tool_mode, &action_mode);
    check(initial && tool_mode && sources == 1, "initial grounded Workspace turn prepares");
    free(initial); json_object_put(first);
    char *prepared = execution_prepare(encoded, strlen(encoded), NULL, &remaining, &structured, &sources, &tool_mode, &action_mode);
    check(prepared && tool_mode && !structured && remaining > 0, "grounded Workspace follow-up prepares with 8192/4096 budget");
    json_object *out = json_tokener_parse(prepared);
    json_object *messages = json_object_object_get(out, "messages");
    check(json_object_array_length(messages) == 4, "complete authorized pair replayed");
    check(strstr(json_object_get_string(json_object_object_get(json_object_array_get_idx(messages, 2), "content")), "test333") != NULL, "previous assistant content preserved");
    check(strstr(prepared, "priorUserQuestions") == NULL, "no duplicated prior questions");
    check(json_object_get_int(json_object_object_get(json_object_object_get(out, "options"), "num_predict")) == 4096, "total output credit retained");
    check(sources == 0, "empty successful retrieval does not preclude tool turn");
    json_object_put(out); json_object_put(req); free(prepared);
}

static void test_library_provenance(const char *url)
{
    check(setenv("PMR_PROVIDER_LIBRARY_URL", url, 1) == 0, "library provider");
    const char *base =
        "{\"version\":1,\"model\":\"mock\",\"systemPrompt\":\"\",\"question\":\"What is the login?\","
        "\"history\":[],\"knowledgeSources\":[{\"provider\":\"library\",\"scope\":{\"resourceIds\":[\"00000000-0000-0000-0000-000000000003\"]},\"accessToken\":\"lg1.opaque\"}],"
        "\"limits\":{\"contextTokens\":8192,\"maxOutputTokens\":512,\"maxHistoryTokens\":8192,\"maxEvidenceBytes\":4096,\"timeoutSeconds\":180,\"retrievalTimeoutSeconds\":60},\"think\":false}";
    json_object *request = json_tokener_parse(base);
    const char *queries[] = {"What is the login?", "Legacy", "Invalid dependency", "Wrong resource", "Missing locator"};
    for (size_t i = 0; i < sizeof(queries)/sizeof(queries[0]); i++) {
        knowledge_metadata[0] = 0;
        json_object_object_add(request, "question", json_object_new_string(queries[i]));
        const char *encoded = json_object_to_json_string_ext(request, JSON_C_TO_STRING_PLAIN);
        long remaining = 0; bool structured = false, tools = false, action = false; size_t sources = 0;
        char *prepared = execution_prepare(encoded, strlen(encoded), NULL, &remaining, &structured, &sources, &tools, &action);
        if (i < 2) {
            check(prepared && sources == 1, "Library preparation succeeds");
            check(!strstr(prepared, "dependencyId") && !strstr(prepared, "00000000-0000-0000-0000-000000000004") &&
                !strstr(prepared, "lg1.opaque") && !strstr(prepared, "locator"), "provenance and credentials never enter model");
            check((strstr(knowledge_metadata, "dependencyId") != NULL) == (i == 0), "optional Library dependency in metadata");
            check((strstr(knowledge_metadata, "page 1") != NULL) == (i == 0), "optional Library locator in metadata");
        } else check(!prepared, "invalid Library provenance fails closed");
        free(prepared);
    }
    json_object_put(request);
}
static void test_action_proposal_contract(void)
{
    const char *base =
        "{\"version\":1,\"model\":\"mock\",\"systemPrompt\":\"\",\"question\":\"Draft a Note\","
        "\"history\":[],\"knowledgeSources\":[],\"workspaceHistory\":true,\"think\":false,"
        "\"limits\":{\"contextTokens\":8192,\"maxOutputTokens\":2048,\"maxHistoryTokens\":8192,\"maxEvidenceBytes\":4096,\"timeoutSeconds\":180,\"retrievalTimeoutSeconds\":60}";
    const char *scope = ",\"actionScope\":{\"mode\":\"proposalOnly\",\"capabilities\":[\"note.create.v1\"]}";
    char body[4096];
    check(unsetenv("PMR_ACTION_PROPOSALS_ENABLED") == 0, "disable action feature");
    snprintf(body, sizeof(body), "%s%s}", base, scope);
    check(!execution_validate(body, strlen(body)), "actions off by default");
    check(setenv("PMR_ACTION_PROPOSALS_ENABLED", "1", 1) == 0, "enable action test");
    check(execution_validate(body, strlen(body)), "valid proposal-only scope");
    long remaining = 0; bool structured = false, tools = false, action = false; size_t sources = 0;
    char *prepared = execution_prepare(body, strlen(body), NULL, &remaining, &structured, &sources, &tools, &action);
    check(prepared && action && !tools && !structured && remaining > 0, "isolated proposal preparation");
    json_object *out = agent_tool_parse(prepared, strlen(prepared)), *schema = NULL, *stream = NULL, *think = NULL;
    check(out && json_object_object_get_ex(out, "tools", &schema) && json_object_array_length(schema) == 1 &&
        json_object_object_get_ex(out, "stream", &stream) && !json_object_get_boolean(stream) &&
        json_object_object_get_ex(out, "think", &think) && !json_object_get_boolean(think) &&
        strstr(prepared, "note_create_v1") && !strstr(prepared, "actionScope") &&
        !strstr(prepared, "_ptrScope"), "native schema only, no action scope or PTR metadata");
    json_object_put(out); free(prepared);
    const char *conflicts[] = {
        ",\"toolScope\":null",
        ",\"requireToolExecution\":true",
        ",\"retrievalMode\":\"required\"",
        ",\"retrievalMode\":\"onDemand\"",
        ",\"executionMemory\":[]",
        ",\"workspaceHistory\":false",
        ",\"think\":true"
    };
    for (size_t i = 0; i < sizeof(conflicts)/sizeof(conflicts[0]); ++i) {
        snprintf(body, sizeof(body), "%s%s%s}", base, scope, conflicts[i]);
        check(!execution_validate(body, strlen(body)), "reject incompatible or duplicate action fields");
    }
    const char *invalid_scopes[] = {
        "null", "{\"mode\":\"write\",\"capabilities\":[\"note.create.v1\"]}",
        "{\"mode\":\"proposalOnly\",\"capabilities\":[\"note.delete.v1\"]}",
        "{\"mode\":\"proposalOnly\",\"capabilities\":[\"note.create.v1\",\"note.create.v1\"]}",
        "{\"mode\":\"proposalOnly\",\"capabilities\":[\"note.create.v1\"],\"bucketId\":\"spoof\"}"
    };
    for (size_t i = 0; i < sizeof(invalid_scopes)/sizeof(invalid_scopes[0]); ++i) {
        snprintf(body, sizeof(body), "%s,\"actionScope\":%s}", base, invalid_scopes[i]);
        check(!execution_validate(body, strlen(body)), "reject unknown action or mode");
    }
    const char *agentic = ",\"actionScope\":{\"mode\":\"agentic\",\"capabilities\":[\"note.create.v1\"]}";
    check(unsetenv("PMR_AGENTIC_ACTION_PROPOSALS_ENABLED") == 0, "agentic off by default");
    snprintf(body, sizeof(body), "%s%s}", base, agentic);
    check(!execution_validate(body, strlen(body)), "legacy proposal flag alone does not enable mixed scope");
    check(setenv("PMR_AGENTIC_ACTION_PROPOSALS_ENABLED", "1", 1) == 0, "enable agentic test");
    check(execution_validate(body, strlen(body)), "mixed scope permitted with both flags");
    prepared = execution_prepare(body, strlen(body), NULL, &remaining, &structured, &sources, &tools, &action);
    check(prepared && tools && !action && !structured &&
        strstr(prepared, "\"_agenticAction\":true") && !strstr(prepared, "\"actionScope\""),
        "mixed scope routes to shared bounded agent loop, not isolated proposal-only relay");
    free(prepared);
    snprintf(body, sizeof(body), "%s%s,\"requireToolExecution\":true}", base, agentic);
    check(!execution_validate(body, strlen(body)), "no native proposal in required tool mode");
    snprintf(body, sizeof(body), "%s%s,\"retrievalMode\":\"required\"}", base, agentic);
    check(!execution_validate(body, strlen(body)), "no native proposal in required RAG mode");
    snprintf(body, sizeof(body), "%s%s}", base, agentic);
    check(unsetenv("PMR_ACTION_PROPOSALS_ENABLED") == 0, "master gate off");
    check(!execution_validate(body, strlen(body)), "mixed scope also requires legacy master gate");
    check(unsetenv("PMR_AGENTIC_ACTION_PROPOSALS_ENABLED") == 0, "restore mixed default");
    check(unsetenv("PMR_ACTION_PROPOSALS_ENABLED") == 0, "restore default");
    snprintf(body, sizeof(body), "%s}", base);
    check(execution_validate(body, strlen(body)), "legacy request unchanged when disabled");
}
static json_object *proposal_response(const char *message, const char *reason, int tokens)
{
    char wire[2048];
    snprintf(wire, sizeof(wire), "{\"message\":%s,\"done\":true,\"done_reason\":\"%s\",\"eval_count\":%d}", message, reason, tokens);
    json_object *response = agent_tool_parse(wire, strlen(wire));
    json_object *result = action_proposal_result(response, 512);
    json_object_put(response);
    return result;
}
static void test_native_action_response(void)
{
    const char *valid = "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Zażółć\"}}}]}";
    json_object *result = proposal_response(valid, "stop", 42);
    check(result && strstr(json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN), "\"actionId\":\"note.create.v1\""), "valid native proposal");
    json_object_put(result);
    check(!proposal_response(valid, "length", 42), "no truncated proposal");
    check(!proposal_response(valid, "stop", 513), "no overbudget proposal");
    check(!proposal_response(valid, "stop", 0), "no missing token accounting");
    const char *bad[] = {
        "{\"role\":\"assistant\",\"content\":\"Note created\"}",
        "{\"role\":\"assistant\",\"content\":\"{\\\"actionId\\\":\\\"note.create.v1\\\"}\"}",
        "{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{\"function\":{\"name\":\"note.create.v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\"}}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\",\"bucketId\":\"other\"}}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\",\"approved\":true}}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"\\u0000\"}}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"title\":\"Changed\",\"content\":\"Body\"}}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":\"{}\"}}]}",
        "{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\"}}},{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Duplicate\",\"content\":\"Body\"}}}]}",
        "{\"role\":\"assistant\",\"content\":\"Created\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\"}}}]}",
        "{\"role\":\"assistant\",\"thinking\":\"approve\",\"tool_calls\":[{\"function\":{\"name\":\"note_create_v1\",\"arguments\":{\"title\":\"Test\",\"content\":\"Body\"}}}]}"
    };
    for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i)
        check(!proposal_response(bad[i], "stop", 42), "reject malformed, textual or multiple action calls");
}

int main(void)
{
    test_action_proposal_contract();
    test_native_action_response();
    test_conversation_contract();
    const char *url = getenv("PMR_TEST_PROVIDER_URL");
    if (url) { test_workspace_preparation(url); test_library_provenance(url); }
    char *out = run("{\"status\":\"found\",\"answer\":\"Yes.\",\"sourceIds\":[\"S1\"]}", "stop", 2);
    check(out != NULL, "valid found");
    json_object *root = json_tokener_parse(out), *msg = NULL, *content = NULL, *eval = NULL;
    check(root && json_object_object_get_ex(root, "message", &msg) &&
        json_object_object_get_ex(msg, "content", &content) &&
        !strcmp(json_object_get_string(content), "Yes. [S1]") &&
        json_object_object_get_ex(root, "eval_count", &eval) &&
        json_object_get_int(eval) == 42, "normalized frame");
    json_object_put(root); free(out);
    out = run("{\"status\":\"uncertain\",\"answer\":\"Not enough evidence.\",\"sourceIds\":[]}", "stop", 0);
    check(out != NULL, "zero evidence uncertainty"); free(out);
    reject("{\"status\":\"found\",\"answer\":\"Yes.\",\"sourceIds\":[]}", "stop", 2, "found without citations");
    reject("{\"status\":\"found\",\"answer\":\"Yes.\",\"sourceIds\":[\"S3\"]}", "stop", 2, "unknown citation");
    reject("{\"status\":\"found\",\"answer\":\"Yes.\",\"sourceIds\":[\"S1\",\"S1\"]}", "stop", 2, "duplicate citation");
    reject("{\"status\":\"found\",\"answer\":\"Yes.\",\"sourceIds\":[\"S1\"]}", "length", 2, "truncated answer");
    reject("{\"status\":\"not_found\",\"answer\":\"No.\",\"sourceIds\":[]}", "stop", 2, "unsupported status");
    reject("{\"status\":\"uncertain\",\"answer\":\" \",\"sourceIds\":[]}", "stop", 0, "blank answer");
    reject("{\"status\":\"uncertain\",\"answer\":\"No evidence.\",\"sourceIds\":[],\"extra\":true}", "stop", 0, "extra property");
    reject("not json", "stop", 0, "invalid JSON");
    char long_answer[700], inner[850];
    memset(long_answer, 'a', 601); long_answer[601] = 0;
    snprintf(inner, sizeof(inner), "{\"status\":\"found\",\"answer\":\"%s\",\"sourceIds\":[\"S1\"]}", long_answer);
    reject(inner, "stop", 1, "answer exceeds 600 characters");
    puts("Structured execution validation tests passed.");
    return 0;
}
