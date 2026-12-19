#define _POSIX_C_SOURCE 200809L
#include "execution.h"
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
int main(void)
{
    test_conversation_contract();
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
