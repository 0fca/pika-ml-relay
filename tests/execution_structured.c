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
int main(void)
{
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
