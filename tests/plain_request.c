#include "../src/plain_request.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool result, const char *name)
{
    if (!result) {
        fprintf(stderr, "plain request failed: %s\n", name);
        exit(EXIT_FAILURE);
    }
}

static void request(const char *input, bool accepted)
{
    char *output = NULL;
    check(pmr_plain_request(input, strlen(input), &output) == accepted, input);
    if (accepted) {
        check(output != NULL, "accepted request has output");
        check(strstr(output, "\"tools\":") == NULL, "no tools advertised");
        check(strstr(output, "\"tool_calls\":") == NULL, "no tool calls forwarded");
    } else {
        check(output == NULL, "rejected request has no output");
    }
    free(output);
}

int main(void)
{
    request("{\"model\":\"test\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}],\"stream\":false}", true);
    request("{\"messages\":[],\"tools\":null}\r\n", true);
    request("{\"messages\":[{\"role\":\"assistant\",\"tool_calls\":[]}],\"tools\":[]}", true);
    request("{\"messages\":[],\"tools\":[{}]}", false);
    request("{\"messages\":[],\"tools\":{}}", false);
    request("{\"messages\":[],\"tool_calls\":[{}]}", false);
    request("{\"messages\":[{\"role\":\"tool\",\"content\":\"result\"}]}", false);
    request("{\"messages\":[{\"role\":\"assistant\",\"tool_calls\":[{}]}]}", false);
    request("{\"messages\":[{\"role\":\"assistant\",\"tool_calls\":true}]}", false);
    request("{\"messages\":[{\"role\":\"assistant\",\"tools\":[{}]}]}", false);
    request("{\"messages\":[null]}", false);
    request("{\"messages\":{}}", false);
    request("{\"messages\":[]}{}", false);
    request("{\"messages\":[],}", false);
    request("[]", false);

    const char *tool = "{\"message\":{\"tool_calls\":[{}]}}";
    const char *normal = "{\"message\":{\"content\":\"hello\",\"tool_calls\":[]}}";
    check(pmr_plain_response_has_tools(tool, strlen(tool)), "model tool call");
    check(!pmr_plain_response_has_tools(normal, strlen(normal)), "ordinary response");
    puts("plain inference request checks: ok");
    return EXIT_SUCCESS;
}
