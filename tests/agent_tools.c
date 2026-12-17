#include "../src/agent_tools.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool valid, const char *label)
{
    if (!valid) { fprintf(stderr, "agent tool test failed: %s\n", label); exit(1); }
}

static void proposal(const char *body, int expected)
{
    json_object *root = agent_tool_parse(body, strlen(body));
    const char *text;
    size_t length;
    check(root && agent_tool_proposal(root, &text, &length) == expected, body);
    if (expected == 1) check(length == strlen(text), "typed argument");
    json_object_put(root);
}

int main(void)
{
    const char *scope = "{\"mode\":\"readOnly\",\"toolId\":\"fixture.text_stats\",\"toolVersion\":1}";
    json_object *root = agent_tool_parse(scope, strlen(scope));
    check(agent_tool_scope_valid(root), "approved exact scope");
    json_object_put(root);
    root = json_tokener_parse("{\"mode\":\"write\",\"toolId\":\"fixture.text_stats\",\"toolVersion\":1}");
    check(!agent_tool_scope_valid(root), "write denied");
    json_object_put(root);
    const char *dup = "{\"x\":1,\"\\u0078\":2}";
    check(agent_tool_parse(dup, strlen(dup)) == NULL, "duplicate escaped key");
    const char *nested = "{\"x\":{\"text\":\"a\",\"text\":\"b\"}}";
    check(agent_tool_parse(nested, strlen(nested)) == NULL, "duplicate nested key");
    proposal("{\"message\":{\"role\":\"assistant\",\"content\":\"answer\"}}", 0);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"type\":\"function\",\"function\":{\"index\":0,\"name\":\"fixture_text_stats_v1\",\"arguments\":{\"text\":\"ą😀\\n\"}}}]}}", 1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"unknown\",\"arguments\":{\"text\":\"x\"}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"fixture_text_stats_v1\",\"arguments\":{\"text\":\"x\",\"command\":\"x\"}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"fixture_text_stats_v1\",\"arguments\":{\"text\":true}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{},{}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":null}}", -1);
    puts("agent tool proposal checks: ok");
    return 0;
}
