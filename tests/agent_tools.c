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
    json_object *selected = json_tokener_parse("[{\"inputSchema\":{\"text\":\"string\"}}]");
    json_object *entry, *args;
    char alias[24];
    check(root && agent_tool_proposal(root, selected, &entry, &args, alias) == expected, body);
    json_object_put(selected);
    json_object_put(root);
}

int main(void)
{
    json_object *catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[]}");
    check(agent_tool_catalog_valid(catalog), "legacy catalog");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\",\"topaz\"]}");
    check(agent_tool_catalog_valid(catalog), "verified Topaz catalog");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\",\"native\"]}");
    check(!agent_tool_catalog_valid(catalog), "unrecognized engine rejected");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"},{\"engine\":\"topaz\",\"available\":false,\"reason\":\"probe_failed\"}]}");
    check(agent_tool_catalog_valid(catalog), "installed unqualified Topaz");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\",\"topaz\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"},{\"engine\":\"topaz\",\"available\":true,\"reason\":\"ready\"}]}");
    check(agent_tool_catalog_valid(catalog), "both ready");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"}]}");
    check(agent_tool_catalog_valid(catalog), "Python only");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\",\"topaz\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"},{\"engine\":\"topaz\",\"available\":false,\"reason\":\"probe_failed\"}]}");
    check(!agent_tool_catalog_valid(catalog), "contradictory status rejected");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"},{\"engine\":\"topaz\",\"available\":false,\"reason\":\"secret diagnostic\"}]}");
    check(!agent_tool_catalog_valid(catalog), "unknown reason rejected");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"},{\"engine\":\"python\",\"available\":false,\"reason\":\"probe_failed\"}]}");
    check(!agent_tool_catalog_valid(catalog), "duplicate engine rejected");
    json_object_put(catalog);
    catalog = json_tokener_parse("{\"protocolVersion\":2,\"capabilities\":[],\"engines\":[\"python\",\"topaz\"],\"engineStatuses\":[{\"engine\":\"python\",\"available\":true,\"reason\":\"ready\"}]}");
    check(!agent_tool_catalog_valid(catalog), "missing ready engine rejected");
    json_object_put(catalog);
    const char *scope = "{\"mode\":\"readOnly\",\"capabilities\":[{\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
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
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"type\":\"function\",\"function\":{\"index\":0,\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":\"ą😀\\n\"}}}]}}", 1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"unknown\",\"arguments\":{\"text\":\"x\"}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":\"x\",\"command\":\"x\"}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":true}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{},{}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":null}}", -1);
    puts("agent tool proposal checks: ok");
    return 0;
}
