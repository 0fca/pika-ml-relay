#include "../src/agent_tools.h"
#include "../src/agent_round.h"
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
    char alias[AGENT_TOOL_ALIAS_SIZE];
    check(root && agent_tool_proposal(root, selected, &entry, &args, alias) == expected, body);
    json_object_put(selected);
    json_object_put(root);
}

static bool thinking_sink(void *context, const char *text)
{
    size_t *bytes = context;
    *bytes += strlen(text);
    return true;
}

static void test_round_stream(void)
{
    size_t thinking = 0;
    agent_round *round = agent_round_new(true, thinking_sink, &thinking);
    const char *wire =
        "{\"message\":{\"role\":\"assistant\",\"thinking\":\"first\"},\"done\":false}\n"
        "{\"message\":{\"role\":\"assistant\",\"content\":\"An\"},\"done\":false}\n"
        "{\"message\":{\"role\":\"assistant\",\"content\":\"swer\"},\"done\":false}\n"
        "{\"message\":{\"role\":\"assistant\"},\"done\":true,\"done_reason\":\"stop\",\"eval_count\":8}\n";
    for (size_t i = 0; i < strlen(wire); ++i)
        check(agent_round_feed(round, wire + i, 1), "fragmented stream");
    json_object *result = agent_round_finish(round);
    check(thinking == 5 && result && strstr(json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN),
        "\"content\":\"Answer\"") && !strstr(json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN), "first"),
        "typed thinking kept out of answer");
    json_object_put(result);
    check(!agent_round_feed(round, wire, strlen(wire)), "records after terminal rejected");
    agent_round_free(round);
    round = agent_round_new(false, thinking_sink, &thinking);
    check(!agent_round_feed(round, wire, strlen(wire)), "unexpected thinking rejected");
    agent_round_free(round);
    round = agent_round_new(false, thinking_sink, &thinking);
    const char *incomplete = "{\"message\":{\"role\":\"assistant\",\"content\":\"partial\"},\"done\":false}\n";
    check(agent_round_feed(round, incomplete, strlen(incomplete)) && !agent_round_finish(round), "terminal required");
    agent_round_free(round);
}

int main(void)
{
    const char *invalid_utf8[] = {
        "{\"text\":\"\xc0\xaf\"}", "{\"text\":\"\xed\xa0\x80\"}",
        "{\"text\":\"\xf4\x90\x80\x80\"}", "{\"text\":\"\xe2\x82\"}",
        "{\"text\":\"\xe0\x80\x80\"}", "{\"text\":\"\xf0\x80\x80\x80\"}",
        "{\"text\":\"\x80\"}", "{\"text\":\"\xf5\x80\x80\x80\"}",
        "{\"\xed\xbf\xbf\":1}"
    };
    for (size_t i = 0; i < sizeof(invalid_utf8)/sizeof(invalid_utf8[0]); ++i)
        check(!agent_tool_parse(invalid_utf8[i], strlen(invalid_utf8[i])), "invalid UTF-8 rejected");
    const char *valid_utf8 = "{\"text\":\"\xc2\x80\xdf\xbf\xe0\xa0\x80\xed\x9f\xbf"
                             "\xee\x80\x80\xef\xbf\xbf\xf0\x90\x80\x80\xf4\x8f\xbf\xbf\"}";
    json_object *valid = agent_tool_parse(valid_utf8, strlen(valid_utf8));
    check(valid != NULL, "valid UTF-8 boundaries accepted");
    json_object_put(valid);
    test_round_stream();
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
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"call_6mclrwsu\",\"function\":{\"index\":0,\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":\"x\"}}}]}}", 1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"bad/id\",\"function\":{\"index\":0,\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":\"x\"}}}]}}", -1);
    proposal("{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"\",\"function\":{\"index\":0,\"name\":\"ptr_tool_1\",\"arguments\":{\"text\":\"x\"}}}]}}", -1);
    puts("agent tool proposal checks: ok");
    return 0;
}
