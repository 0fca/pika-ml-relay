/* Include implementation only in this parser/serialization unit test. */
#include "../src/ptr_client.c"
#include <assert.h>

static bool parses(const char *s)
{
    reply r={0};
    r.len=strlen(s); memcpy(r.data,s,r.len);
    parser p;
    return parse(&p,&r);
}
int main(void)
{
    assert(origin_valid("https://ptr:8443"));
    assert(origin_valid("https://ptr.internal"));
    assert(!origin_valid("http://ptr:8443"));
    assert(!origin_valid("https://ptr@host"));
    assert(!origin_valid("https://ptr:8443/other"));
    assert(!origin_valid("https://ptr:99999"));
    assert(!origin_valid("https://ptr?x"));
    assert(!origin_valid("https://127.0.0.1"));
    assert(!origin_valid("https://ptr..example"));
    assert(valid_id("12345678-1234-1234-1234-123456789abc"));
    assert(!valid_id("00000000-0000-0000-0000-000000000000"));
    assert(!valid_id("12345678-1234-1234-1234-123456789ABC"));
    ptr_stats stats;
    assert(stats_for("\xc5\x81\xf0\x9f\x98\x80\n",7,&stats));
    assert(stats.utf8_bytes==7 && stats.code_points==3 && stats.line_count==2);
    assert(stats_for("",0,&stats) && stats.line_count==0);
    assert(!stats_for("\xc0\x80",2,&stats));
    assert(!stats_for("\xed\xa0\x80",3,&stats));
    assert(!stats_for("a\0b",3,&stats));
    assert(parses("{\"a\":[1,true,null,{\"x\":\"y\"}],\"b\":false}\n"));
    assert(!parses("{\"a\":1,\"a\":2}"));
    assert(!parses("{\"a\":{\"x\":1,\"x\":2}}"));
    assert(!parses("{\"a\":01}"));
    assert(!parses("{\"a\":1.0}"));
    assert(!parses("{\"a\":1}{}"));
    assert(!parses("{\"a\":1,}"));
    assert(!parses("{\"a\":\"\\u0000\"}"));
    assert(!parses("{\"a\":18446744073709551616}"));
    request_body b={0};
    assert(quoted(&b,"\"\\\n",3));
    assert(!strcmp(b.data,"\"\\\"\\\\\\u000a\""));
    reply r={0};
    assert(receive("x",SIZE_MAX,2,&r)==0 && r.overflow);
    puts("PTR unit tests passed");
    return 0;
}
