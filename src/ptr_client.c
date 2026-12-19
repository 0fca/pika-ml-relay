#define _POSIX_C_SOURCE 200809L
#include "ptr_client.h"

#include <curl/curl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BODY_MAX 16384
#define REPLY_MAX 8192
#define TOKEN_MAX 128
#define DEPTH_MAX 8

static int64_t clock_ms(clockid_t clock)
{
    struct timespec ts;
    if (clock_gettime(clock, &ts) || ts.tv_sec < 0 ||
        ts.tv_sec > INT64_MAX / 1000 - 1) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
int64_t ptr_mono_ms(void) { return clock_ms(CLOCK_MONOTONIC); }

static bool copy_env(char *dst, size_t size, const char *name)
{
    const char *v = getenv(name);
    if (!v || !*v || strlen(v) >= size) return false;
    strcpy(dst, v);
    return true;
}
static bool number_env(const char *name, long fallback, long max, long *out)
{
    const char *v = getenv(name);
    if (!v || !*v) { *out = fallback; return true; }
    for (const char *p = v; *p; ++p)
        if (*p < '0' || *p > '9') return false;
    errno = 0;
    long n = strtol(v, NULL, 10);
    if (errno || n < 1 || n > max) return false;
    *out = n;
    return true;
}
static bool tls_file(const char *path)
{
    struct stat s;
    return path[0] == '/' && !stat(path, &s) && S_ISREG(s.st_mode) &&
           access(path, R_OK) == 0;
}
static bool alpha_num(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}
/* Deliberately narrow host[:port] origin: no IP literals, credentials,
 * escaping, query, fragments, paths, or ambiguous slash forms. */
static bool origin_valid(const char *s)
{
    if (strncmp(s, "https://", 8)) return false;
    const char *p = s + 8;
    size_t label = 0, host = 0;
    bool has_letter = false;
    for (; *p && *p != ':'; ++p, ++host) {
        if (*p == '.') {
            if (!label || p[-1] == '-') return false;
            label = 0;
        } else {
            if (!alpha_num(*p) && (*p != '-' || !label)) return false;
            if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z'))
                has_letter = true;
            if (++label > 63) return false;
        }
    }
    if (!host || host > 253 || !label || p[-1] == '-' || !has_letter) return false;
    if (!*p) return true;
    unsigned port = 0;
    if (!*++p) return false;
    for (; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        port = port * 10 + (unsigned)(*p - '0');
        if (port > 65535) return false;
    }
    return port > 0;
}

ptr_status ptr_config_init(ptr_config *c)
{
    if (!c) return PTR_CONFIG_ERROR;
    memset(c, 0, sizeof(*c));
    const char *enabled = getenv("PMR_PTR_ENABLED");
    if (!enabled || !strcmp(enabled, "false")) return PTR_DISABLED;
    if (strcmp(enabled, "true") ||
        !copy_env(c->origin, sizeof(c->origin), "PMR_PTR_URL") ||
        !origin_valid(c->origin) ||
        !copy_env(c->ca, sizeof(c->ca), "PMR_PTR_CA_FILE") ||
        !copy_env(c->cert, sizeof(c->cert), "PMR_PTR_CLIENT_CERT") ||
        !copy_env(c->key, sizeof(c->key), "PMR_PTR_CLIENT_KEY") ||
        !tls_file(c->ca) || !tls_file(c->cert) || !tls_file(c->key) ||
        !number_env("PMR_PTR_CONNECT_TIMEOUT_MS", 1000, 3000, &c->connect_ms) ||
        !number_env("PMR_PTR_REQUEST_TIMEOUT_MS", 7000, 15000, &c->request_ms) ||
        c->connect_ms > c->request_ms) return PTR_CONFIG_ERROR;
    c->enabled = true;
    return PTR_OK;
}

static bool valid_id(const char *s)
{
    if (!s || strlen(s) != 36) return false;
    bool nonzero = false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else {
            if (!((s[i] >= '0' && s[i] <= '9') ||
                  (s[i] >= 'a' && s[i] <= 'f'))) return false;
            if (s[i] != '0') nonzero = true;
        }
    }
    return nonzero;
}

/* Validate strict, non-NUL UTF-8 and independently derive fixture result. */
static bool stats_for(const char *s, size_t n, ptr_stats *o)
{
    if (!s || n > PTR_FIXTURE_TEXT_MAX) return false;
    *o = (ptr_stats){.utf8_bytes = (uint32_t)n, .line_count = n ? 1 : 0};
    for (size_t i = 0; i < n;) {
        unsigned char c = (unsigned char)s[i++];
        unsigned code = c, extra = 0, minimum = 0;
        if (!c) return false;
        if (c < 0x80) { if (c == '\n') ++o->line_count; }
        else if (c >= 0xc2 && c <= 0xdf) { code = c & 31; extra = 1; minimum = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { code = c & 15; extra = 2; minimum = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { code = c & 7; extra = 3; minimum = 0x10000; }
        else return false;
        if (extra > n - i) return false;
        while (extra--) {
            unsigned char b = (unsigned char)s[i++];
            if ((b & 0xc0) != 0x80) return false;
            code = (code << 6) | (b & 63);
        }
        if (code < minimum || code > 0x10ffff ||
            (code >= 0xd800 && code <= 0xdfff)) return false;
        ++o->code_points;
    }
    return true;
}

typedef struct {
    char data[BODY_MAX + 1];
    size_t len;
} request_body;
static bool append(request_body *b, const char *s, size_t n)
{
    if (n > BODY_MAX - b->len) return false;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
    return true;
}
static bool literal(request_body *b, const char *s) { return append(b, s, strlen(s)); }
static bool quoted(request_body *b, const char *s, size_t n)
{
    if (!literal(b, "\"")) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            char escaped[] = {'\\', (char)c};
            if (!append(b, escaped, 2)) return false;
        } else if (c < 32) {
            char escaped[7];
            snprintf(escaped, sizeof(escaped), "\\u%04x", c);
            if (!append(b, escaped, 6)) return false;
        } else if (!append(b, s + i, 1)) return false;
    }
    return literal(b, "\"");
}

typedef struct {
    char data[REPLY_MAX + 1];
    size_t len;
    bool overflow;
    const atomic_bool *cancelled;
    int64_t deadline;
} reply;

static size_t receive(char *p, size_t size, size_t count, void *arg)
{
    reply *r = arg;
    if (size && count > SIZE_MAX / size) { r->overflow = true; return 0; }
    size_t n = size * count;
    if (n > REPLY_MAX - r->len) { r->overflow = true; return 0; }
    memcpy(r->data + r->len, p, n);
    r->len += n;
    r->data[r->len] = 0;
    return n;
}
static int progress(void *arg, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    reply *r = arg;
    int64_t now = ptr_mono_ms();
    return (r->cancelled && atomic_load(r->cancelled)) || now < 0 || now >= r->deadline;
}

static ptr_status exchange_with_secret(const ptr_config *c, const char *path, const char *body,
                           int64_t deadline, const atomic_bool *cancelled,
                           reply *r, long *http_status, const char *publication_secret)
{
    if (!c || !c->enabled) return PTR_DISABLED;
    if (cancelled && atomic_load(cancelled)) return PTR_CANCELLED;
    int64_t now = ptr_mono_ms();
    if (now < 0 || deadline <= now) return PTR_TIMEOUT;
    long total = (deadline - now < c->request_ms) ? (long)(deadline - now) : c->request_ms;
    long connect = total < c->connect_ms ? total : c->connect_ms;
    *r = (reply){.cancelled = cancelled, .deadline = now + total};
    char url[384];
    int written = snprintf(url, sizeof(url), "%s%s", c->origin, path);
    if (written < 0 || (size_t)written >= sizeof(url)) return PTR_CONFIG_ERROR;
    CURL *curl = curl_easy_init();
    if (!curl) return PTR_TRANSPORT;
    struct curl_slist *headers = NULL;
    ptr_status status = PTR_TRANSPORT;
    headers = curl_slist_append(NULL, "Content-Type: application/json");
    if (!headers) goto done;
    if (publication_secret) {
        char header[100];
        int n = snprintf(header, sizeof(header), "X-PTR-Publication-Secret: %s", publication_secret);
        if (n < 0 || (size_t)n >= sizeof(header)) goto done;
        struct curl_slist *added = curl_slist_append(headers, header);
        if (!added) goto done;
        headers = added;
    }
#define SET(option, value) do { if (curl_easy_setopt(curl, option, value) != CURLE_OK) goto done; } while (0)
    SET(CURLOPT_URL, url);
    SET(CURLOPT_PROTOCOLS_STR, "https");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    SET(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3);
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_CAINFO, c->ca);
    SET(CURLOPT_CAPATH, NULL);
    SET(CURLOPT_SSLCERT, c->cert);
    SET(CURLOPT_SSLKEY, c->key);
    SET(CURLOPT_CONNECTTIMEOUT_MS, connect);
    SET(CURLOPT_TIMEOUT_MS, total);
    SET(CURLOPT_WRITEFUNCTION, receive);
    SET(CURLOPT_WRITEDATA, r);
    SET(CURLOPT_XFERINFOFUNCTION, progress);
    SET(CURLOPT_XFERINFODATA, r);
    SET(CURLOPT_NOPROGRESS, 0L);
    SET(CURLOPT_HTTPHEADER, headers);
    if (body) {
        SET(CURLOPT_POST, 1L);
        SET(CURLOPT_POSTFIELDS, body);
        SET(CURLOPT_POSTFIELDSIZE, (long)strlen(body));
    }
    CURLcode code = curl_easy_perform(curl);
    if (cancelled && atomic_load(cancelled)) { status = PTR_CANCELLED; goto done; }
    if (code == CURLE_OPERATION_TIMEDOUT || ptr_mono_ms() >= r->deadline) {
        status = PTR_TIMEOUT; goto done;
    }
    if (r->overflow) { status = PTR_PROTOCOL_ERROR; goto done; }
    if (code != CURLE_OK) goto done;
    char *type = NULL;
    if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http_status) != CURLE_OK ||
        curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK ||
        !type || strcmp(type, "application/json") || !r->len) {
        status = PTR_PROTOCOL_ERROR; goto done;
    }
    status = PTR_OK;
done:
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return status;
#undef SET
}

static ptr_status exchange(const ptr_config *c, const char *path, const char *body,
                           int64_t deadline, const atomic_bool *cancelled,
                           reply *r, long *http_status)
{
    return exchange_with_secret(c, path, body, deadline, cancelled, r, http_status, NULL);
}

/* Protocol v1 replies contain only fixed ASCII identifiers, unsigned integers,
 * booleans and null; no arbitrary tool text. Reject escapes and non-ASCII in
 * reply strings, duplicate keys, extra fields, and trailing data. The parser is
 * intentionally limited to this fixture contract, not general JSON. */
typedef enum { J_OBJECT, J_ARRAY, J_STRING, J_UINT, J_TRUE, J_FALSE, J_NULL } jtype;
typedef struct { jtype type; const char *s; size_t len; unsigned end, children; uint64_t n; } token;
typedef struct { const char *p, *end; token t[TOKEN_MAX]; unsigned count; } parser;

static void whitespace(parser *p)
{
    while (p->p < p->end && strchr(" \t\r\n", *p->p) && *p->p) ++p->p;
}
static bool take(parser *p, char c)
{
    whitespace(p);
    if (p->p == p->end || *p->p != c) return false;
    ++p->p;
    return true;
}
static bool same(const token *a, const token *b)
{
    return a->len == b->len && !memcmp(a->s, b->s, a->len);
}
static bool string_token(parser *p, token *t)
{
    if (!take(p, '"')) return false;
    t->type = J_STRING;
    t->s = p->p;
    while (p->p < p->end && *p->p != '"') {
        unsigned char c = (unsigned char)*p->p++;
        if (c < 32 || c >= 127 || c == '\\') return false;
    }
    t->len = (size_t)(p->p - t->s);
    return take(p, '"');
}
static int value(parser *p, unsigned depth)
{
    whitespace(p);
    if (depth > DEPTH_MAX || p->count >= TOKEN_MAX || p->p == p->end) return -1;
    unsigned idx = p->count++;
    token *t = &p->t[idx];
    if (*p->p == '{' || *p->p == '[') {
        bool object = *p->p++ == '{';
        char close = object ? '}' : ']';
        t->type = object ? J_OBJECT : J_ARRAY;
        if (!take(p, close)) {
            do {
                if (object) {
                    if (p->count >= TOKEN_MAX) return -1;
                    unsigned key = p->count++;
                    if (!string_token(p, &p->t[key]) || !take(p, ':')) return -1;
                    p->t[key].end = key + 1;
                    for (unsigned prev = idx + 1; prev < key;
                         prev = p->t[prev + 1].end)
                        if (same(&p->t[prev], &p->t[key])) return -1;
                }
                if (value(p, depth + 1) < 0) return -1;
                ++t->children;
                if (take(p, close)) break;
                if (!take(p, ',')) return -1;
            } while (true);
        }
    } else if (*p->p == '"') {
        if (!string_token(p, t)) return -1;
    } else if (*p->p >= '0' && *p->p <= '9') {
        t->type = J_UINT;
        bool zero = *p->p == '0';
        do {
            unsigned d = (unsigned)(*p->p++ - '0');
            if (t->n > (UINT64_MAX - d) / 10) return -1;
            t->n = t->n * 10 + d;
            if (zero) break;
        } while (p->p < p->end && *p->p >= '0' && *p->p <= '9');
    } else {
        const char *word = *p->p == 't' ? "true" : *p->p == 'f' ? "false" : "null";
        size_t n = strlen(word);
        if ((size_t)(p->end - p->p) < n || memcmp(p->p, word, n)) return -1;
        t->type = *word == 't' ? J_TRUE : *word == 'f' ? J_FALSE : J_NULL;
        p->p += n;
    }
    t->end = p->count;
    return (int)idx;
}
static bool parse(parser *p, const reply *r)
{
    memset(p, 0, sizeof(*p));
    p->p = r->data;
    p->end = r->data + r->len;
    if (value(p, 0) != 0) return false;
    whitespace(p);
    return p->p == p->end && p->t[0].type == J_OBJECT;
}
static bool eq(const token *t, const char *s)
{
    return t && t->type == J_STRING && strlen(s) == t->len && !memcmp(t->s, s, t->len);
}
static const token *field(const parser *p, const token *o, const char *name)
{
    if (!o || o->type != J_OBJECT) return NULL;
    unsigned i = (unsigned)(o - p->t) + 1;
    for (; i < o->end; i = p->t[i+1].end)
        if (eq(&p->t[i], name)) return &p->t[i+1];
    return NULL;
}
static bool num(const token *t, uint64_t n) { return t && t->type == J_UINT && t->n == n; }
static bool type_is(const token *t, jtype type) { return t && t->type == type; }
static bool object(const token *t, unsigned n) { return type_is(t, J_OBJECT) && t->children == n; }
#define F(name) field(&p, root, name)

static ptr_status generic_error(const parser *p, long http)
{
    const token *root = &p->t[0];
    const token *err = field(p, root, "errorCode");
    if (!object(root, 2) || !num(field(p, root, "protocolVersion"), 1))
        return PTR_PROTOCOL_ERROR;
    if (http == 403 && eq(err, "UNAUTHORIZED")) return PTR_UNAUTHORIZED;
    if (http == 503 && eq(err, "UNAVAILABLE")) return PTR_UNAVAILABLE;
    if (http == 404 && eq(err, "NOT_FOUND")) return PTR_REJECTED;
    if (http == 400 && (eq(err, "INVALID_ROUTE") || eq(err, "INVALID_CANCEL") ||
        eq(err, "INVALID_CONTENT_TYPE") || eq(err, "INVALID_BODY") ||
        eq(err, "INVALID_REQUEST"))) return PTR_REJECTED;
    if (http == 413 && eq(err, "BODY_LIMIT")) return PTR_REJECTED;
    return PTR_PROTOCOL_ERROR;
}

static bool discovery_valid(const parser *p)
{
    const token *r = &p->t[0], *a = field(p,r,"capabilities");
    if (!object(r,4) || !num(field(p,r,"protocolVersion"),1) ||
        !num(field(p,r,"maxConcurrent"),2) || !num(field(p,r,"maxBodyBytes"),16384) ||
        !type_is(a,J_ARRAY) || a->children != 1) return false;
    const token *c = a+1;
    return object(c,8) && eq(field(p,c,"toolId"),"fixture.text_stats") &&
        num(field(p,c,"toolVersion"),1) && eq(field(p,c,"capabilityClass"),"read_only") &&
        eq(field(p,c,"inputSchema"),"pika.tool.v1.fixture.text_stats.arguments") &&
        eq(field(p,c,"resultSchema"),"pika.tool.v1.fixture.text_stats.result") &&
        num(field(p,c,"maxTextBytes"),4096) && num(field(p,c,"maxOutputBytes"),8192) &&
        num(field(p,c,"maxWallTimeMs"),5000);
}

ptr_status ptr_discover(const ptr_config *c, int64_t deadline, const atomic_bool *flag)
{
    reply r; long http;
    ptr_status s = exchange(c,"/internal/v1/capabilities",NULL,deadline,flag,&r,&http);
    if (s != PTR_OK) return s;
    parser p;
    if (!parse(&p,&r)) return PTR_PROTOCOL_ERROR;
    if (http != 200) return generic_error(&p,http);
    return discovery_valid(&p) ? PTR_OK : PTR_PROTOCOL_ERROR;
}

static ptr_status terminal(const reply *r, long http, const char *id,
                           const char *correlation, const ptr_stats *want)
{
    parser p;
    if (!parse(&p,r)) return PTR_PROTOCOL_ERROR;
    const token *root = &p.t[0];
    if (http != 200 && object(root,2)) return generic_error(&p,http);
    if (!object(root,9) || !num(F("protocolVersion"),1) || !eq(F("requestId"),id) ||
        !eq(F("correlationId"),correlation) || !eq(F("toolId"),"fixture.text_stats") ||
        !num(F("toolVersion"),1)) return PTR_PROTOCOL_ERROR;
    const token *result=F("result"), *state=F("status"), *err=F("errorCode"), *retry=F("retryable");
    if (http == 200) {
        if (!eq(state,"ok") || !type_is(err,J_NULL) || !type_is(retry,J_FALSE) ||
            !object(result,3) || !num(field(&p,result,"utf8Bytes"),want->utf8_bytes) ||
            !num(field(&p,result,"codePoints"),want->code_points) ||
            !num(field(&p,result,"lineCount"),want->line_count)) return PTR_PROTOCOL_ERROR;
        return PTR_OK;
    }
    if (!type_is(result,J_NULL)) return PTR_PROTOCOL_ERROR;
    if (http==429 && eq(state,"busy") && eq(err,"CAPACITY") && type_is(retry,J_TRUE)) return PTR_BUSY;
    if (http==503 && eq(state,"failed")) {
        if ((eq(err,"UNAVAILABLE") && type_is(retry,J_TRUE)) ||
            (eq(err,"SANDBOX_UNAVAILABLE") && type_is(retry,J_FALSE))) return PTR_UNAVAILABLE;
    }
    if (!type_is(retry,J_FALSE)) return PTR_PROTOCOL_ERROR;
    if (http==504 && eq(state,"timeout") && eq(err,"DEADLINE")) return PTR_TIMEOUT;
    if (http==409 && eq(state,"cancelled") && eq(err,"CANCELLED")) return PTR_CANCELLED;
    if (eq(state,"rejected") && ((http==400 && eq(err,"INVALID_DEADLINE")) ||
        (http==404 && eq(err,"UNKNOWN_TOOL")) || (http==409 && eq(err,"DUPLICATE_REQUEST"))))
        return PTR_REJECTED;
    if (http==500 && eq(state,"failed") && (eq(err,"WORKER_FAILED") ||
        eq(err,"OUTPUT_LIMIT") || eq(err,"INVALID_WORKER_RESULT") ||
        eq(err,"CANCELLED"))) return PTR_WORKER_FAILED;
    return PTR_PROTOCOL_ERROR;
}

ptr_status ptr_execute_fixture(const ptr_config *c, const char *id, const char *correlation,
                               const char *text, size_t n, int64_t deadline,
                               const atomic_bool *flag, ptr_stats *out)
{
    if (!c || !c->enabled) return PTR_DISABLED;
    if (out) memset(out,0,sizeof(*out));
    ptr_stats want;
    if (!out || !valid_id(id) || !valid_id(correlation) || !stats_for(text,n,&want))
        return PTR_INVALID_ARGUMENT;
    int64_t now=ptr_mono_ms(), wall=clock_ms(CLOCK_REALTIME);
    if (now<0 || wall<0 || deadline<=now) return PTR_TIMEOUT;
    int64_t remain=deadline-now;
    if (remain>c->request_ms) remain=c->request_ms;
    if (remain>15000) remain=15000;
    char timebuf[32];
    snprintf(timebuf,sizeof(timebuf),"%lld",(long long)(wall+remain));
    request_body b={0};
    if (!literal(&b,"{\"protocolVersion\":1,\"requestId\":") ||
        !quoted(&b,id,36) || !literal(&b,",\"correlationId\":") ||
        !quoted(&b,correlation,36) ||
        !literal(&b,",\"toolId\":\"fixture.text_stats\",\"toolVersion\":1,\"deadlineUnixMs\":") ||
        !literal(&b,timebuf) || !literal(&b,",\"arguments\":{\"text\":") ||
        !quoted(&b,text,n) || !literal(&b,"}}")) return PTR_INVALID_ARGUMENT;
    reply r; long http;
    ptr_status s=exchange(c,"/internal/v1/execute",b.data,now+remain,flag,&r,&http);
    if (s!=PTR_OK) return s;
    s=terminal(&r,http,id,correlation,&want);
    if (s==PTR_OK) *out=want;
    return s;
}

ptr_status ptr_cancel(const ptr_config *c, const char *id, int64_t deadline, const atomic_bool *flag)
{
    if (!valid_id(id)) return PTR_INVALID_ARGUMENT;
    char path[96];
    snprintf(path,sizeof(path),"/internal/v1/executions/%s/cancel",id);
    reply r; long http;
    ptr_status s=exchange(c,path,"",deadline,flag,&r,&http);
    if (s!=PTR_OK) return s;
    parser p;
    if (!parse(&p,&r)) return PTR_PROTOCOL_ERROR;
    const token *root=&p.t[0];
    if (http!=200) return generic_error(&p,http);
    return object(root,3) && num(F("protocolVersion"),1) && eq(F("requestId"),id) &&
        type_is(F("accepted"),J_TRUE) ? PTR_OK : PTR_PROTOCOL_ERROR;
}
#undef F

const char *ptr_status_name(ptr_status s)
{
    static const char *const names[]={"ok","disabled","config_error","invalid_argument",
        "transport","timeout","cancelled","protocol_error","unauthorized","rejected",
        "busy","unavailable","worker_failed"};
    return (unsigned)s < sizeof(names)/sizeof(*names) ? names[s] : "unknown";
}

static ptr_status registry_exchange(const ptr_config *c, const char *path, const char *body,
                                    int64_t deadline, const atomic_bool *cancelled, char **out)
{
    *out = NULL;
    reply r;
    long code = 0;
    ptr_status status = exchange(c, path, body, deadline, cancelled, &r, &code);
    if (status != PTR_OK) return status;
    if (code == 401 || code == 403) return PTR_UNAUTHORIZED;
    if (code == 429) return PTR_BUSY;
    if (code == 504) return PTR_TIMEOUT;
    if (code != 200) return PTR_REJECTED;
    if (memchr(r.data, 0, r.len)) return PTR_PROTOCOL_ERROR;
    *out = malloc(r.len + 1);
    if (!*out) return PTR_UNAVAILABLE;
    memcpy(*out, r.data, r.len);
    (*out)[r.len] = 0;
    return PTR_OK;
}
ptr_status ptr_registry_fetch(const ptr_config *c, int64_t deadline, const atomic_bool *cancelled, char **out)
{
    return registry_exchange(c, "/internal/v2/capabilities", NULL, deadline, cancelled, out);
}
ptr_status ptr_registry_invoke(const ptr_config *c, const char *body, int64_t deadline, const atomic_bool *cancelled, char **out)
{
    return registry_exchange(c, "/internal/v2/execute", body, deadline, cancelled, out);
}
int64_t ptr_registry_deadline(const ptr_config *c, int64_t deadline)
{
    int64_t remaining = deadline - ptr_mono_ms(), wall = clock_ms(CLOCK_REALTIME);
    if (remaining > c->request_ms) remaining = c->request_ms;
    if (remaining > 10000) remaining = 10000;
    return wall < 0 || remaining <= 0 ? -1 : wall + remaining;
}

ptr_status ptr_registry_publish(const ptr_config *c, const char *body, const char *secret,
                                int64_t deadline, long *http_status, char **out)
{
    *out = NULL;
    *http_status = 0;
    if (!secret || strlen(secret) != 64 || strspn(secret, "0123456789abcdef") != 64 ||
        !body || strlen(body) > 128U * 1024U) return PTR_INVALID_ARGUMENT;
    reply r;
    ptr_status status = exchange_with_secret(c, "/internal/v2/publications", body, deadline, NULL, &r,
                                              http_status, secret);
    if (status != PTR_OK) return status;
    if (memchr(r.data, 0, r.len)) return PTR_PROTOCOL_ERROR;
    *out = malloc(r.len + 1);
    if (!*out) return PTR_UNAVAILABLE;
    memcpy(*out, r.data, r.len);
    (*out)[r.len] = 0;
    return PTR_OK;
}
