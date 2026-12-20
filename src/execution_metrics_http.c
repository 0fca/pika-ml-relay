#define _GNU_SOURCE
#include "execution_metrics_http.h"
#include "execution_metrics.h"
#include "http.h"
#include <stdlib.h>
#include <string.h>

static void metrics_request(http_s *h)
{
    fio_str_info_s path = fiobj_obj2cstr(h->path), method = fiobj_obj2cstr(h->method);
    if (method.len != 3 || memcmp(method.data,"GET",3) ||
        path.len != 8 || memcmp(path.data,"/metrics",8)) {
        http_send_error(h,404);
        return;
    }
    char *body = em_render();
    if (!body) { http_send_error(h,503); return; }
    const char *type = "text/plain; version=0.0.4; charset=utf-8";
    http_set_header(h,HTTP_HEADER_CONTENT_TYPE,fiobj_str_new(type,strlen(type)));
    http_send_body(h,body,strlen(body));
    free(body);
}

bool em_http_start(const char *application_port)
{
    if (!em_prometheus_enabled()) return true;
    const char *binding = getenv("PMR_METRICS_BIND");
    const char *port = getenv("PMR_METRICS_PORT");
    if (!binding) binding = "127.0.0.1";
    if (!port) port = "9464";
    if (!*port || strspn(port,"0123456789") != strlen(port) || strlen(port)>5 ||
        !*binding || atoi(port)<1 || atoi(port)>65535 ||
        (application_port && atoi(port)==atoi(application_port))) return false;
    return http_listen(port,binding,.on_request=metrics_request,.max_body_size=1024,.timeout=5) != -1;
}
