#define _GNU_SOURCE
#include "../src/execution_metrics.h"
#include "../src/execution_metrics_http.h"
#include "http.h"
#include <stdlib.h>

static void app_request(http_s *h) { http_send_error(h,404); }

int main(void)
{
    const char *port = getenv("PMR_TEST_APP_PORT");
    if (!port || !em_configure()) return 2;
    if (http_listen(port,"127.0.0.1",.on_request=app_request) == -1) return 2;
    if (!em_http_start(port)) return 3;
    em_begin(em_now());
    em_observe(EM_EVIDENCE,EM_TURN,EM_OK,3);
    em_finish(EM_OK);
    fio_start(.threads=2,.workers=1);
    return 0;
}
