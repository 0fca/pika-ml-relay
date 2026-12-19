#ifndef PMR_EXECUTION_METRICS_HTTP_H
#define PMR_EXECUTION_METRICS_HTTP_H
/* Call after the application listener is reserved, before fio_start.
 * Returns false if the optional monitoring listener cannot start. */
#include <stdbool.h>
bool em_http_start(const char *application_port);
#endif
