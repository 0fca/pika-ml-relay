#ifndef PMR_PTR_CLIENT_H
#define PMR_PTR_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

#define PTR_FIXTURE_TEXT_MAX 4096
#define PTR_ID_SIZE 37

typedef enum {
    PTR_OK = 0, PTR_DISABLED, PTR_CONFIG_ERROR, PTR_INVALID_ARGUMENT,
    PTR_TRANSPORT, PTR_TIMEOUT, PTR_CANCELLED, PTR_PROTOCOL_ERROR,
    PTR_UNAUTHORIZED, PTR_REJECTED, PTR_BUSY, PTR_UNAVAILABLE, PTR_WORKER_FAILED
} ptr_status;

/* Initialise once after curl_global_init; immutable thereafter. */
typedef struct {
    bool enabled;
    char origin[256], ca[512], cert[512], key[512];
    long connect_ms, request_ms;
} ptr_config;

typedef struct {
    uint32_t utf8_bytes, code_points, line_count;
} ptr_stats;

/* The caller owns all inputs until the synchronous call returns.
 * Never call from an event-loop thread. No implicit retries or local fallback.
 * deadline_mono_ms is an absolute CLOCK_MONOTONIC deadline.
 * cancelled may be NULL, or point to a caller-owned atomic flag. */
ptr_status ptr_config_init(ptr_config *config);
int64_t ptr_mono_ms(void);
ptr_status ptr_discover(const ptr_config *, int64_t deadline_mono_ms,
                        const atomic_bool *cancelled);
ptr_status ptr_execute_fixture(const ptr_config *, const char *request_id,
                               const char *correlation_id, const char *text,
                               size_t text_len, int64_t deadline_mono_ms,
                               const atomic_bool *cancelled, ptr_stats *out);
ptr_status ptr_cancel(const ptr_config *, const char *request_id,
                      int64_t deadline_mono_ms, const atomic_bool *cancelled);
const char *ptr_status_name(ptr_status);
ptr_status ptr_registry_fetch(const ptr_config *, int64_t, const atomic_bool *, char **);
ptr_status ptr_registry_invoke(const ptr_config *, const char *, int64_t, const atomic_bool *, char **);
int64_t ptr_registry_deadline(const ptr_config *, int64_t);
ptr_status ptr_registry_publish(const ptr_config *, const char *, const char *, int64_t, long *, char **);
#endif
