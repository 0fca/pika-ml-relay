#ifndef PMR_EXECUTION_METRICS_H
#define PMR_EXECUTION_METRICS_H
#include <stdbool.h>
#include <stdint.h>
#include <json-c/json.h>
typedef enum {
    EM_RETRIEVAL, EM_MODEL, EM_PTR, EM_FIRST_THINKING, EM_TOTAL,
    EM_ROUND_BUDGET, EM_GENERATED, EM_REMAINING, EM_ROUNDS, EM_LIMIT,
    EM_POST_MODEL, EM_EVIDENCE, EM_ANSWER, EM_GENERATED_TOTAL,
    EM_PROMPT_COUNT, EM_PREFILL, EM_EVAL, EM_LOAD, EM_COUNT
} em_metric;
typedef enum {EM_TURN, EM_INITIAL, EM_POST_TOOL, EM_NOTE, EM_LIBRARY, EM_CORE, EM_POST_RETRIEVAL, EM_PHASE_COUNT} em_phase;
typedef enum {EM_OK, EM_FAILED, EM_CANCELLED, EM_TIMEOUT, EM_EMPTY, EM_PARTIAL, EM_NOT_REQUESTED, EM_OUTCOME_COUNT} em_outcome;
bool em_configure(void);
bool em_prometheus_enabled(void);
bool em_enabled(void);
int64_t em_now(void);
void em_begin(int64_t accepted);
void em_finish(em_outcome outcome);
void em_observe(em_metric metric, em_phase phase, em_outcome outcome, double value);
void em_elapsed(em_metric metric, em_phase phase, em_outcome outcome, int64_t start);
void em_thinking(void);
void em_correlation(const char *id);
void em_dispatch_success(void);
void em_terminal_hint(em_outcome outcome);
void em_round(em_phase phase, em_outcome outcome, int64_t start, int total, int before,
              int reserve, int limit, bool context_limited, int after, json_object *terminal);
char *em_render(void);
#endif
