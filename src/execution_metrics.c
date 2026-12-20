#define _POSIX_C_SOURCE 200809L
#include "execution_metrics.h"
#include "log.h"
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <math.h>

typedef struct { const char *name, *log_field; bool duration, counter; } definition;
static const definition defs[EM_COUNT] = {
    {"retrieval_duration_seconds","retrieval_duration_ms",true,false},
    {"model_round_duration_seconds","model_round_duration_ms",true,false},
    {"ptr_roundtrip_duration_seconds","ptr_execution_duration_ms",true,false},
    {"first_thinking_duration_seconds","time_to_first_thinking_ms",true,false},
    {"duration_seconds","total_execution_duration_ms",true,false},
    {"model_round_budget_tokens","model_round_budget_tokens",false,false},
    {"model_round_generated_tokens","model_eval_count",false,false},
    {"remaining_output_tokens","remaining_output_tokens",false,false},
    {"model_rounds","model_round_count",false,false},
    {"model_output_limit_total","model_output_limit",false,true},
    {"post_tool_model_duration_seconds","post_tool_model_duration_ms",true,false},
    {"evidence_bytes","evidence_bytes",false,false},
    {"final_answer_bytes","final_answer_bytes",false,false},
    {"model_generated_tokens_total","model_eval_count",false,true},
    {"model_prompt_tokens","prompt_eval_count",false,false},
    {"model_prefill_duration_seconds","prompt_eval_duration_ms",true,false},
    {"model_eval_duration_seconds","eval_duration_ms",true,false},
    {"model_load_duration_seconds","load_duration_ms",true,false}
};
static const char *phases[] = {"turn","initial","post_tool","pika_note","library","pika_core","post_retrieval"};
static const char *outcomes[] = {"ok","failed","cancelled","timeout","empty","partial","not_requested"};
static const double seconds[] = {.01,.05,.1,.25,.5,1,2.5,5,10,30,60,120,240};
static const double quantities[] = {1,4,16,64,128,256,512,1024,2048,4096,8192,32768,65536};
#define BUCKETS 13
typedef struct { uint64_t count, buckets[BUCKETS]; double sum; } aggregate;
static aggregate values[EM_COUNT][EM_PHASE_COUNT][EM_OUTCOME_COUNT];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static bool logging, prometheus;
static _Thread_local struct { bool active, thinking; int64_t accepted; unsigned rounds, dispatched; char correlation[37]; em_outcome hint; } turn;

static bool read_switch(const char *name, bool *out)
{
    const char *v = getenv(name);
    if (!v || !strcmp(v,"false")) { *out = false; return true; }
    if (!strcmp(v,"true")) { *out = true; return true; }
    return false;
}
bool em_configure(void)
{
    return read_switch("PMR_EXECUTION_METRICS_LOG_ENABLED",&logging) &&
        read_switch("PMR_PROMETHEUS_METRICS_ENABLED",&prometheus);
}
bool em_enabled(void) { return logging || prometheus; }
bool em_prometheus_enabled(void) { return prometheus; }
int64_t em_now(void)
{
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC,&ts) ? -1 : (int64_t)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}
void em_begin(int64_t accepted)
{
    turn.active = em_enabled(); turn.accepted = accepted; turn.thinking = false; turn.rounds = 0; turn.dispatched = 0; turn.correlation[0] = 0; turn.hint = EM_OK;
}
void em_observe(em_metric metric, em_phase phase, em_outcome outcome, double value)
{
    if (!turn.active || metric >= EM_COUNT || phase >= EM_PHASE_COUNT || outcome >= EM_OUTCOME_COUNT ||
        !isfinite(value) || value < 0) return;
    const definition *d = &defs[metric];
    if (logging && metric != EM_GENERATED_TOTAL) log_info("execution_metric correlation=%s phase=%s outcome=%s %s=%.3f",
        turn.correlation[0] ? turn.correlation : "-", phases[phase], outcomes[outcome],
        d->log_field, d->duration ? value*1000 : value);
    if (!prometheus) return;
    pthread_mutex_lock(&lock);
    aggregate *a = &values[metric][phase][outcome];
    a->count++; a->sum += value;
    if (!d->counter) {
        const double *bounds = d->duration ? seconds : quantities;
        for (size_t i=0;i<BUCKETS;i++) if (value <= bounds[i]) a->buckets[i]++;
    }
    pthread_mutex_unlock(&lock);
}
void em_elapsed(em_metric metric, em_phase phase, em_outcome outcome, int64_t start)
{
    if (!turn.active || start < 0) return;
    int64_t end = em_now();
    if (end >= start) em_observe(metric,phase,outcome,(end-start)/1000.0);
}
void em_thinking(void)
{
    if (turn.active && !turn.thinking) {
        turn.thinking = true;
        em_elapsed(EM_FIRST_THINKING,EM_TURN,EM_OK,turn.accepted);
    }
}
void em_correlation(const char *id)
{
    if (turn.active && id && strlen(id) == 36 && strspn(id,"0123456789abcdef-") == 36)
        memcpy(turn.correlation,id,37);
}
void em_dispatch_success(void) { if (turn.active) turn.dispatched++; }
void em_terminal_hint(em_outcome outcome) { if (turn.active) turn.hint = outcome; }
void em_finish(em_outcome outcome)
{
    if (!turn.active) return;
    if (outcome == EM_FAILED && turn.hint != EM_OK) outcome = turn.hint;
    em_elapsed(EM_TOTAL,EM_TURN,outcome,turn.accepted);
    em_observe(EM_ROUNDS,EM_TURN,outcome,turn.rounds);
    turn.active = false;
}
static json_object *field(json_object *obj,const char *name)
{
    json_object *v = NULL;
    return obj && json_object_object_get_ex(obj,name,&v) ? v : NULL;
}
static int64_t native(json_object *obj,const char *name,int64_t max)
{
    json_object *v = field(obj,name);
    if (!json_object_is_type(v,json_type_int)) return -1;
    int64_t n = json_object_get_int64(v);
    return n >= 0 && n <= max ? n : -1;
}
void em_round(em_phase phase, em_outcome outcome, int64_t start, int total, int before,
              int reserve, int limit, bool context_limited, int after, json_object *terminal)
{
    if (!turn.active) return;
    turn.rounds++;
    em_elapsed(EM_MODEL,phase,outcome,start);
    if (phase == EM_POST_TOOL) em_elapsed(EM_POST_MODEL,phase,outcome,start);
    em_observe(EM_ROUND_BUDGET,phase,outcome,limit);
    em_observe(EM_REMAINING,phase,outcome,before);
    json_object *done = field(terminal,"done"), *message = field(terminal,"message");
    if (!json_object_is_type(done,json_type_boolean) || !json_object_get_boolean(done) ||
        !json_object_is_type(message,json_type_object) || field(terminal,"error")) terminal = NULL;
    int64_t used = native(terminal,"eval_count",limit);
    if (used > 0) {
        em_observe(EM_GENERATED,phase,outcome,used);
        em_observe(EM_GENERATED_TOTAL,phase,outcome,used);
    }
    json_object *v = field(terminal,"done_reason");
    const char *reason = json_object_is_type(v,json_type_string) ? json_object_get_string(v) : "";
    bool length = !strcmp(reason,"length") && json_object_get_string_len(v) == 6;
    bool stop = !strcmp(reason,"stop") && json_object_get_string_len(v) == 4;
    if (length) em_observe(EM_LIMIT,phase,outcome,1);
    if (logging) {
        char remaining[24] = "unknown";
        if (after >= 0) snprintf(remaining,sizeof(remaining),"%d",after);
        log_info("execution_round correlation=%s phase=%s outcome=%s round=%u dispatched_success=%u total_budget=%d remaining_before=%d reserve=%d effective_limit=%d remaining_after=%s limiter=%s done_reason=%s",
            turn.correlation[0] ? turn.correlation : "-",phases[phase],outcomes[outcome],turn.rounds,turn.dispatched,total,before,reserve,limit,remaining,
            context_limited?"context":"cumulative",length?"length":stop?"stop":"other");
    }
    const char *names[] = {"prompt_eval_count","prompt_eval_duration","eval_duration","load_duration"};
    const em_metric metrics[] = {EM_PROMPT_COUNT,EM_PREFILL,EM_EVAL,EM_LOAD};
    for (size_t i=0;i<4;i++) {
        int64_t n = native(terminal,names[i],i?240000000000LL:32768);
        if (n >= 0) em_observe(metrics[i],phase,outcome,i?n/1e9:(double)n);
    }
}
char *em_render(void)
{
    if (!prometheus) return NULL;
    aggregate *snapshot = malloc(sizeof(values));
    if (!snapshot) return NULL;
    pthread_mutex_lock(&lock);
    memcpy(snapshot,values,sizeof(values));
    pthread_mutex_unlock(&lock);
    /* Fixed dimensions; snapshot outside execution lock. */
    char *result = NULL; size_t length = 0;
    FILE *f = open_memstream(&result,&length);
    if (!f) { free(snapshot); return NULL; }
    for (size_t m=0;m<EM_COUNT;m++) {
        const definition *d=&defs[m];
        fprintf(f,"# HELP pmr_execution_%s PMR execution %s.\n# TYPE pmr_execution_%s %s\n",
            d->name,d->log_field,d->name,d->counter?"counter":"histogram");
        for (size_t p=0;p<EM_PHASE_COUNT;p++) for (size_t o=0;o<EM_OUTCOME_COUNT;o++) {
            const aggregate *a=&snapshot[(m*EM_PHASE_COUNT+p)*EM_OUTCOME_COUNT+o];
            if (!a->count) continue;
            char label[100]; snprintf(label,sizeof(label),"phase=\"%s\",outcome=\"%s\"",phases[p],outcomes[o]);
            if (d->counter) { fprintf(f,"pmr_execution_%s{%s} %.17g\n",d->name,label,a->sum); continue; }
            const double *bounds=d->duration?seconds:quantities;
            for (size_t i=0;i<BUCKETS;i++) fprintf(f,"pmr_execution_%s_bucket{%s,le=\"%.17g\"} %llu\n",
                d->name,label,bounds[i],(unsigned long long)a->buckets[i]);
            fprintf(f,"pmr_execution_%s_bucket{%s,le=\"+Inf\"} %llu\npmr_execution_%s_count{%s} %llu\npmr_execution_%s_sum{%s} %.17g\n",
                d->name,label,(unsigned long long)a->count,d->name,label,(unsigned long long)a->count,d->name,label,a->sum);
        }
    }
    free(snapshot);
    if (fclose(f)) { free(result); return NULL; }
    return result;
}
