#define _POSIX_C_SOURCE 200809L
#include "../src/execution_metrics.h"
#include "../src/agent_budget.h"
#include "../src/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"failed: %s\n",#x); exit(1); } } while (0)
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock_log(bool locked, void *unused) { (void)unused; if (locked) pthread_mutex_lock(&log_lock); else pthread_mutex_unlock(&log_lock); }
static void *worker(void *unused)
{
    (void)unused;
    em_begin(em_now());
    em_observe(EM_EVIDENCE, EM_TURN, EM_OK, 128);
    em_thinking(); em_thinking();
    em_finish(EM_OK); em_finish(EM_OK);
    return NULL;
}
int main(void)
{
    log_set_lock(lock_log, NULL);
    agent_budget plan = agent_budget_plan(8192, 3000, 2048, true);
    CHECK(plan.limit == 1536 && plan.reserve == 512);
    int remaining = 2048;
    CHECK(agent_budget_charge(&remaining, plan.limit, 896) && remaining == 1152);
    plan = agent_budget_plan(8192, 4300, remaining, false);
    CHECK(plan.limit == 1152 && plan.reserve == 0);
    CHECK(!agent_budget_charge(&remaining, plan.limit, -1) && remaining == 0);
    plan = agent_budget_plan(8192, 7500, 4096, false);
    CHECK(plan.context_limited && plan.limit == 180);
    CHECK(agent_budget_context(512, 0) == 0);
    for (int flags=0;flags<4;flags++) {
        setenv("PMR_EXECUTION_METRICS_LOG_ENABLED",flags&1?"true":"false",1);
        setenv("PMR_PROMETHEUS_METRICS_ENABLED",flags&2?"true":"false",1);
        CHECK(em_configure());
        CHECK(em_enabled() == !!flags);
        pthread_t threads[4];
        for (size_t i=0;i<4;i++) CHECK(!pthread_create(&threads[i],NULL,worker,NULL));
        for (size_t i=0;i<4;i++) CHECK(!pthread_join(threads[i],NULL));
        char *metrics = em_render();
        CHECK(!!metrics == !!(flags&2));
        if (metrics) {
            const char *expected = flags==2 ? "4" : "8";
            char row[128];
            snprintf(row,sizeof(row),"pmr_execution_evidence_bytes_count{phase=\"turn\",outcome=\"ok\"} %s",expected);
            CHECK(strstr(metrics,row));
            snprintf(row,sizeof(row),"pmr_execution_first_thinking_duration_seconds_count{phase=\"turn\",outcome=\"ok\"} %s",expected);
            CHECK(strstr(metrics,row));
            if (flags==3) fputs(metrics,stdout);
            free(metrics);
        }
    }
    setenv("PMR_PROMETHEUS_METRICS_ENABLED","invalid",1);
    CHECK(!em_configure());
    return 0;
}
