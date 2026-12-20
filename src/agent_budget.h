#ifndef PMR_AGENT_BUDGET_H
#define PMR_AGENT_BUDGET_H
#include <stdbool.h>
#include <stddef.h>

#define AGENT_FINAL_MIN 128
#define AGENT_CONTEXT_RESERVE 512

typedef struct {
    int limit, reserve;
    bool context_limited;
} agent_budget;

/* Initial selection protects a quarter of the total (at least 128 tokens).
 * Follow-ups can spend the remainder; a new proposal requires a viable
 * subsequent allocation before dispatch. No allocation creates new credit. */
agent_budget agent_budget_plan(int context, size_t encoded_bytes, int remaining, bool initial);
int agent_budget_context(int context, size_t encoded_bytes);
bool agent_budget_charge(int *remaining, int limit, int observed);
#endif
