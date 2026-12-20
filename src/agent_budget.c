#include "agent_budget.h"

int agent_budget_context(int context, size_t encoded_bytes)
{
    if (context <= AGENT_CONTEXT_RESERVE ||
        encoded_bytes >= (size_t)(context - AGENT_CONTEXT_RESERVE)) return 0;
    return context - AGENT_CONTEXT_RESERVE - (int)encoded_bytes;
}

agent_budget agent_budget_plan(int context, size_t encoded_bytes, int remaining, bool initial)
{
    agent_budget plan = {0};
    if (remaining <= 0) return plan;
    if (initial && remaining >= 2 * AGENT_FINAL_MIN) {
        plan.reserve = remaining / 4;
        if (plan.reserve < AGENT_FINAL_MIN) plan.reserve = AGENT_FINAL_MIN;
    }
    int available = remaining - plan.reserve;
    int room = agent_budget_context(context, encoded_bytes);
    plan.context_limited = room < available;
    plan.limit = plan.context_limited ? room : available;
    return plan;
}

bool agent_budget_charge(int *remaining, int limit, int observed)
{
    if (!remaining || limit <= 0 || limit > *remaining || observed <= 0 || observed > limit) {
        if (remaining) *remaining = 0; /* unknown usage cannot create spendable credit */
        return false;
    }
    *remaining -= observed;
    return true;
}
