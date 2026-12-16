"""Offline-testable quarantine for an intact, verified cloud authority.

Not a repair or initialization of a missing/corrupt authority. The operator must
first stop all old writers and ensure no unaccounted leases remain in flight.
"""

from gate_budget import WINDOW, Budget, BudgetError
from gate_budget_cloud import CloudStore


def quarantine(budget, *, writers_isolated):
    """Append a conservative cooldown; never erase or reduce existing charges.

    The normal reserve path enforces the persisted cooldown across runners.
    Repeating the operation extends (never shortens) the wait. No Worker call.
    """
    if writers_isolated is not True or not isinstance(budget, Budget) or not isinstance(budget.store, CloudStore):
        raise BudgetError("verified cloud authority and isolated writers required")

    def hold(state):
        now = int(budget.clock())
        if now < state["last"]:
            raise BudgetError("authority clock moved backwards")
        state["last"] = now
        state["cooldown"] = max(state["cooldown"], now + WINDOW + max(60, budget.expiry_margin))
        return state["cooldown"]

    return budget.store.update(hold)
