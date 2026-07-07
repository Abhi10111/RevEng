import angr

def RegisterConstraint(state: angr.sim_state.SimState, constraints: dict, lose_address: int):
    conditions = [getattr(state.regs,reg) == val for reg,val in constraints.items()]
    if state.solver.satisfiable(extra_constraints=conditions):
        print(f"💎 [RegisterConstraint] Constraints satisfied! Locking in rules: {constraints}")
        for condition in conditions:
            state.solver.add(condition)
    else:
        print(f"✂️ [RegisterConstraint] Pruned an invalid timeline.")
        state.regs.rip = lose_address