import angr
import archinfo

class Solver:
    def __init__(self, binPath:str):
        self.project_ = angr.Project(binPath, auto_load_libs=False)
        self.simgr_ = self.project_.factory.simgr(self.project_.factory.entry_state())
        self.simgr_.use_technique(angr.exploration_techniques.DFS())
        # simgr.use_technique(angr.exploration_techniques.LoopSeer(project.analyses.CFGFast(normalize=True), bound=25))
    
    def AddHook(self, address:int, hook, length: int):
        self.project_.hook(address, hook, length)
        
    def Solve(self, successAddress: int, avoidAddress: int=0x0):
        print("🚀 Starting real-time path tracking...")
        while len(self.simgr_.active)+len(self.simgr_.deferred) > 0:
        
            print(f"\n--- [Step Block] Tracking {len(self.simgr_.active)+len(self.simgr_.deferred)} total path(s) ---")
            
            # Peek at the current instruction address of every single active path
            for i, state in enumerate(self.simgr_.active):
                recent_history = [hex(addr) for addr in list(state.history.bbl_addrs)[-5:]]                
                print(f"  Path #{i} is at {hex(state.addr)}")
                print(f"    ↳ Recent trail: {' -> '.join(recent_history)} -> {hex(state.addr)}")
            
            self.simgr_.step()            
            self.simgr_.move(from_stash='active', to_stash='found', filter_func=lambda s: s.addr == successAddress)            
            self.simgr_.move(from_stash='active', to_stash='avoided', filter_func=lambda s: s.addr == avoidAddress)
            
            if len(self.simgr_.found) > 0:
                print("\n🎯 Target address reached successfully!")
                break

        # Extract payload from the winning path
        if len(self.simgr_.found) > 0:
            winning_state = self.simgr_.found[0]
            # 0 reads from standard input (stdin)
            print(f"\n✅ Success Input: {winning_state.posix.dumps(0)}")
        else:
            print("\n❌ All paths died or were avoided.")

