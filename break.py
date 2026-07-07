import archinfo
import re
import sys
from solver import Solver
from hooks import *




def bypass_display_and_sync_constraints(state):
    print("\n🚀 Intercepted 'call display'! Synchronizing constraints via format string parsing...")
    
    # Recover tracking pointers from function arguments
    rsp_ptr = state.regs.rdi
    malloc_base = state.regs.rsi
    reference_array_ptr = state.regs.r12 
    
    # Read matrix sizes from stack frame
    w_val = state.solver.eval(state.memory.load(rsp_ptr + 6, size=1))
    h_val = state.solver.eval(state.memory.load(rsp_ptr + 7, size=1))
    total_pixels = w_val * h_val
    
    # Resolve the destination buffer pointer array (rsp[2] -> offset 16)
    dest_array_ptr = state.memory.load(rsp_ptr + 16, size=8, endness=archinfo.Endness.LE)
    
    # Step through every pixel block processed by the layout
    for i in range(total_pixels):
        dest_block = dest_array_ptr + (i * 0x18)
        ref_block = reference_array_ptr + (i * 0x18)
        
        # 1. Satisfy native validation check
        target_text_bytes = state.memory.load(ref_block, size=24)
        state.memory.store(dest_block, target_text_bytes)
        
        # 2. Extract the raw string from memory
        concrete_target_string = state.solver.eval(target_text_bytes, cast_to=bytes).decode('utf-8', errors='ignore')
        
        # 🎯 THE FIX: Use a strict regex group match to skip '38' and '2'
        # This matches 3 digits, a semicolon, 3 digits, a semicolon, 3 digits, then the character
        match = re.search(r'\x1b\[38;2;(\d{3});(\d{3});(\d{3})m(.)', concrete_target_string)
        
        if match:
            # Safely extract ONLY the variable arguments passed to snprintf
            val0 = int(match.group(1)) # First %03d
            val1 = int(match.group(2)) # Second %03d
            val2 = int(match.group(3)) # Third %03d
            val3 = ord(match.group(4)) # The %c character converted to its byte integer
            
            # Load your fluid input symbols for this pixel block
            b0_sym = state.memory.load(malloc_base + (i * 4) + 0, size=1)
            b1_sym = state.memory.load(malloc_base + (i * 4) + 1, size=1)
            b2_sym = state.memory.load(malloc_base + (i * 4) + 2, size=1)
            b3_sym = state.memory.load(malloc_base + (i * 4) + 3, size=1)
            
            # Lock the true variables into the solver backpack
            state.solver.add(b0_sym == val0)
            state.solver.add(b1_sym == val1)
            state.solver.add(b2_sym == val2)
            state.solver.add(b3_sym == val3)
        else:
            print(f"⚠️ Failed to parse structural format layout from: {repr(concrete_target_string)}")
            
    print("💎 Entire input buffer bound to formatting layout rules. Skipping native display evaluation safely.")
    
   
# Keep stepping as long as there are paths actively running
    
def main():
    solver = Solver(sys.argv[1])
    solver.AddHook(0x401384, lambda state: RegisterConstraint(state, {"ebx":0x04, "edx": 0x1}, 0x401477), 0)
    solver.AddHook(0x40140e, lambda state: bypass_display_and_sync_constraints(state), 5)
    solver.Solve(0x401586)
    
if __name__ == "__main__":
    main()