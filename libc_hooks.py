import angr
import re
import claripy

# Written by gemini, i dont understand shit
def snprintf_chk(state: angr.sim_state.SimState):
    bufferPtr = state.regs.rdi
    # rsi=maxlen, rdx=flag, rcx=slen, r8=format, r9=arg1, rsp+8=arg2...
    formatPtr = state.regs.r8
    
    try:
        formatStr = state.mem[formatPtr].string.concrete.decode('utf-8', errors='ignore')  
    except Exception:
        print("✂️ Pruned: Failed to read format string pointer.")
        ret_addr = state.solver.eval(state.memory.load(state.regs.rsp, 8, endness=state.arch.memory_endness))
        state.regs.ip = ret_addr
        state.regs.rsp += 8
        return
        
    # Split the format string while keeping the specifiers in the list
    # e.g., "Color: %03d" -> ["Color: ", "%03d", ""]
    parts = re.split(r'(%[0-9]*[a-zA-Z])', formatStr)
    
    output_bvs = []
    arg_idx = 0
    
    for part in parts:
        if not part: 
            continue
            
        if part.startswith('%'):
            # Fetch the argument (KEEP IT SYMBOLIC, DO NOT USE .EVAL())
            if arg_idx == 0:
                val = state.regs.r9
            else:
                stack_offset = ((arg_idx - 1) * 8) + 8
                val = state.memory.load(state.regs.rsp + stack_offset, size=8, endness=state.arch.memory_endness)
            arg_idx += 1
            
            # --- SYMBOLIC STRING CONVERSION ---
            if part == '%c':
                # Extract the lowest byte and append it directly
                output_bvs.append(val[7:0])
                
            elif part == '%03d':
                # Extract lowest byte (assuming RGB pixel values 0-255 to prevent massive division trees)
                val_8 = val[7:0]
                
                # Mathematically construct the ASCII characters
                char_hundreds = (val_8 / 100) + 0x30
                char_tens = ((val_8 / 10) % 10) + 0x30
                char_ones = (val_8 % 10) + 0x30
                
                output_bvs.extend([char_hundreds, char_tens, char_ones])
            else:
                print(f"⚠️ Unhandled specifier: {part}. Hook might need expanding.")
        else:
            # It's literal text. Convert to a concrete Claripy BitVector
            output_bvs.append(claripy.BVV(part.encode('utf-8')))
            
    # Add the null terminator
    output_bvs.append(claripy.BVV(b'\x00'))
    
    # 🎯 THE FIX: Concatenate all ASTs into one massive symbolic string
    final_symbolic_string = claripy.Concat(*output_bvs)
    
    # Write the fully symbolic string to the destination buffer
    state.memory.store(bufferPtr, final_symbolic_string)
    
    # Set RAX to the length of the written string (minus null byte)
    state.regs.rax = (final_symbolic_string.size() // 8) - 1  
    
    # Safely simulate the 'ret' instruction
    ret_addr = state.solver.eval(state.memory.load(state.regs.rsp, 8, endness=state.arch.memory_endness))
    state.regs.ip = ret_addr
    state.regs.rsp += 8 

    print(f"💎 Successfully injected symbolic string format based on: {formatStr}")
    