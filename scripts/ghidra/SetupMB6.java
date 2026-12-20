// Mi Band 6 NFC fw 1.0.6.20: memory map, vector table and entry points (runs BEFORE auto-analysis).
// Layout verified: file offset 0x400 -> address 0x0 (header stripped), vector table at 0x0, reset code at 0x32c.
//@category MiBand6

import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

public class SetupMB6 extends GhidraScript {

    private static final long VECTOR_BYTES = 0x32cL; // reset code starts right after the table

    @Override
    protected void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        MemoryBlock flash = mem.getBlock(toAddr(0));
        if (flash == null) {
            printerr("No block at 0x0: wrong import options?");
            return;
        }
        long flashEnd = flash.getEnd().getOffset();
        println("FLASH block " + flash.getName() + " 0x0-0x" + Long.toHexString(flashEnd));

        addBlock(mem, "RAM", 0x20000000L, 0x40000L, true);
        addBlock(mem, "PERIPH", 0x40000000L, 0x20000000L, true);
        addBlock(mem, "SCS", 0xE0000000L, 0x100000L, true);

        // Cortex-M is Thumb-only
        Register tmode = currentProgram.getLanguage().getRegister("TMode");
        if (tmode != null) {
            currentProgram.getProgramContext().setValue(tmode, flash.getStart(), flash.getEnd(), BigInteger.ONE);
        }

        // Vector table
        try {
            createLabel(toAddr(0), "VECTOR_TABLE", true, SourceType.USER_DEFINED);
        } catch (Exception e) {
            println("label VECTOR_TABLE: " + e.getMessage());
        }
        createData(toAddr(0), DWordDataType.dataType); // initial SP

        int flashHandlers = 0, ramHandlers = 0, empty = 0;
        for (long off = 4; off < VECTOR_BYTES; off += 4) {
            Address a = toAddr(off);
            long v = mem.getInt(a) & 0xffffffffL;
            try {
                createData(a, PointerDataType.dataType);
            } catch (Exception e) {
                // keep going
            }
            if (v == 0 || v == 0xffffffffL) {
                empty++;
                continue;
            }
            if ((v & 1) == 0) {
                continue; // not a Thumb code pointer
            }
            long t = v & ~1L;
            if (t < flashEnd) {
                String name = vectorName((int) (off / 4), t);
                Address ta = toAddr(t);
                disassemble(ta);
                if (getFunctionAt(ta) == null) {
                    try {
                        createFunction(ta, name);
                    } catch (Exception e) {
                        println("createFunction " + Long.toHexString(t) + ": " + e.getMessage());
                    }
                }
                flashHandlers++;
            } else if (v >= 0x20000000L && v < 0x20040000L) {
                ramHandlers++;
            }
        }
        println("vector entries: flash handlers=" + flashHandlers + " ram stubs=" + ramHandlers + " empty=" + empty);

        // Function pointers stored in tables / literal pools (callbacks, task entries, registered handlers):
        // an aligned word with bit0 set that points into code at a Thumb push {..,lr} prologue.
        int fp = 0;
        java.util.Set<Long> seen = new java.util.HashSet<>();
        for (long off = VECTOR_BYTES; off + 4 <= SCAN_END; off += 4) {
            long v = mem.getInt(toAddr(off)) & 0xffffffffL;
            if ((v & 1) == 0 || v < 0x200L || v >= CODE_END) {
                continue;
            }
            long t = v & ~1L;
            if (!seen.add(t) || !isPrologue(mem, t)) {
                continue;
            }
            Address ta = toAddr(t);
            if (getFunctionAt(ta) != null || getInstructionAt(ta) != null) {
                continue;
            }
            try {
                if (disassemble(ta) && createFunction(ta, null) != null) {
                    fp++;
                }
            } catch (Exception e) {
                // ignore bad candidates
            }
        }
        println("functions created from code pointers: " + fp);
    }

    private static final long CODE_END = 0x165000L; // code ends here; strings and tables follow
    private static final long SCAN_END = 0x180000L;

    private boolean isPrologue(Memory mem, long t) {
        try {
            int hw = mem.getShort(toAddr(t)) & 0xffff;
            if ((hw & 0xff00) == 0xb500) { // push {..., lr}
                return true;
            }
            if (hw == 0xe92d) { // push.w {..., lr}
                int hw2 = mem.getShort(toAddr(t + 2)) & 0xffff;
                return (hw2 & 0x4000) != 0;
            }
        } catch (Exception e) {
            // fall through
        }
        return false;
    }

    private void addBlock(Memory mem, String name, long start, long size, boolean volatileBlock) throws Exception {
        MemoryBlock b = mem.createUninitializedBlock(name, toAddr(start), size, false);
        b.setRead(true);
        b.setWrite(true);
        b.setExecute(name.equals("RAM"));
        b.setVolatile(volatileBlock && !name.equals("RAM"));
    }

    private String vectorName(int idx, long target) {
        switch (idx) {
            case 1: return "Reset_Handler";
            case 2: return "NMI_Handler";
            case 3: return "HardFault_Handler";
            case 4: return "MemManage_Handler";
            case 5: return "BusFault_Handler";
            case 6: return "UsageFault_Handler";
            case 11: return "SVC_Handler";
            case 12: return "DebugMon_Handler";
            case 14: return "PendSV_Handler";
            case 15: return "SysTick_Handler";
            default:
                if (idx >= 16) {
                    return "IRQ" + (idx - 16) + "_Handler";
                }
                return "Vec" + idx + "_Handler";
        }
    }
}
