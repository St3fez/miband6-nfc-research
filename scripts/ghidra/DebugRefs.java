// Debug: why is the "flash id" string not linked to FUN_00000588?
//@category MiBand6

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class DebugRefs extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Address ins = toAddr(0x722);
        Instruction i = getInstructionAt(ins);
        println("instr@0x722: " + (i == null ? "NONE" : i.toString() + " len=" + i.getLength()));
        if (i != null) {
            for (Reference r : i.getReferencesFrom()) {
                println("  ref -> " + r.getToAddress() + " type=" + r.getReferenceType() + " isData=" + r.getReferenceType().isData()
                        + " isRead=" + r.getReferenceType().isRead());
            }
            println("  numOperands=" + i.getNumOperands());
            for (int k = 0; k < i.getNumOperands(); k++) {
                println("  op" + k + " type=" + i.getOperandRefType(k) + " addr=" + i.getAddress(k) + " objs=" + java.util.Arrays.toString(i.getOpObjects(k)));
            }
        }
        Address pool = toAddr(0xa14);
        Data d = getDataAt(pool);
        println("data@0xa14: " + (d == null ? "NONE (undefined)" : d.getDataType().getName() + " = " + d.getDefaultValueRepresentation()));
        println("instr@0xa14: " + getInstructionAt(pool));
        println("word@0xa14 = 0x" + Long.toHexString(currentProgram.getMemory().getInt(pool) & 0xffffffffL));
        Address s = toAddr(0x16de26);
        Data sd = getDataAt(s);
        println("data@0x16de26: " + (sd == null ? "NONE" : sd.getDataType().getName() + " = " + sd.getDefaultValueRepresentation()));
        println("byte before string = 0x" + Integer.toHexString(currentProgram.getMemory().getByte(toAddr(0x16de25)) & 0xff));
        println("function containing 0x722: " + getFunctionContaining(ins));
        // how many PC-relative ldr in that function carry a reference?
        int ldr = 0, withRef = 0;
        for (Instruction x : currentProgram.getListing().getInstructions(getFunctionContaining(ins).getBody(), true)) {
            if (x.getMnemonicString().startsWith("ldr") && x.toString().contains("[0x")) {
                ldr++;
                if (x.getReferencesFrom().length > 0) {
                    withRef++;
                }
            }
        }
        println("literal-looking ldr in fn: " + ldr + ", with refs: " + withRef);
    }
}
