// Mi Band 6 NFC fw 1.0.6.20: export a function map (after auto-analysis).
// Args: <output dir>
// Writes functions.csv and string_xrefs.csv, adds plate comments and "guess_" names inferred from log strings.
//@category MiBand6

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class MapFunctions extends GhidraScript {

    private Memory mem;
    private long flashEnd;
    private static final long STR_START = 0x160000L; // strings and tables follow the code

    private static final Pattern TAG = Pattern.compile("\\[(?!%)([A-Za-z][A-Za-z0-9_ ]{1,14})\\]");
    private static final Pattern DOT_TAG = Pattern.compile("^(?:\\[%u\\] )?\\.([A-Za-z]{2,8}):");
    private static final Pattern IDENT = Pattern.compile("^[a-z][a-z0-9]*(_[a-z0-9]+)+$");

    // category -> regex over the concatenated strings of a function (first match with the highest count wins)
    private static final String[][] CATS = {
        {"crypto_auth", "ECDH|AUTH|auth|AES|aes|SHA|sha|crypt|secret|private key|gf2field|random"},
        {"ble", "BLE|GATT|gatt|\\badv\\b|SMP|ATT |connect|disconn|bond|pair|mtu|MTU"},
        {"notify_ancs_ams", "ANCS|AMS|ancs|ams|notification|Notification|Entity ID|category_count"},
        {"nfc", "NFC|nfc|APDU|apdu|card|CARD|SE |hce|HCE"},
        {"storage_flash", "flash|Flash|W25Q|GD25|DS25|psram|PSRAM|spi|SPI|erase|sector"},
        {"sensors", "gsensor|G-sensor|accel|HR |heart|PPG|ppg|SPO2|spo2|sleep|step|gyro|baro|temperature"},
        {"display_ui", "LCD|lcd|display|touch|TP |backlight|screen|brightness|face|dial|menu|page|UI"},
        {"ota_update", "OTA|ota|upgrade|firmware|resource|crc|CRC|bootloader|dfu|DFU"},
        {"fault_debug", "reset|hardfault|watchdog|stack overflow|malloc fail|assert|debug task|busfault|usagefault"},
        {"features", "weather|alarm|call|music|calendar|timer|stopwatch|alexa|payment|pay"},
        {"time_power", "time|rtc|RTC|battery|charge|power|sleep mode|wakeup"},
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir = new File(args.length > 0 ? args[0] : ".");
        outDir.mkdirs();

        mem = currentProgram.getMemory();
        MemoryBlock flash = mem.getBlock(toAddr(0));
        flashEnd = flash.getEnd().getOffset();

        Map<String, Set<String>> stringToFuncs = new LinkedHashMap<>();
        Map<String, Integer> catCount = new TreeMap<>();
        Map<String, Integer> tagCount = new TreeMap<>();

        int total = 0, renamed = 0;
        try (PrintWriter csv = new PrintWriter(new File(outDir, "functions.csv"), "UTF-8")) {
            csv.println("address,name,size_bytes,instructions,callers,callees,category,tags,strings");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                Function f = it.next();
                if (monitor.isCancelled()) {
                    break;
                }
                total++;
                List<String> strs = stringsOf(f);
                int instr = 0;
                for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                    instr++;
                }
                int callers = f.getCallingFunctions(monitor).size();
                int callees = f.getCalledFunctions(monitor).size();

                String cat = classify(strs);
                Set<String> tags = tagsOf(strs);
                catCount.merge(cat, 1, Integer::sum);
                for (String t : tags) {
                    tagCount.merge(t, 1, Integer::sum);
                }
                for (String s : strs) {
                    stringToFuncs.computeIfAbsent(s, k -> new LinkedHashSet<>()).add(f.getEntryPoint().toString());
                }

                String name = f.getName();
                // name guess: a lone snake_case identifier string logged by the function
                if (name.startsWith("FUN_")) {
                    String id = null;
                    int idents = 0;
                    for (String s : strs) {
                        if (IDENT.matcher(s).matches()) {
                            idents++;
                            id = s;
                        }
                    }
                    if (idents == 1 && strs.size() <= 5) {
                        try {
                            f.setName("guess_" + id, SourceType.ANALYSIS);
                            name = f.getName();
                            renamed++;
                        } catch (Exception e) {
                            try {
                                f.setName("guess_" + id + "_" + f.getEntryPoint(), SourceType.ANALYSIS);
                                name = f.getName();
                                renamed++;
                            } catch (Exception e2) {
                                // leave default name
                            }
                        }
                    }
                }
                if (!strs.isEmpty() && f.getEntryPoint() != null) {
                    StringBuilder sb = new StringBuilder("category: " + cat + "\nstrings:\n");
                    for (int i = 0; i < Math.min(strs.size(), 8); i++) {
                        sb.append("  ").append(strs.get(i)).append("\n");
                    }
                    setPlateComment(f.getEntryPoint(), sb.toString());
                }

                StringBuilder ss = new StringBuilder();
                for (int i = 0; i < Math.min(strs.size(), 3); i++) {
                    if (i > 0) {
                        ss.append(" | ");
                    }
                    ss.append(strs.get(i));
                }
                csv.println(f.getEntryPoint() + "," + q(name) + "," + f.getBody().getNumAddresses() + "," + instr + ","
                        + callers + "," + callees + "," + cat + "," + q(String.join(";", tags)) + "," + q(ss.toString()));
            }
        }

        try (PrintWriter sx = new PrintWriter(new File(outDir, "string_xrefs.csv"), "UTF-8")) {
            sx.println("string,functions");
            for (Map.Entry<String, Set<String>> e : stringToFuncs.entrySet()) {
                sx.println(q(e.getKey()) + "," + q(String.join(" ", e.getValue())));
            }
        }

        try (PrintWriter sm = new PrintWriter(new File(outDir, "summary.txt"), "UTF-8")) {
            sm.println("functions=" + total + " guess_renamed=" + renamed);
            sm.println("-- categories");
            for (Map.Entry<String, Integer> e : catCount.entrySet()) {
                sm.println(e.getKey() + "=" + e.getValue());
            }
            sm.println("-- log tags (function count)");
            for (Map.Entry<String, Integer> e : tagCount.entrySet()) {
                sm.println(e.getKey() + "=" + e.getValue());
            }
        }
        println("MapFunctions: " + total + " functions, " + renamed + " guess_ renames, " + stringToFuncs.size()
                + " distinct strings -> " + outDir.getAbsolutePath());
    }

    private static String q(String s) {
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    private String classify(List<String> strs) {
        if (strs.isEmpty()) {
            return "unknown";
        }
        String all = String.join("\n", strs);
        String best = "other";
        int bestN = 0;
        for (String[] c : CATS) {
            Matcher m = Pattern.compile(c[1]).matcher(all);
            int n = 0;
            while (m.find()) {
                n++;
            }
            if (n > bestN) {
                bestN = n;
                best = c[0];
            }
        }
        return best;
    }

    private Set<String> tagsOf(List<String> strs) {
        Set<String> tags = new LinkedHashSet<>();
        for (String s : strs) {
            Matcher m = TAG.matcher(s);
            while (m.find()) {
                tags.add(m.group(1).trim());
            }
            Matcher d = DOT_TAG.matcher(s);
            if (d.find()) {
                tags.add(d.group(1));
            }
        }
        return tags;
    }

    /** Strings referenced by a function, directly or through a literal-pool word. */
    private List<String> stringsOf(Function f) throws Exception {
        Set<String> out = new LinkedHashSet<>();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            for (Reference r : ins.getReferencesFrom()) {
                if (!r.getReferenceType().isData() && !r.getReferenceType().isRead()) {
                    continue;
                }
                Address t = r.getToAddress();
                if (!t.isMemoryAddress() || t.getOffset() >= flashEnd) {
                    continue;
                }
                String s = null;
                if (t.getOffset() >= STR_START) {
                    s = cstr(t.getOffset()); // direct reference into the string area
                } else {
                    long v = readWord(t.getOffset()); // literal-pool word holding a pointer
                    if (v >= STR_START && v < flashEnd) {
                        s = cstr(v);
                    }
                }
                if (s != null) {
                    out.add(s);
                }
            }
        }
        return new ArrayList<>(out);
    }

    private long readWord(long off) {
        try {
            return mem.getInt(toAddr(off)) & 0xffffffffL;
        } catch (Exception e) {
            return -1;
        }
    }

    /** NUL-terminated printable ASCII string starting at off (preceded by NUL or start of image), else null. */
    private String cstr(long off) {
        // Log strings end with "\n\r"; tables of binary data sometimes sit right before a string (no NUL in front),
        // so the start is accepted when a pointer targets it explicitly.
        try {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 200; i++) {
                int b = mem.getByte(toAddr(off + i)) & 0xff;
                if (b == 0) {
                    String s = norm(sb.toString());
                    return s.length() >= 4 ? s : null;
                }
                boolean ok = (b >= 0x20 && b <= 0x7e) || b == 0x09 || b == 0x0a || b == 0x0d;
                if (!ok) {
                    return null;
                }
                sb.append((char) b);
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    private static String norm(String s) {
        s = s.replace("\r", "").replace("\n", " ").replace("\t", " ").trim();
        if (s.startsWith("[%u] ")) {
            s = s.substring(5).trim();
        }
        return s;
    }
}
