// Names, comments and structs that Riven collected. Run it on the same binary
// after Ghidra has analysed it.
//@category Riven

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.symbol.SourceType;
import java.util.*;

public class @CLASS@ extends GhidraScript {
    private static final String HASH = "@HASH@";
    private static final long BASE = @BASE@;

    private final Map<String, Structure> structs = new LinkedHashMap<>();
    private int done = 0;
    private int failed = 0;

    @Override
    public void run() throws Exception {
        String have = currentProgram.getExecutableSHA256();
        if (have != null && !have.equalsIgnoreCase(HASH)) {
            if (isRunningHeadless() || !askYesNo("Riven", "This is not the file Riven analysed. Apply the notes anyway?")) {
                println("Riven: this is another file; nothing was changed");
                return;
            }
        }
        StringBuilder all = new StringBuilder();
@CALLS@
        String[] lines = all.toString().split("\n");
        // Structs can point at each other, so all of them come first.
        DataTypeManager types = currentProgram.getDataTypeManager();
        for (String line : lines) {
            String[] p = line.split("\t", -1);
            if (p[0].equals("S")) {
                StructureDataType s = new StructureDataType(new CategoryPath("/Riven"), p[1], Integer.parseInt(p[2]), types);
                structs.put(p[1], (Structure) types.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER));
            }
        }
        Structure in = null;
        for (String line : lines) {
            String[] p = line.split("\t", -1);
            try {
                if (p[0].equals("S")) {
                    in = structs.get(p[1]);
                    continue;
                }
                apply(p, in);
                done++;
            } catch (Exception e) {
                failed++;
                println("Riven: " + String.join(" ", p) + ": " + e.getMessage());
            }
        }
        println("Riven: " + done + " notes applied, " + failed + " failed, " + structs.size() + " structs");
    }

    private void apply(String[] p, Structure in) throws Exception {
        if (p[0].equals("M")) {
            int count = Integer.parseInt(p[3]);
            DataType one = type(p[2], Integer.parseInt(p[4]), p[5]);
            DataType t = count > 1 ? new ArrayDataType(one, count, one.getLength()) : one;
            in.replaceAtOffset(Integer.parseInt(p[1]), t, t.getLength(), p[6], p[7].isEmpty() ? null : p[7]);
            return;
        }
        Address at = currentProgram.getImageBase().add(Long.parseUnsignedLong(p[1], 16) - BASE);
        switch (p[0]) {
            case "F": {
                Function f = getFunctionAt(at);
                if (f == null) {
                    f = createFunction(at, null);
                }
                if (f == null) {
                    throw new Exception("no function there");
                }
                f.setName(p[2], SourceType.USER_DEFINED);
                break;
            }
            case "N":
                createLabel(at, p[2], true, SourceType.USER_DEFINED);
                break;
            case "C": {
                String old = getEOLComment(at);
                if (old == null || !old.contains(p[2])) {
                    setEOLComment(at, old == null ? p[2] : old + " | " + p[2]);
                }
                break;
            }
            case "B":
                createBookmark(at, "Riven", p[2]);
                break;
            case "P":
                parameter(getFunctionAt(at), Integer.parseInt(p[2]), new PointerDataType(structs.get(p[3])));
                break;
        }
    }

    /** Give one argument of a function its type, and leave the others alone. */
    private void parameter(Function f, int index, DataType type) throws Exception {
        if (f == null) {
            throw new Exception("no function there");
        }
        List<Variable> v = new ArrayList<>();
        Parameter[] old = f.getParameters();
        int word = currentProgram.getDefaultPointerSize();
        for (int i = 0; i < Math.max(old.length, index + 1); i++) {
            DataType t = i == index ? type : i < old.length ? old[i].getDataType() : Undefined.getUndefinedDataType(word);
            String name = i < old.length ? old[i].getName() : null;
            v.add(new ParameterImpl(name, t, currentProgram));
        }
        f.replaceParameters(v, FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED);
    }

    private DataType type(String kind, int size, String about) {
        DataTypeManager m = currentProgram.getDataTypeManager();
        switch (kind) {
            case "ptr":
                DataType to = structs.get(about);
                return new PointerDataType(to == null ? DataType.VOID : to, size, m);
            case "struct":
                return structs.get(about);
            case "float":
                return AbstractFloatDataType.getFloatDataType(size, m);
            case "int":
                return AbstractIntegerDataType.getSignedDataType(size, m);
            case "uint":
                return AbstractIntegerDataType.getUnsignedDataType(size, m);
            default:
                return Undefined.getUndefinedDataType(1);
        }
    }

@PARTS@
}
