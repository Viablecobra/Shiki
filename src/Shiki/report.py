"""Analysis -> dict, dict -> text."""
import datetime
import struct

from . import arm64
from .minidump import SIGNALS
from .unwind import backtrace

M64 = (1 << 64) - 1
SYSTEM = {"libc.so", "libc++.so", "libc++_shared.so", "libm.so",
          "libdl.so", "libart.so", "libutils.so", "libbinder.so",
          "libandroid_runtime.so", "libhwui.so", "linker64"}
SEGV = {1: "SEGV_MAPERR (address not mapped)",
        2: "SEGV_ACCERR (permission: W^X / mprotect problem?)"}


def _frame(dump, syms, addr, idx):
    adj = addr if idx == 0 else addr - 4  # call site, not return addr
    f = {"i": idx, "pc": adj}
    m = dump.module_at(adj)
    if m:
        off = adj - m["base"]
        f.update(module=m["name"], offset=off)
        s = syms.lookup(m["name"], off) if syms else None
        if s:
            f["sym"], f["sym_off"] = s
    return f


def _frames(dump, syms, regs, limit):
    return [_frame(dump, syms, a, i)
            for i, (a, _) in enumerate(backtrace(dump, regs, limit))]


def _code(dump, pc):
    start = (pc & ~3) - 16
    b = dump.read(start, 48)
    if not b or start + len(b) <= pc:
        start = pc & ~3
        b = dump.read(start, 32)
    if not b:
        return []
    out = []
    for o in range(0, len(b) - 3, 4):
        a = start + o
        w = struct.unpack_from("<I", b, o)[0]
        out.append({"addr": a, "insn": w, "asm": arm64.disasm(w, a),
                    "here": a == (pc & ~3)})
    return out


def _fault(dump, regs, ex):
    notes, pc = [], regs["pc"]
    if ex["address"] == pc:
        notes.append("fault addr == PC: bad jump / non-executable target")
    if not dump.module_at(pc):
        notes.append(f"PC 0x{pc:x} in no module. caller = LR 0x{regs['x30']:x}")
    b = dump.read(pc, 4)
    if not b or len(b) < 4:
        return notes
    w = struct.unpack("<I", b)[0]
    rn = arm64.branch_reg(w)
    if rn is not None:
        v = regs[f"x{rn}"]
        notes.append(f"indirect branch via x{rn} = 0x{v:x}"
                     + ("  -> NULL fn ptr / vtable slot" if v == 0 else ""))
    m = arm64.mem_access(w)
    if m:
        base = regs["sp"] if m["rn"] == 31 else regs[f"x{m['rn']}"]
        ea = base if m["mode"] == "post" else (base + m["off"]) & M64
        reg = "sp" if m["rn"] == 31 else f"x{m['rn']}"
        notes.append(f"{'load from' if m['load'] else 'store to'} 0x{ea:x}"
                     f"  ({reg}=0x{base:x} {arm64._h(m['off'])})")
        if base == 0:
            notes.append("NULL base pointer")
        elif ea < 0x10000:
            notes.append(f"near-NULL: object ptr is NULL, member at +0x{ea:x}")
    return notes


def build(dump, syms=None, threads=None, limit=64):
    ex = dump.exception
    out = {"file_arch": dump.arch, "modules": dump.modules,
           "time": datetime.datetime.fromtimestamp(
               dump.timestamp, datetime.timezone.utc).isoformat()
           if dump.timestamp else None,
           "exception": None, "regs": None, "crash_module": None,
           "code": [], "fault": [], "crashed": [], "threads": []}
    if ex is None:
        out["error"] = "no ExceptionStream"
        return out
    sig = SIGNALS.get(ex["code"], f"0x{ex['code']:x}")
    out["exception"] = {
        "tid": ex["tid"], "signal": sig, "si_code": ex["flags"],
        "fault_addr": ex["address"],
        "si_note": SEGV.get(ex["flags"]) if sig == "SIGSEGV" else None}
    regs = ex["regs"]
    if regs is None:
        out["error"] = f"no ARM64 context (arch={dump.arch})"
        return out
    out["regs"] = regs
    pc = regs["pc"]
    m = dump.module_at(pc)
    if m:
        out["crash_module"] = {"name": m["name"], "base": m["base"],
                               "offset": pc - m["base"],
                               "build_id": m["build_id"]}
    out["code"] = _code(dump, pc)
    out["fault"] = _fault(dump, regs, ex)
    out["crashed"] = _frames(dump, syms, regs, limit)
    out["suspect"] = next((f for f in out["crashed"]
                           if "module" in f and f["module"] not in SYSTEM), None)
    for t in dump.threads:
        e = {"tid": t["tid"], "crashed": t["tid"] == ex["tid"]}
        if threads is True or threads == t["tid"]:
            tr = dump.context(t["ctx_size"], t["ctx_rva"])
            if tr:
                e["frames"] = _frames(dump, syms, tr, limit)
        out["threads"].append(e)
    return out


def _fmt(f):
    s = f"#{f['i']:02d} pc {f['pc']:016x}  "
    s += f"{f['module']}+0x{f['offset']:x}" if "module" in f else "<unknown>"
    if "sym" in f:
        s += f"  ({f['sym']}+0x{f['sym_off']:x})"
    return s


def text(r, modules=False):
    L = ["=" * 64, "shiki :: crash autopsy", "=" * 64]
    if r.get("time"):
        L.append(f"time   : {r['time']}")
    L.append(f"arch   : {r['file_arch']}")
    e = r["exception"]
    if e:
        L += ["", "== EXCEPTION ==", f"tid    : {e['tid']}",
              f"signal : {e['signal']} (si_code {e['si_code']})"]
        if e["si_note"]:
            L.append(f"note   : {e['si_note']}")
        L.append(f"fault@ : 0x{e['fault_addr']:016x}")
    if r.get("error"):
        L += ["", f"[!] {r['error']}"]
        return "\n".join(L)

    g = r["regs"]
    L += ["", "== REGISTERS =="]
    names = [f"x{i}" for i in range(29)] + ["fp", "lr", "sp", "pc"]
    alias = {"fp": "x29", "lr": "x30"}
    for i in range(0, len(names), 2):
        L.append("  ".join(f"{n:>3} {g[alias.get(n, n)]:016x}"
                           for n in names[i:i + 2]))
    L.append(f"cpsr {g['cpsr']:08x}")

    L += ["", "== CRASH MODULE =="]
    c = r["crash_module"]
    if c:
        s = f"{c['name']}  base 0x{c['base']:x}  +0x{c['offset']:x}"
        if c["build_id"]:
            s += f"\nbuild-id {c['build_id']}"
        L.append(s)
    else:
        L.append("none (pc outside all modules)")

    if r["code"]:
        L += ["", "== CODE =="]
        for c in r["code"]:
            L.append(f"0x{c['addr']:016x}: {c['insn']:08x}  {c['asm'] or ''}"
                     + ("   <-- PC" if c["here"] else ""))
    if r["fault"]:
        L += ["", "== FAULT =="] + [f"- {n}" for n in r["fault"]]

    if r.get("suspect"):
        L += ["", "== SUSPECT (first non-system frame) ==", _fmt(r["suspect"])]
    L += ["", f"== BACKTRACE (tid {e['tid']}) =="] + [_fmt(f) for f in r["crashed"]]

    for t in r["threads"]:
        if t.get("frames") and not t["crashed"]:
            L += ["", f"-- tid {t['tid']} --"] + [_fmt(f) for f in t["frames"]]
    L += ["", f"threads: {len(r['threads'])}"]

    if modules:
        L += ["", "== MODULES =="]
        for m in r["modules"]:
            L.append(f"0x{m['base']:016x}-0x{m['end']:016x} {m['name']}")
    return "\n".join(L)