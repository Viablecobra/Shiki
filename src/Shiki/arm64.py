"""ARM64: disasm (capstone if installed, else mini decoder) + mem operands."""
import struct

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    _CS = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
except Exception:
    _CS = None

_PAIR = {0x29000000: (False, "o"), 0x29400000: (True, "o"),
         0x29800000: (False, "pre"), 0x29C00000: (True, "pre"),
         0x28800000: (False, "post"), 0x28C00000: (True, "post")}


def _sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def _h(v):
    return f"-{-v:#x}" if v < 0 else f"{v:#x}"


def _r(n, x=True, sp=False):
    if n == 31:
        return "sp" if sp else ("xzr" if x else "wzr")
    return f"{'x' if x else 'w'}{n}"


def mem_access(i):
    """LDR/STR (unsigned imm) and LDP/STP -> dict, else None."""
    if (i & 0x3F000000) == 0x39000000 and ((i >> 22) & 3) < 2:
        sz = i >> 30
        return dict(load=bool((i >> 22) & 1), rt=i & 31, rt2=None,
                    rn=(i >> 5) & 31, off=((i >> 10) & 0xFFF) << sz,
                    mode="o", size=1 << sz)
    t = _PAIR.get(i & 0x7FC00000)
    if t:
        sc = 3 if i >> 31 else 2
        return dict(load=t[0], rt=i & 31, rt2=(i >> 10) & 31,
                    rn=(i >> 5) & 31, off=_sx((i >> 15) & 0x7F, 7) << sc,
                    mode=t[1], size=1 << sc)
    return None


def branch_reg(i):
    """BR/BLR -> register number, else None."""
    if (i & 0xFFFFFC1F) in (0xD63F0000, 0xD61F0000):
        return (i >> 5) & 31
    return None


def _mini(i, a):
    if i == 0xD503201F:
        return "nop"
    n = branch_reg(i)
    if n is not None:
        return f"{'blr' if (i >> 21) & 1 else 'br'} x{n}"
    if (i & 0xFFFFFC1F) == 0xD65F0000:
        n = (i >> 5) & 31
        return "ret" if n == 30 else f"ret x{n}"
    if (i & 0xFFE0001F) == 0xD4200000:
        return f"brk #{(i >> 5) & 0xFFFF:#x}"
    if (i & 0x7C000000) == 0x14000000:
        t = a + (_sx(i & 0x3FFFFFF, 26) << 2)
        return f"{'bl' if i >> 31 else 'b'} {t:#x}"
    if (i & 0x7E000000) == 0x34000000:
        t = a + (_sx((i >> 5) & 0x7FFFF, 19) << 2)
        return f"{'cbnz' if (i >> 24) & 1 else 'cbz'} {_r(i & 31, bool(i >> 31))}, {t:#x}"
    if (i & 0x9F000000) == 0x90000000:
        imm = _sx((((i >> 5) & 0x7FFFF) << 2) | ((i >> 29) & 3), 21) << 12
        return f"adrp x{i & 31}, {(a & ~0xFFF) + imm:#x}"
    m = mem_access(i)
    if m:
        x = m["size"] == 8
        rt = _r(m["rt"], x)
        base, o = _r(m["rn"], True, True), m["off"]
        if m["rt2"] is not None:
            mn = "ldp" if m["load"] else "stp"
            rt += ", " + _r(m["rt2"], x)
        else:
            mn = ("ldr" if m["load"] else "str") + {1: "b", 2: "h"}.get(m["size"], "")
        if m["mode"] == "post":
            ad = f"[{base}], #{_h(o)}"
        else:
            ad = f"[{base}" + (f", #{_h(o)}" if o else "") + "]" \
                 + ("!" if m["mode"] == "pre" else "")
        return f"{mn} {rt}, {ad}"
    if (i & 0x7FE0FFE0) == 0x2A0003E0:
        x = bool(i >> 31)
        return f"mov {_r(i & 31, x)}, {_r((i >> 16) & 31, x)}"
    if (i & 0x1F800000) == 0x11000000:
        x, s = bool(i >> 31), (i >> 29) & 1
        imm = ((i >> 10) & 0xFFF) << (12 if (i >> 22) & 1 else 0)
        mn = ("sub" if (i >> 30) & 1 else "add") + ("s" if s else "")
        return f"{mn} {_r(i & 31, x, not s)}, {_r((i >> 5) & 31, x, True)}, #{imm:#x}"
    return None


def disasm(i, addr):
    if _CS:
        for d in _CS.disasm(struct.pack("<I", i), addr):
            return f"{d.mnemonic} {d.op_str}".strip()
    return _mini(i, addr)