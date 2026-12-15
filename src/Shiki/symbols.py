"""Optional symbol maps. File lines: '<hex offset> <name>'.
Use: -s libminecraftpe.so=syms.txt   (or -s syms.txt for any module)"""
import bisect


class Syms:
    def __init__(self):
        self.m = {}

    def load(self, spec):
        mod, _, path = spec.partition("=")
        if not path:
            mod, path = "*", mod
        rows = []
        with open(path, errors="replace") as f:
            for line in f:
                p = line.split(None, 1)
                if len(p) != 2:
                    continue
                try:
                    rows.append((int(p[0], 16), p[1].strip()))
                except ValueError:
                    pass
        rows.sort()
        self.m[mod] = ([r[0] for r in rows], [r[1] for r in rows])

    def lookup(self, mod, off):
        e = self.m.get(mod) or self.m.get("*")
        if not e:
            return None
        i = bisect.bisect_right(e[0], off) - 1
        if i < 0 or off - e[0][i] > 0x10000:
            return None
        return e[1][i], off - e[0][i]