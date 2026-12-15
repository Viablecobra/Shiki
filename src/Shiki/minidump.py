"""Breakpad/Crashpad MiniDump parser (Android, ARM64)."""
import struct

SIGNALS = {4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS",
           8: "SIGFPE", 11: "SIGSEGV", 13: "SIGPIPE"}
ARCH = {0: "x86", 5: "arm", 9: "x86_64", 12: "arm64",
        0x8001: "arm", 0x8003: "arm64"}
ST_THREADS, ST_MODULES, ST_MEMORY = 3, 4, 5
ST_EXCEPTION, ST_SYSINFO, ST_MEMORY64 = 6, 7, 9
CV_ELF = 0x4270454C  # 'LEpB' breakpad ELF build-id record


class DumpError(Exception):
    pass


class MiniDump:
    def __init__(self, data):
        self.d = data
        if len(data) < 32 or data[:4] != b"MDMP":
            raise DumpError("not a MiniDump (bad MDMP signature)")
        self.timestamp = self._u("<I", 20)
        count, dir_rva = self._u("<I", 8), self._u("<I", 12)
        self.streams = {}
        for i in range(count):
            o = dir_rva + i * 12
            self.streams[self._u("<I", o)] = self._u("<I", o + 8)
        rva = self.streams.get(ST_SYSINFO)
        self.arch = ARCH.get(self._u("<H", rva), "unknown") if rva else "unknown"
        self.modules = self._modules()
        self.ranges = self._ranges()
        self.threads = self._threads()
        self.exception = self._exception()

    @classmethod
    def open(cls, path):
        with open(path, "rb") as f:
            return cls(f.read())

    # ---- raw helpers
    def _u(self, fmt, off):
        try:
            return struct.unpack_from(fmt, self.d, off)[0]
        except struct.error:
            raise DumpError(f"truncated dump (read @0x{off:x})")

    def _str(self, rva):
        if not rva:
            return ""
        n = self._u("<I", rva)
        return self.d[rva + 4:rva + 4 + n].decode("utf-16-le", "replace")

    # ---- streams
    def _modules(self):
        rva = self.streams.get(ST_MODULES)
        out = []
        if not rva:
            return out
        for i in range(self._u("<I", rva)):
            o = rva + 4 + i * 108  # MINIDUMP_MODULE = 108 bytes
            if o + 108 > len(self.d):
                break
            base, size = self._u("<Q", o), self._u("<I", o + 8)
            path = self._str(self._u("<I", o + 20))
            cv_size, cv_rva = self._u("<I", o + 76), self._u("<I", o + 80)
            bid = ""
            if cv_rva and cv_size > 4 and self._u("<I", cv_rva) == CV_ELF:
                bid = self.d[cv_rva + 4:cv_rva + cv_size].hex()
            out.append({"name": path.replace("\\", "/").rsplit("/", 1)[-1],
                        "path": path, "base": base, "end": base + size,
                        "size": size, "build_id": bid})
        return out

    def _ranges(self):
        out = []  # (start, end, file_rva)
        rva = self.streams.get(ST_MEMORY)
        if rva:
            for i in range(self._u("<I", rva)):
                o = rva + 4 + i * 16
                if o + 16 > len(self.d):
                    break
                st, sz = self._u("<Q", o), self._u("<I", o + 8)
                out.append((st, st + sz, self._u("<I", o + 12)))
        rva = self.streams.get(ST_MEMORY64)
        if rva:
            n, data_rva = self._u("<Q", rva), self._u("<Q", rva + 8)
            o = rva + 16
            for _ in range(n):
                if o + 16 > len(self.d):
                    break
                st, sz = self._u("<Q", o), self._u("<Q", o + 8)
                out.append((st, st + sz, data_rva))
                data_rva += sz
                o += 16
        return out

    def _threads(self):
        rva = self.streams.get(ST_THREADS)
        out = []
        if not rva:
            return out
        for i in range(self._u("<I", rva)):
            o = rva + 4 + i * 48  # MINIDUMP_THREAD = 48 bytes
            if o + 48 > len(self.d):
                break
            out.append({"tid": self._u("<I", o),
                        "ctx_size": self._u("<I", o + 40),
                        "ctx_rva": self._u("<I", o + 44)})
        return out

    def _exception(self):
        rva = self.streams.get(ST_EXCEPTION)
        if not rva:
            return None
        rec = rva + 8
        n = self._u("<I", rec + 24)
        return {
            "tid": self._u("<I", rva),
            "code": self._u("<I", rec),            # signal number (breakpad)
            "flags": self._u("<I", rec + 4),       # si_code
            "address": self._u("<Q", rec + 16),    # si_addr
            "params": [self._u("<Q", rec + 32 + i * 8) for i in range(min(n, 15))],
            "regs": self.context(self._u("<I", rva + 0xA0),
                                 self._u("<I", rva + 0xA4)),
        }

    # ---- public
    def context(self, size, rva):
        """Breakpad ARM64 context -> {x0..x30, sp, pc, cpsr}."""
        if self.arch != "arm64" or not rva or size < 0x110 \
                or rva + size > len(self.d):
            return None
        c = self.d[rva:rva + size]
        r = {f"x{i}": struct.unpack_from("<Q", c, 8 + i * 8)[0] for i in range(31)}
        r["sp"] = struct.unpack_from("<Q", c, 0x100)[0]
        r["pc"] = struct.unpack_from("<Q", c, 0x108)[0]
        r["cpsr"] = struct.unpack_from("<I", c, 4)[0]
        return r

    def module_at(self, addr):
        for m in self.modules:
            if m["base"] <= addr < m["end"]:
                return m
        return None

    def read(self, addr, size):
        for st, en, rva in self.ranges:
            if st <= addr < en:
                n = min(size, en - addr)
                o = rva + addr - st
                if o + n <= len(self.d):
                    return self.d[o:o + n]
        return None