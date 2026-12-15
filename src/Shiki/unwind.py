"""Frame-pointer unwinder (Android ARM64 keeps x29 chains)."""
import struct


def backtrace(dump, regs, limit=64):
    """-> [(addr, kind)]. kind: pc | lr | fp."""
    pc, lr, fp = regs["pc"], regs["x30"], regs["x29"]
    frames = [(pc, "pc")]
    if lr != pc and dump.module_at(lr):
        frames.append((lr, "lr"))
    seen = {fp}
    while fp and fp % 8 == 0 and len(frames) < limit:
        b = dump.read(fp, 16)
        if not b or len(b) < 16:
            break
        nfp, ret = struct.unpack("<QQ", b)
        if not dump.module_at(ret):
            break
        if frames[-1][0] != ret:
            frames.append((ret, "fp"))
        if nfp <= fp or nfp in seen:
            break
        seen.add(nfp)
        fp = nfp
    return frames