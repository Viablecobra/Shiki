import argparse
import json
import sys

from . import __version__
from .minidump import DumpError, MiniDump
from .report import build, text
from .symbols import Syms


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="shiki",
        description="On-device MiniDump (.dmp) crash autopsy for Android ARM64")
    p.add_argument("dump")
    p.add_argument("-j", "--json", action="store_true", help="JSON output")
    p.add_argument("-t", "--threads", action="store_true",
                   help="backtrace all threads")
    p.add_argument("-T", "--tid", type=int, help="backtrace one thread")
    p.add_argument("-m", "--modules", action="store_true", help="list modules")
    p.add_argument("-s", "--syms", action="append", default=[],
                   metavar="[MODULE=]FILE", help="symbol map: '<hexoff> <name>'")
    p.add_argument("-d", "--depth", type=int, default=64)
    p.add_argument("-V", "--version", action="version",
                   version=f"shiki {__version__}")
    a = p.parse_args(argv)
    try:
        dump = MiniDump.open(a.dump)
        syms = Syms()
        for s in a.syms:
            syms.load(s)
        r = build(dump, syms, a.threads or a.tid, a.depth)
    except (DumpError, OSError) as e:
        print(f"shiki: {e}", file=sys.stderr)
        return 1
    print(json.dumps(r, indent=2) if a.json else text(r, a.modules))
    return 2 if r.get("error") else 0