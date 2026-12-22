#!/usr/bin/env python3 -I
# Offline dispatcher heuristic (identical to capctors_frida.py): from (caller_off,target_off)
# u64 pairs, the caller issuing the most DISTINCT in-image targets is the ctor dispatcher; its
# targets in first-seen order are the plugin's ctors.
#   python3 -I pairs2ctors.py <pairs.bin> <out_ctors.bin>
import sys, struct, os
from collections import OrderedDict, defaultdict
inp, out = sys.argv[1], sys.argv[2]
b = open(inp, "rb").read()
pairs = [struct.unpack_from("<QQ", b, i*16) for i in range(len(b)//16)]
bycaller = defaultdict(OrderedDict)
for frm, to in pairs:
    bycaller[frm][to] = True
if not bycaller:
    print("no pairs captured"); sys.exit(1)
disp = max(bycaller, key=lambda k: len(bycaller[k]))
tg = list(bycaller[disp].keys())
open(out, "wb").write(struct.pack("<%dQ" % len(tg), *tg))
print("dispatcher=%#x  ctors=%d  first=%s" % (disp, len(tg), [hex(x) for x in tg[:6]]))
