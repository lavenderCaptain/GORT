#!/usr/bin/env python3
"""Dump ESA protocol vtables from DDService64d and map entries to decompiled function names."""
import struct, glob, os, re, sys

root = "/Users/nigel/development/reverse-drobo"
path = os.path.join(root, "DDService64d")
data = open(path, "rb").read()

magic = struct.unpack_from("<I", data, 0)[0]
assert magic == 0xfeedfacf, hex(magic)
ncmds = struct.unpack_from("<I", data, 16)[0]
segs = []
p = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, p)
    if cmd == 0x19:  # LC_SEGMENT_64
        name = data[p+8:p+24].split(b"\0")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, p+24)
        segs.append((name, vmaddr, vmsize, fileoff, filesize))
    p += cmdsize

def fileoff(vaddr):
    for name, vmaddr, vmsize, fo, fs in segs:
        if vmaddr <= vaddr < vmaddr + vmsize:
            return fo + (vaddr - vmaddr)
    return None

addrmap = {}
for f in glob.glob(os.path.join(root, "analysis/decompiled/*.c")):
    with open(f) as fh:
        first = fh.readline()
    m = re.search(r"@ (0x[0-9a-f]+)", first)
    if m:
        a = int(m.group(1), 16)
        if a not in addrmap:
            addrmap[a] = os.path.basename(f)[:-2]

def dump(vt_name, vt_addr):
    fo = fileoff(vt_addr)
    print(f"== {vt_name} vtable @ {vt_addr:#x} (fileoff {fo:#x}) ==")
    for i in range(16):
        ptr = struct.unpack_from("<Q", data, fo + i*8)[0]
        name = addrmap.get(ptr, "?")
        print(f"  +0x{i*8:02x}  {ptr:#12x}  {name}")
    print()

dump("ESAiSCSIAdmin", 0x1004d1a20)
dump("ESAProtocolVersion", 0x1004d1300)
dump("ESASystemSettings", 0x1004d1350)
dump("ESALUNInfoStruct", 0x1004d1600)
dump("ESASlotInfoStruct", 0x1004d14e0)
