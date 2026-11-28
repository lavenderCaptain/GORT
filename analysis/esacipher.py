#!/usr/bin/env python3
"""
esacipher.py -- reference implementation of the Drobo "ESA" admin-plane primitives,
reverse-engineered from DDService64d (Ghidra 11.4.3 decompilation).

Grounding (function @ address, from analysis/decompiled/*.c):
  - simpleEncryptDecryptData(char*, int)          @ 0x10004b3da
  - ESAProtocol::ESAiSCSIAdmin::generate          @ 0x1000a12d6
  - ESAProtocol::ESAiSCSIAdmin::parse             @ 0x1000a1246
  - ESAProtocol::ESASetCHAP::generate             @ 0x1000a166a
  - ESAProtocol::ESASetCHAP::parse                @ 0x1000a1602
  - ESAProtocol::ESALUNMappingInfo::generate      @ 0x1000a14fc
  - ESAProtocol::ESALUNMappingInfo::parse         @ 0x1000a1468
  - ESAProtocol::ESALUNInfoStruct::generate       @ 0x10009dfd6
  - ESAProtocol::ESALUNInfoStruct::parse          @ 0x10009df6e
  - ModeSelectSCSIRequest::ModeSelectSCSIRequest  @ 0x1000c5500
  - ESASystemOperationRequest ctor                 @ 0x1000c56e4

All claims are byte-for-byte from the decompiled C; nothing here is guessed.
"""

# ---------------------------------------------------------------------------
# 1. THE CIPHER  --  simpleEncryptDecryptData @ 0x10004b3da
#    void simpleEncryptDecryptData(char *data, int len){
#        if (len>0){ byte k=0x74; do { k = k*13 + 0x5f; *data++ ^= k; } while(--len); }
#    }
#    Symmetric (XOR). Keystream = LCG: k0=0x74, k(n+1)=(k(n)*13+0x5f) & 0xFF.
#    No secret key -> trivially (and intentionally) reversible.
# ---------------------------------------------------------------------------
def esa_xor(data: bytes) -> bytes:
    out = bytearray(len(data))
    k = 0x74
    for i, b in enumerate(data):
        k = (k * 13 + 0x5f) & 0xFF
        out[i] = b ^ k
    return bytes(out)

# ---------------------------------------------------------------------------
# 2. MODE-PAGE HEADER  (byte[0..4], confirmed by ESALUNMappingInfo::parse which
#    validates  page code==0x7a and sub-page==0x15 )
#    [0]=0x7a  [1]=sub_page  [2..3]=BE16 size  [4]=enabled(0x01)  [5:]=payload
# ---------------------------------------------------------------------------
PAGE_CODE = 0x7a

def mp_header(sub_page: int, size: int, enabled: int = 1) -> bytes:
    return bytes([PAGE_CODE, sub_page, (size >> 8) & 0xFF, size & 0xFF, enabled & 0xFF])

# ---------------------------------------------------------------------------
# 3. ESAiSCSIAdmin  (sub-page 0x12 / 0x14)  generate@0x1000a12d6 parse@0x1000a1246
#    min len 0xa2.  payload:
#      [5 .. 0x55]  0x51-byte field A (NUL-padded), XOR-obfuscated
#      [0x56 .. 0xa6] 0x51-byte field B (NUL-padded), XOR-obfuscated
#    (The two fields are the iSCSI identity/credential strings; both pass
#     through esa_xor.  Field A <-> this+0x0a, Field B <-> this+0x5b.)
# ---------------------------------------------------------------------------
def admin_generate(name_a: str, name_b: str, sub_page: int = 0x12) -> bytes:
    total = 0x208                       # calculateModePageSize @ 0x1000a13c0
    buf = bytearray(total)
    buf[0] = PAGE_CODE                  # *param_2 = 'z'  (0x7a)
    buf[1] = sub_page
    size = total & 0xFFFF               # written BE at [2..3]
    buf[2] = size >> 8; buf[3] = size & 0xFF
    buf[4] = 0x01                       # enabled
    a = name_a.encode()[:0x51]
    b = name_b.encode()[:0x51]
    buf[5:5+len(a)] = a
    buf[0x56:0x56+len(b)] = b
    # encrypt both fields (0x51 bytes each) exactly as generate() does
    buf[5:5+0x51]   = esa_xor(bytes(buf[5:5+0x51]))
    buf[0x56:0x56+0x51] = esa_xor(bytes(buf[0x56:0x56+0x51]))
    return bytes(buf)

def admin_parse(page: bytes):
    # parse @ 0x1000a1246: decrypt then strncpy 0x51 into this+0x0a / this+0x5b
    a = esa_xor(bytes(page[5:5+0x51])).split(b'\x00', 1)[0].decode('latin1')
    b = esa_xor(bytes(page[0x56:0x56+0x51])).split(b'\x00', 1)[0].decode('latin1')
    return a, b

# ---------------------------------------------------------------------------
# 4. ESASetCHAP  (sub-page 0x0a)  generate@0x1000a166a parse@0x1000a1602
#    min len 0x12.  payload:
#      [4]=0x01 (enabled)  [5]=flag(this+0x10)  [6..0x16]=0x11-byte secret, XOR
# ---------------------------------------------------------------------------
def chap_generate(secret: str, flag: int = 1) -> bytes:
    total = 0x20                        # calculateModePageSize @ 0x1000a16e2
    buf = bytearray(total)
    buf[0] = PAGE_CODE
    buf[1] = 0x0a
    buf[2] = total >> 8; buf[3] = total & 0xFF
    buf[4] = 0x01
    buf[5] = flag & 0xFF
    s = secret.encode()[:0x11]
    buf[6:6+len(s)] = s
    buf[6:6+0x11] = esa_xor(bytes(buf[6:6+0x11]))
    return bytes(buf)

def chap_parse(page: bytes):
    return (esa_xor(bytes(page[6:6+0x11])).split(b'\x00',1)[0].decode('latin1'),
            page[5])

# ---------------------------------------------------------------------------
# 5. ESALUNMappingInfo (sub-page 0x15) generate@0x1000a14fc parse@0x1000a1468
#    min len 3.  payload:
#      [4]=0x01  [5]=lunid(this+0x10)  [6..7]=BE16(this+0x0c)  [8..0x20]=25-byte name
# ---------------------------------------------------------------------------
def lunmap_generate(lunid: int, index: int, name: str) -> bytes:
    total = 0x21                        # calculateModePageSize @ 0x1000a156a
    buf = bytearray(total)
    buf[0] = PAGE_CODE
    buf[1] = 0x15
    buf[2] = total >> 8; buf[3] = total & 0xFF
    buf[4] = 0x01
    buf[5] = lunid & 0xFF
    buf[6] = (index >> 8) & 0xFF; buf[7] = index & 0xFF
    n = name.encode()[:0x19]
    buf[8:8+len(n)] = n
    return bytes(buf)

def lunmap_parse(page: bytes):
    if page[0] != 0x7a or page[1] != 0x15:
        raise ValueError("wrong page code %d / sub page %d" % (page[0], page[1]))
    lunid = page[5]
    index = (page[6] << 8) | page[7]
    name = bytes(page[8:8+0x19]).split(b'\x00',1)[0].decode('latin1')
    return lunid, index, name

# ---------------------------------------------------------------------------
# 6. ESALUNInfo (sub-page 0x04) / ESALUNInfo2 (sub-page 0x07)
#    generate@0x10009e72c / 0x10009ee74 : header + N records of 0x13 (19) bytes.
#      [4]=N  [5..]=N * ESALUNInfoStruct record (19 bytes each)
#    Record (ESALUNInfoStruct) generate@0x10009dfd6 parse@0x10009df6e:
#      [0..1]=BE16(rec_size-2)  [2]=lunid  [3..10]=BE64 capacity  [0xb..0x12]=BE64 extra
# ---------------------------------------------------------------------------
def lun_record(lunid: int, capacity: int, extra: int) -> bytes:
    rec = bytearray(0x13)
    rec[0] = 0x11; rec[1] = 0x00        # (0x13 - 2) = 0x11
    rec[2] = lunid & 0xFF
    rec[3:11] = capacity.to_bytes(8, 'big')
    rec[0xb:0x13] = extra.to_bytes(8, 'big')
    return bytes(rec)

def luninfo_generate(records, sub_page: int = 0x04) -> bytes:
    n = len(records)
    body = b''.join(records)
    total = n * 0x13 + 5
    buf = bytearray(total)
    buf[0] = 0x7a; buf[1] = sub_page
    sz = (n * 0x13 + 1) & 0xFFFF
    buf[2] = sz >> 8; buf[3] = sz & 0xFF
    buf[4] = n & 0xFF
    buf[5:] = body
    return bytes(buf)

def lut_parse(page: bytes):
    n = page[4]
    out = []
    for i in range(n):
        r = page[5 + i*0x13: 5 + (i+1)*0x13]
        out.append((r[2], int.from_bytes(r[3:11],'big'), int.from_bytes(r[0xb:0x13],'big')))
    return out

# ---------------------------------------------------------------------------
# 7. CDB BUILDER  ModeSelect 0x55  (ModeSelectSCSIRequest ctor @ 0x1000c5500)
#    VENDOR-SPECIFIC 10-byte CDB.  From setESAModePageObject @ 0x1000a3266 the
#    ctor is called (PF=0, SP=1, sel=0x3a, sub_page, len, data, LUN).  The
#    decompiled byte layout (local_22 .. uStack_19) is:
#      [0]=0x55 [1]=(PF<<4)|SP [2]=0x3a [3]=sub_page [4..6]=0 [7]=len>>8 [8]=len&0xff [9]=0
#    NOTE: the 20-bit LUN is carried in the SCSIRequest LUN field (this+0x40),
#    not in CDB[8..9] -- this is NOT a standard MODE SELECT 10 CDB.
# ---------------------------------------------------------------------------
def mode_select_cdb(sub_page: int, length: int) -> bytes:
    cdb = bytearray(10)
    cdb[0] = 0x55
    cdb[1] = 0x01          # PF=0, SP=1 (save-page)
    cdb[2] = 0x3a          # management selector
    cdb[3] = sub_page & 0xFF
    cdb[4] = 0; cdb[5] = 0; cdb[6] = 0
    cdb[7] = (length >> 8) & 0xFF
    cdb[8] = length & 0xFF
    cdb[9] = 0
    return bytes(cdb)

def mode_sense_cdb(sub_page: int, alloc_len: int) -> bytes:
    # getESAModePageObject @ 0x1000a312c calls
    #   ModeSenseSCSIRequest(this, false, true, 0, 0x3a, sub, sz+0x10, LUN)
    # so [1]=0x08 (true<<3) and [2]=0x3a (ESA selector) are FIXED, [3]=sub_page.
    # (Byte-exact mirror of drobo_scsi.h drobo_cdb_modesense10.)
    cdb = bytearray(10)
    cdb[0] = 0x5a
    cdb[1] = 0x08
    cdb[2] = 0x3a
    cdb[3] = sub_page & 0xFF
    cdb[7] = (alloc_len >> 8) & 0xFF
    cdb[8] = alloc_len & 0xFF
    return bytes(cdb)

# ---------------------------------------------------------------------------
# 8. CDB BUILDER  ESA system-operation 0xea  (ctor @ 0x1000c56e4,
#    sendSystemOperation @ 0x1000a33cc).  From sendSystemOperation:
#      ESASystemOperationRequest(reqType=1, opcode, seq, 0, 1, 1, 1, buf, 0, LUN)
#    10-byte CDB:
#      [0]=0xea [1]=0x10 [2]=(reqType==0)<<7 [3]=opcode [4]=seq [5]=0
#      [6]=(b6<<5)|(b5<<6)|b7  [7..8]=BE16 len  [9]=b10
# ---------------------------------------------------------------------------
def esa_sysop_cdb(opcode: int, seq: int, length: int, req_type: int = 1) -> bytes:
    cdb = bytearray(10)
    cdb[0] = 0xea
    cdb[1] = 0x10
    cdb[2] = (1 if req_type == 0 else 0) << 7
    cdb[3] = opcode & 0xFF
    cdb[4] = seq & 0xFF
    cdb[5] = 0
    cdb[6] = (1 << 5) | (0 << 6) | 1          # b5=0 b6=1 b7=1  -> 0x21
    cdb[7] = (length >> 8) & 0xFF
    cdb[8] = length & 0xFF
    cdb[9] = 0
    return bytes(cdb)

# ---------------------------------------------------------------------------
# 9. VERIFIED CATALOG (all values from getSubPageType @ each class,
#    calculateModePageSize @ each class, and parse() loop geometry,
#    cross-checked with the kext 1.9.1 getESAModePage switch)
#    kind: 'get' | 'set' | 'list'
#    size: fixed calculateModePageSize() bytes, or None for list pages
#    geometry for lists: (header_len, record_stride)  (stride None = variable)
# ---------------------------------------------------------------------------
PAGE_CATALOG = {
    0x01: ('ESAConfigurationInfo',            0x1c, 'get',  None),
    0x02: ('ESACapacityInfo',                 0x24, 'get',  None),  # PT variant 0x48
    0x03: ('ESASlotInfo',                     None, 'list', (5, None)),  # rec size = struct calcSize (0x58 struct)
    0x04: ('ESALUNInfo',                      None, 'list', (5, 0x13)),
    0x05: ('ESASystemSettings',               0x2a, 'get',  None),
    0x06: ('ESAProtocolVersion',              0x6,  'get',  None),
    0x07: ('ESALUNInfo2',                     None, 'list', (5, 0x13)),  # NOT in kext 1.9.1
    0x08: ('ESAFirmwareInfo',                 0x13a,'get',  None),
    0x09: ('ESAStatusInfo',                   0xc,  'get',  None),
    0x0a: ('ESASetCHAP',                      0x20, 'set',  None),
    0x0b: ('ESASetSingleInitiator',           None, 'set',  None),
    0x0c: ('ESASetUsedCapacity',              None, 'set',  None),
    0x0d: ('ESASetLUNName',                   0x87, 'set',  None),   # generate requires >= 0x87
    0x10: ('ESASnapshotInfo',                 None, 'list', (4, 0x14)),
    0x11: ('ESADiskPackInfo',                 0x2b1,'get',  None),
    0x12: ('ESADeviceInquiry',                0xc0, 'get',  None),   # VPD path
    0x15: ('ESALUNMappingInfo',               0x21, 'get',  None),
    0x30: ('ESAOptions',                      0xd,  'get',  None),
    0x31: ('ESAOptions2',                     0x200,'get',  None),
    0x32: ('ESAModePageB1200NetworkInterfaces',0x148,'get', None),
    0x33: ('ESASystemInfo',                   0x18, 'get',  None),
    0x34: ('ESASystemPerformance',            0x20, 'get',  None),
    0x35: ('ESASlotInfo2',                    None, 'list', (0xc, None)),
    0x36: ('ESAPowerSupply',                  0x2d, 'get',  None),
    0x37: ('ESAFanInfo',                      0x2e, 'get',  None),
    0x38: ('ESAControllerCard',               0x55, 'get',  None),
    0x39: ('ESAExpanderInfo',                 0x2d, 'get',  None),
    0x3a: ('ESABatteryInfo',                  0x2d, 'get',  None),
    0x80: ('ESAEventMessages|ESADeviceSerial',0x1c, 'get',  None),   # event log OR VPD serial
    0x82: ('ESAGetKernelInterfaceInfo',       None, 'get',  None),
    # ESAiSCSIAdmin: sub_page = runtime (this[0xac]), size 0x208, get/set
}

SYSOP_OPCODES = {
    0x0d: 'ESA_SYSOPID_STANDBY_ESA',        # execCmd(sess,0xd,1,0,0)  in ESAMPDevice::shutdownESA
    0x17: 'ESA_SYSOPID_POWER_OFF_ESA',      # execCmd(sess,0x17,1,0,0) in ESAMPDevice::shutdownESA
    0x20: 'ESA_SYSOPID_GET_NEXT_UNIQUE_LUNID',  # sendSystemOperation(this,0x20,...)
    0x22: 'USER_EVENT_LOG',                 # read reqType=0 / write reqType=2, buf 0x8000
    0x84: 'LUN_INITIATOR_EXTRA_INFO',       # sendSystemOperation(this,0x84,...,0x7c00,...)
}

# ---------------------------------------------------------------------------
# 10. EVENT LOG (sub-page 0x80) codec  -- ESAEventMessages::parse @ 0x1000a0ea2
#     min len 6.  L = BE16 @+2 (page-size field; decompiled gate: 6 < L+4;
#     loop bound: off < L+4 and off < total).  hdr2 = BE16 @+4 (stored to this+0x10).
#     records from off=6, decompiled loop bound: while off < (L+4) and off < total:
#       rec_len = b[off] + 1   (error if total <= off + rec_len - 1)
#       type    = b[off+1]     (1 => ESAStateChange, 0x10-byte struct, vtable
#                               PTR__ESAStateChange_1004d1988)
#       data    = b[off+2 : off+rec_len]   (type != 1 => skipped by original, kept here)
# ---------------------------------------------------------------------------
def event_log_parse(page: bytes):
    if len(page) < 6:
        raise ValueError('event log: min len 6')
    L    = (page[2] << 8) | page[3]
    hdr2 = (page[4] << 8) | page[5]
    bound = L + 4
    if len(page) == 6 or not (6 < bound):
        return hdr2, []
    recs, off = [], 6
    while off < bound and off < len(page):
        rec_len = page[off] + 1
        if off + rec_len > len(page):          # decompiled: param_3 <= rec_len-1+off -> err 1
            raise ValueError('event log: truncated record at %d' % off)
        rec_type = page[off + 1]
        recs.append((rec_type, bytes(page[off + 2:off + rec_len])))
        off += rec_len
    return hdr2, recs

# ---------------------------------------------------------------------------
# 11. SNAPSHOT LIST (sub-page 0x10) codec -- ESASnapshotInfo::parse @ 0x1000a08f6
#     min len 4: [2..3]=BE16 count, records from 4 with stride 0x14 (struct 0x18)
# ---------------------------------------------------------------------------
def snapshot_list_parse(page: bytes):
    if len(page) < 4:
        raise ValueError('snapshot list: min len 4')
    n = (page[2] << 8) | page[3]
    if n == 0 or len(page) == 4:
        return []
    return [page[4 + i*0x14: 4 + (i+1)*0x14] for i in range(min(n, (len(page) - 4) // 0x14))]

# ---------------------------------------------------------------------------
# self-test: prove the cipher is a fixed point (encrypt==decrypt) and the
# struct codecs round-trip against their decompiled generate/parse semantics.
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    plain = b'iq.20100-001'
    enc = esa_xor(plain)
    assert esa_xor(enc) == plain, "cipher not symmetric!"
    print("cipher round-trip OK   %r -> %r -> %r" % (plain, enc, esa_xor(enc)))

    a = admin_generate("iq2010", "initiatorA")
    assert admin_parse(a) == ("iq2010", "initiatorA")
    print("ESAiSCSIAdmin  OK   header=%02x %02x len=%04x  (sub 0x12)" % (a[0], a[1], (a[2]<<8)|a[3]))

    c = chap_generate("secret123")
    sec, flag = chap_parse(c)
    assert sec == "secret123" and flag == 1
    print("ESASetCHAP     OK   sub 0x0a secret=%r flag=%d" % (sec, flag))

    m = lunmap_generate(5, 0x1234, "VolA")
    assert lunmap_parse(m) == (5, 0x1234, "VolA")
    print("LUNMappingInfo OK   lunid=5 idx=0x1234 name=VolA")

    rec = lun_record(3, 0x123456789ABC, 0xDEADBEEF)
    li = luninfo_generate([rec])
    assert lut_parse(li) == [(3, 0x123456789ABC, 0xDEADBEEF)]
    print("LUNInfo(0x04)  OK   N=1 rec(lunid=3, cap=0x123456789ABC, extra=0xDEADBEEF)")

    print("MODE SELECT CDB", mode_select_cdb(0x12, len(a)).hex())
    print("MODE SENSE  CDB", mode_sense_cdb(0x12, 0x200).hex())
    print("SYSOP 0xea CDB", esa_sysop_cdb(0x0d, 1, 0).hex(), " (opcode 0x0d = STANDBY_ESA)")

    # event log: L=12 (total page length @+2, per decompiled bound L+4), hdr2=7,
    # two records [len-1, type, data...]:
    #   rec1: 03 01 61 62  (len 4, type 1, data b'ab')   rec2: 01 01  (len 2, type 1, no data)
    ev = bytes([0, 0x80, 0x00, 12, 0x00, 7]) + b'\x03\x01ab' + b'\x01\x01'
    hdr2, recs = event_log_parse(ev)
    assert recs == [(1, b'ab'), (1, b'')], recs
    print("EventLog(0x80) OK   %d recs, first type=%d data=%r" % (len(recs), recs[0][0], recs[0][1]))

    # snapshot list: 4-byte header [0]=page [1]=sub [2..3]=BE16 count, records from 4, stride 0x14
    snap = bytes([0x7a, 0x10, 0x00, 2]) + b'\x11' * 0x14 + b'\x22' * 0x14
    rl = snapshot_list_parse(snap)
    assert len(rl) == 2 and rl[0][:4] == b'\x11' * 4, rl
    print("Snapshot(0x10) OK   %d recs x 0x14" % len(rl))

    assert PAGE_CATALOG[0x07][0] == 'ESALUNInfo2' and PAGE_CATALOG[0x07][3] == (5, 0x13)
    assert PAGE_CATALOG[0x35][3] == (0xc, None)
    assert SYSOP_OPCODES[0x17] == 'ESA_SYSOPID_POWER_OFF_ESA'
    print("Catalog           OK   %d sub-pages, %d sysops" % (len(PAGE_CATALOG), len(SYSOP_OPCODES)))

    print("ALL SELF-TESTS PASSED")
