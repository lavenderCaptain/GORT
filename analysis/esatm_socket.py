#!/usr/bin/env python3
"""
esatm_socket.py -- reference implementation of the Drobo "TM" socket framing,
reverse-engineered from DDService64d (Ghidra 11.4.3 decompilation + `objdump`
disassembly of the header primitives, both byte-exact).

This is the *socket* plane -- the TCP framing the daemon uses to talk to the
ESA device (DRINETTM) and to the GUI/control client (DRIDDSVC) -- in contrast
to the vendor CDB / mode-page plane implemented in `esacipher.py`.

Three distinct wire modes exist on this plane.  Each is grounded in a specific
decompiled function + the disassembly of the header builders:

  A. DRINETTM  (_NetTMHeader / PackHeader)   -- daemon <-> ESA device
     PackHeader            @ 0x1000b4297
     ESANASSession::sendTMCmd @ 0x10009970c
  B. DRIDDSVC  (TMSessionHeader)             -- daemon <-> GUI / control client
     TMSessionHeader ctor  @ 0x10000c908
     TMSessionHeader::Send @ 0x10000c974   (transmits 16 bytes at this+2)
     TMSessionHeader::Recv @ 0x10000c9a2   (reads 16 bytes, checks magic)
     CmdAdapter::SendTMCmdResult @ 0x1000ddddc
  C. length-prefix ACK                        -- GUI acknowledges a command
     CmdAdapter::AcknowledgeCommand @ 0x1000ddee6

Everything below is byte-for-byte from the disassembly; nothing is guessed.
The `if __name__ == '__main__'` block is a self-test that asserts the exact
wire bytes produced by each builder.
"""

# ===========================================================================
# MODE A -- DRINETTM  (_NetTMHeader)
# ---------------------------------------------------------------------------
# PackHeader(_NetTMHeader *h, uchar opcode, uint length)  @ 0x1000b4297:
#
#     mov   word  [rdi+0xa], 0            ; reserved word, zeroed
#     movabs rax, 0x4d5454454e495244      ; "DRINETTM"
#     mov   qword [rdi+0x0], rax          ; magic
#     mov   byte  [rdi+0x8], sil          ; opcode
#     mov   byte  [rdi+0x9], 0x1          ; constant flag
#     bswap edx
#     mov   dword [rdi+0xc], edx          ; length, BIG-ENDIAN u32
#     ret 1
#
# Wire layout (16 bytes, struct offset 0 == wire offset 0):
#     [0..7]   "DRINETTM"
#     [8]      opcode
#     [9]      0x01 (constant)
#     [10..11] 0x00 0x00 (reserved)
#     [12..15] DataLength  (big-endian u32)
#
# Request/response round-trip (ESANASSession::sendTMCmd @ 0x10009970c):
#   * request  = PackHeader(op, len) ; Send(header,16) ; Send(payload,len)
#   * response = Recv(header,16) ; bswap(len at [12..15]) ; Recv(payload,len)
#   * the receiver NUL-terminates the payload ITSELF (allocates len+1); the
#     on-wire payload is exactly `len` bytes and is NOT NUL-padded.
#   * opcode for the request is 0x0a ('\\n') = 10  (see PackHeader call arg)
#   * response magic is verified to be "DRINETTM" (strncmp @ line 68)
# ===========================================================================
DRINETTM = b"DRINETTM"          # == 0x4d5454454e495244 little-endian
DRINETTM_TM_OP = 0x0a           # request opcode, PackHeader(local_48, '\n', ...)
DRINETTM_FLAG = 0x01            # constant flag byte at [9]

def pack_tm_header(opcode: int, dlen: int) -> bytes:
    """Build the 16-byte DRINETTM (_NetTMHeader) header.  Big-endian length."""
    if not (0 <= opcode <= 0xFF):
        raise ValueError("opcode must fit in a byte: %r" % opcode)
    if dlen < 0 or dlen > 0xFFFFFFFF:
        raise ValueError("length out of range: %r" % dlen)
    return (DRINETTM
            + bytes([opcode & 0xFF, DRINETTM_FLAG, 0x00, 0x00])
            + dlen.to_bytes(4, "big"))

def unpack_tm_header(raw: bytes):
    """Parse a 16-byte DRINETTM header -> (opcode, dlen).  Raises on bad magic."""
    if len(raw) != 16:
        raise ValueError("DRINETTM header must be 16 bytes, got %d" % len(raw))
    if raw[0:8] != DRINETTM:
        raise ValueError("bad DRINETTM magic: %r" % raw[0:8])
    opcode = raw[8]
    dlen = int.from_bytes(raw[12:16], "big")
    return opcode, dlen

# --- DRINETTM request/response framing -------------------------------------
def tm_request(payload: bytes, opcode: int = DRINETTM_TM_OP) -> bytes:
    """Request = 16-byte header + exactly len(payload) bytes (NO NUL appended)."""
    return pack_tm_header(opcode, len(payload)) + payload

def tm_response(payload: bytes, opcode: int = 0) -> bytes:
    """Response = 16-byte header + exactly len(payload) bytes (NO NUL appended).
    The receiver adds the NUL itself; see sendTMCmd line 71 (alloc len+1)."""
    return pack_tm_header(opcode, len(payload)) + payload

def parse_tm_message(raw: bytes):
    """Split a DRINETTM message -> (opcode, flag, payload_bytes).
    payload is exactly the declared length (no NUL guaranteed present)."""
    if len(raw) < 16:
        raise ValueError("short message")
    opcode, dlen = unpack_tm_header(raw[0:16])
    flag = raw[9]
    body = raw[16:16 + dlen]
    if len(body) != dlen:
        raise ValueError("truncated body: need %d got %d" % (dlen, len(body)))
    return opcode, flag, body

# ===========================================================================
# MODE B -- DRIDDSVC  (TMSessionHeader)
# ---------------------------------------------------------------------------
# TMSessionHeader ctor(uint opcode, uint flag) @ 0x10000c908:
#
#     mov  byte  [rdi+0x0], sil     ; this[0]  = opcode
#     mov  byte  [rdi+0x1], dl      ; this[1]  = flag
#     movabs rax, 0x4356534444495244  ; "DRIDDSVC"
#     mov  qword [rdi+0x2], rax     ; this[2..9]  = magic
#     mov  byte  [rdi+0xa], sil     ; this[10] = opcode (mirror)
#     mov  byte  [rdi+0xb], dl      ; this[11] = flag   (mirror)
#     xor  eax, eax
#     mov  byte  [rdi+0xc], al      ; this[12] = 0
#     mov  byte  [rdi+0xd], al      ; this[13] = 0
#     mov  dword [rdi+0xe], 0      ; this[14..17] = 0
#
# Opcode setter @ 0x10000ca2c : this[0]=v ; this[0xa]=v   (mirror)
# Opcode getter @ 0x10000ca3a : return this[0xa]
# DataLength set @ 0x10000ca44: bswap(v); this[0xe]=v     (BIG-ENDIAN u32 @ [14..17])
# DataLength get@ 0x10000ca50: v=this[0xe]; bswap(v); return v
# Send @ 0x10000c974          : NetSocket::Send(sock, this+2, 0x10, ...) -> 16 bytes
# Recv @ 0x10000c9a2          : NetSocket::Recv(sock, this+2, 0x10, ...); checks
#                                *(this+2)==0x4356534444495244 and this[10]==this[0]
#
# The struct is 18 bytes but the WIRE carries this+2 for 16 bytes, i.e.
#     wire = struct[2..17]
# so the on-wire layout is:
#     [0..7]   "DRIDDSVC"      (struct[2..9])
#     [8]      opcode          (struct[10], mirror of struct[0])
#     [9]      flag            (struct[11], mirror of struct[1])
#     [10..11] 0x00 0x00       (struct[12..13], reserved)
#     [12..15] DataLength      (struct[14..17], BIG-ENDIAN u32)
#
# Result framing (CmdAdapter::SendTMCmdResult @ 0x1000ddddc):
#   TMSessionHeader(op=6, flag=1); DataLength = strlen+1;
#   Send(header,16); Send(payload, strlen+1)   ; payload INCLUDES its NUL.
#
# NOTE: the "60"/0x3c seen in Send(...,1,0x3c,&err) is the TIMEOUT arg (seconds),
#       per NetSocket::Send(sock,buf,len,blockFlag,timeoutSec,&err) -- NOT a
#       60-byte header.  Both Send and Recv move exactly 16 bytes (0x10).
# ===========================================================================
DRIDDSVC = b"DRIDDSVC"          # == 0x4356534444495244 little-endian
DRIDDSVC_OP_RESULT = 0x06       # SendTMCmdResult: TMSessionHeader(local_40, 6, 1)
DRIDDSVC_OP_UPDATE = 0x07       # RebroadcastUpdate: TMSessionHeader(local_50, 7, 1)

def pack_tmsession_header(opcode: int, flag: int, dlen: int) -> bytes:
    """Build the 16-byte DRIDDSVC (TMSessionHeader) wire header.  BE length."""
    if not (0 <= opcode <= 0xFF and 0 <= flag <= 0xFF):
        raise ValueError("opcode/flag must fit in a byte")
    if dlen < 0 or dlen > 0xFFFFFFFF:
        raise ValueError("length out of range: %r" % dlen)
    return (DRIDDSVC
            + bytes([opcode & 0xFF, flag & 0xFF, 0x00, 0x00])
            + dlen.to_bytes(4, "big"))

def unpack_tmsession_header(raw: bytes):
    """Parse a 16-byte DRIDDSVC header -> (opcode, flag, dlen).  Raises on bad magic."""
    if len(raw) != 16:
        raise ValueError("DRIDDSVC header must be 16 bytes, got %d" % len(raw))
    if raw[0:8] != DRIDDSVC:
        raise ValueError("bad DRIDDSVC magic: %r" % raw[0:8])
    opcode = raw[8]
    flag = raw[9]
    dlen = int.from_bytes(raw[12:16], "big")
    return opcode, flag, dlen

def dds_result(payload: bytes, opcode: int = DRIDDSVC_OP_RESULT, flag: int = 0x01) -> bytes:
    """A DRIDDSVC result frame: header + payload, where the payload on the wire
    is NUL-terminated and the header length INCLUDES the NUL byte (len = n+1).
    Mirrors SendTMCmdResult: DataLength = strlen+1; Send(payload, strlen+1)."""
    body = payload if payload.endswith(b"\x00") else payload + b"\x00"
    return pack_tmsession_header(opcode, flag, len(body)) + body

def parse_dds_message(raw: bytes):
    """Split a DRIDDSVC message -> (opcode, flag, payload_bytes).
    payload is the declared number of bytes; if the last is NUL it is the
    terminator (callers may choose to strip it)."""
    if len(raw) < 16:
        raise ValueError("short message")
    opcode, flag, dlen = unpack_tmsession_header(raw[0:16])
    body = raw[16:16 + dlen]
    if len(body) != dlen:
        raise ValueError("truncated body: need %d got %d" % (dlen, len(body)))
    return opcode, flag, body

# ===========================================================================
# MODE C -- length-prefixed ACK  (CmdAdapter::AcknowledgeCommand @ 0x1000ddee6)
# ---------------------------------------------------------------------------
#     sprintf(buf, "<TMCmdAck><CmdID>%d</CmdID><Timeout>%d</Timeout>%s</TMCmdAck>",
#             cmdId, timeout, extra)
#     n = strlen(buf) + 1
#     Send(LE32(n), 4)          ; 4-byte NATIVE (little-endian) length prefix
#     Send(buf, n)              ; body = XML + its NUL  (n includes the NUL)
#
# Distinct from A/B: no 16-byte magic header, and the length prefix is
# LITTLE-ENDIAN (a raw native u32), unlike the BIG-ENDIAN length fields in A/B.
# The body IS NUL-terminated and the length INCLUDES the NUL (n = strlen+1).
# ===========================================================================
def ack_envelope(cmdid: int, timeout: int, extra: str = "") -> bytes:
    """Exact ACK XML as in the AcknowledgeCommand sprintf (note the literal
    %s slot sits BEFORE </TMCmdAck>)."""
    return (("<TMCmdAck><CmdID>%d</CmdID><Timeout>%d</Timeout>%s</TMCmdAck>"
             % (cmdid, timeout, extra)).encode("latin-1"))

def ack_frame(cmdid: int, timeout: int, extra: str = "") -> bytes:
    """Full ACK message: 4-byte LITTLE-ENDIAN length prefix + NUL-terminated XML.
    length = strlen(xml) + 1 (includes the NUL), exactly as AcknowledgeCommand."""
    xml = ack_envelope(cmdid, timeout, extra)
    n = len(xml) + 1                      # +1 for the NUL, per strlen+1
    return n.to_bytes(4, "little") + xml + b"\x00"

def parse_ack(raw: bytes):
    """Parse an ACK message -> (cmdid, timeout, extra).  Tolerant of a trailing NUL."""
    if len(raw) < 4:
        raise ValueError("short ack")
    n = int.from_bytes(raw[0:4], "little")
    body = raw[4:4 + n]
    text = body.decode("latin-1").rstrip("\x00")
    import re
    m = re.match(r"^<TMCmdAck><CmdID>(\d+)</CmdID><Timeout>(\d+)</Timeout>(.*)</TMCmdAck>$",
                 text)
    if not m:
        raise ValueError("not a TMCmdAck envelope: %r" % text)
    return int(m.group(1)), int(m.group(2)), m.group(3)

# ===========================================================================
# self-tests -- assert the EXACT wire bytes produced by each builder, matching
# the disassembly in the comments above.
# ===========================================================================
if __name__ == '__main__':
    # ---- Mode A: DRINETTM ----
    a = pack_tm_header(0x0a, 5)
    assert a == b"DRINETTM\x0a\x01\x00\x00\x00\x00\x00\x05", a.hex()
    print("A pack_tm_header(0x0a,5)      ->", a.hex())
    assert unpack_tm_header(a) == (0x0a, 5)

    req = tm_request(b"<TMCmd><Command>2</Command><DeviceID>i3080-001</DeviceID>")
    op, flag, body = parse_tm_message(req)
    assert op == 0x0a and flag == 0x01
    assert body == b"<TMCmd><Command>2</Command><DeviceID>i3080-001</DeviceID>"
    print("A request round-trip          op=%02x flag=%02x dlen=%d" % (op, flag, len(body)))

    # response: exactly `len` payload bytes, receiver NUL-terminates itself
    resp = tm_response(b"OK")
    op, flag, body = parse_tm_message(resp)
    assert body == b"OK" and op == 0 and flag == 0x01
    print("A response round-trip         body=%r (len=%d, no NUL on wire)" % (body, len(body)))

    # ---- Mode B: DRIDDSVC ----
    b = pack_tmsession_header(6, 1, 4)
    assert b == b"DRIDDSVC\x06\x01\x00\x00\x00\x00\x00\x04", b.hex()
    print("B pack_tmsession_header(6,1,4) ->", b.hex())
    assert unpack_tmsession_header(b) == (6, 1, 4)

    # result: payload is NUL-terminated, length INCLUDES the NUL (len = n+1)
    r = dds_result(b"Success")
    op, flag, body = parse_dds_message(r)
    assert op == 6 and flag == 1
    assert body == b"Success\x00"
    assert int.from_bytes(r[12:16], "big") == 8   # 7 chars + NUL
    print("B result round-trip           op=%d flag=%d body=%r dlen=%d (incl NUL)"
          % (op, flag, body, int.from_bytes(r[12:16], "big")))

    # ---- Mode C: ACK ----
    xml = ack_envelope(42, 300, "")
    assert xml == b"<TMCmdAck><CmdID>42</CmdID><Timeout>300</Timeout></TMCmdAck>", xml
    print("C ack_envelope(42,300,'')      ->", xml.decode())

    m = ack_frame(42, 300, "note")
    n = int.from_bytes(m[0:4], "little")
    assert n == len(m) - 4, (n, len(m) - 4)
    cid, tout, extra = parse_ack(m)
    assert (cid, tout, extra) == (42, 300, "note"), (cid, tout, extra)
    print("C ack_frame(42,300,'note')     ->", m.hex())
    print("C ack round-trip               cmdid=%d timeout=%d extra=%r (len=%d, LE prefix)"
          % (cid, tout, extra, n))

    # ---- cross-mode sanity: the two length fields really differ in endianness ----
    le = pack_tm_header(0x0a, 0x0102)
    be = int.from_bytes(le[12:16], "big")
    assert le[12:16] == b"\x00\x00\x01\x02" and be == 0x0102
    print("endianness: DRINETTM len is BIG-endian (%r -> 0x%04x)" % (le[12:16].hex(), be))

    print("ALL TM-SOCKET SELF-TESTS PASSED")
