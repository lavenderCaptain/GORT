# Drobo "TM" Socket Protocol Reference (control-plane TCP framing)

> Reverse-engineered from `DDService64d` (Ghidra 11.4.3, x86_64 slice) — the
> byte-exact TCP framing the daemon uses on its **socket** control plane, in
> contrast to the vendor **CDB / mode-page** plane (see `local_scsi_protocol_ref.md`
> and `iscsi_protocol_ref.md`, codec in `esacipher.py`).
>
> Source of truth: disassembly of the header primitives via `objdump -d -M intel`
> + the decompiled call sites in `analysis/decompiled_socket*/`. Every byte below
> is grounded in a disassembly instruction or a decompiled line; nothing is
> guessed. The machine-checked reference implementation + self-tests are
> `analysis/esatm_socket.py` (all pass).

---

## 1. Scope — what this plane is and is not

`DDService64d` moves three kinds of control data between itself, the ESA (Drobo)
device, and the GUI:

| Plane | Link | Framing | Documented here? |
|---|---|---|---|
| **Vendor CDB / mode-page** | local TB **or** iSCSI session | 10-byte SCSI CDB + `0x7a` mode pages / `0xea` sysop | `local_scsi_protocol_ref.md`, `iscsi_protocol_ref.md` |
| **TM socket (device)** | daemon ↔ ESA device, TCP | `DRINETTM` 16-byte header + payload | **§4** |
| **TM socket (control client)** | daemon ↔ GUI / control client, TCP | `DRIDDSVC` 16-byte header + payload, or 4-byte-length ACK | **§5, §6** |
| **Shell (discovery/login)** | daemon ↔ `xtendsancli` | process I/O | `iscsi_protocol_ref.md` §7 |

This document covers the two **socket** framings (`DRINETTM`, `DRIDDSVC`) and the
**ACK** framing. The `eCmd*` command vocabulary that travels inside the XML payload
is the 104-entry `TMCmd::ECommands` table in `analysis/ecmd-enum-table.txt`
(extracted from the `TMCmdNames` array @ vaddr `0x1004cf6e0`, `__DATA __const`).

> **Correction to an earlier note.** The `Send(…, 1, 0x3c, …)` / `0x3c` (60) seen in
> `SendTMCmdResult` is the **timeout-seconds** argument of
> `NetSocket::Send(sock, buf, len, blockFlag, timeoutSec, &errno)` — **not** a
> 60-byte header. Both `TMSessionHeader::Send` and `::Recv` move exactly `0x10`
> (16) bytes. The 16-byte header sizes below are the authoritative ones.

---

## 2. The shared 16-byte header shape

Both magic-header modes share one wire shape; only the magic bytes, the fixed
flag byte, and the payload NUL convention differ.

```
 0                   8      9      11    15
+-------------------+--+-----+-----+----------+
|  magic  (8 bytes) |op | flg | 00 00| len u32 |
+-------------------+--+-----+-----+----------+
                        [8] [9]  [10..11] [12..15]
```

- `[0..7]` magic — 8 ASCII bytes, mode-specific.
- `[8]` opcode — one byte, a small protocol message-type (not an `eCmd*`).
- `[9]` flag — mode-specific (`DRINETTM`: constant `0x01`; `DRIDDSVC`: set per call).
- `[10..11]` reserved — zero on the wire.
- `[12..15]` DataLength — **big-endian u32**, the number of payload bytes to follow.

> The length field is stored **big-endian** — `DataLength` set/get do an explicit
> `bswap` (`0x10000ca44` / `0x10000ca50`), and `PackHeader` does `bswap edx` before
> `mov [rdi+0xc], edx`. The `DRINETTM` receiver reverses it the same way
> (`sendTMCmd` lines 64–67). The §6 ACK length prefix is the one exception: it is
> **little-endian** (a raw native u32).

---

## 3. `NetSocket` transport contract (the flags that are *not* opcodes)

`NetSocket::Send(void *buf, ulong long len, int blockFlag, int timeoutSec, int *errno)`
@ `0x1000186a8`; `NetSocket::Recv(char *buf, ulong long len, int, int, int *)` @
`0x1000187c4`. Signature `(buf, len, blockFlag, timeoutSec, &errno)`:

| arg | meaning |
|---|---|
| `buf` | in/out buffer |
| `len` | exact byte count to move |
| `blockFlag` | 1 = blocking; 0 = non-blocking (the sender flips to non-blocking at entry) |
| `timeoutSec` | timeout in **seconds** (this is where `0x3c`=60 comes from) |
| `&errno` | out; `0x23`(35)=`EAGAIN`, `0x36`(54) handled; `0`=OK |

So in every header call site the "third number" (e.g. `1`, `5`, `10`, `0x3c`) is the
timeout, and the "second" (`0/1`) is the blocking flag. There is **no** opcode
encoded in `NetSocket::Send` itself — opcodes live in the 16-byte header `[8]`.

---

## 4. Mode A — `DRINETTM` (`_NetTMHeader`, daemon ↔ ESA device)

### 4.1 Builder — `PackHeader` @ `0x1000b4297`

```asm
PackHeader(_NetTMHeader *h, uchar opcode, uint length):
    mov    word  [rdi+0xa], 0        ; reserved word = 0
    movabs rax,   0x4d5454454e495244 ; "DRINETTM"
    mov    qword [rdi+0x0], rax      ; magic
    mov    byte  [rdi+0x8], sil      ; opcode
    mov    byte  [rdi+0x9], 0x1      ; constant flag
    bswap edx
    mov    dword [rdi+0xc], edx      ; length, big-endian
    ret 1
```

Byte-exact header (`opcode=0x0a`, `len=5`): `44 52 49 4e 45 54 54 4d 0a 01 00 00 00 00 00 05`.

### 4.2 Round-trip — `ESANASSession::sendTMCmd` @ `0x10009970c`

Request + response, verbatim from the decompiled body (lines 42–86):

```c
Buffer::strcpyIn(local_78, cmd);                 // local_68 = payload length
PackHeader(local_48, '\n', local_68);            // opcode 0x0a ('\n' = 10), len
NetSocket::Send(sock, local_48, 0x10, 1, 0, &e); // send 16-byte header
NetSocket::Send(sock, buf, local_68, 1, 0, &e);  // send EXACTLY len payload bytes
NetSocket::Recv(sock, local_48, 0x10, 1, 0, &e); // recv 16-byte response header
len = bswap(*(uint*)(resp + 12));                // big-endian -> native
if (strncmp(resp, "DRINETTM", 8) == 0) {         // verify response magic
    Buffer::Buffer(out, len + 1);                // allocate len+1 (NUL slot)
    NetSocket::Recv(sock, out, len, 1, 0, &e);  // recv EXACTLY len payload bytes
    std::string::assign(&resp_str, out);         // caller NUL-terminates itself
}
```

**Wire rules (byte-exact):**

| item | rule |
|---|---|
| request opcode | `0x0a` (10) |
| request flag `[9]` | `0x01` |
| request payload | **exactly `len` bytes, NOT NUL-padded** (length does not include a NUL) |
| response magic | `DRINETTM` (verified by `strncmp`) |
| response length | big-endian u32 at `[12..15]` |
| response payload | **exactly `len` bytes**; the receiver allocates `len+1` and adds the NUL |

Reference: `esatm_socket.tm_request()`, `tm_response()`, `parse_tm_message()`.

`ESANASLUN::sendTMCmd` @ `0x1000950b2` is a thin delegator to `ESANASSession::sendTMCmd`.

---

## 5. Mode B — `DRIDDSVC` (`TMSessionHeader`, daemon ↔ control client)

### 5.1 Builder — `TMSessionHeader` ctor @ `0x10000c908` (18-byte struct, 16 on wire)

```asm
TMSessionHeader(uint opcode, uint flag):
    mov    byte  [rdi+0x0], sil   ; this[0]  = opcode
    mov    byte  [rdi+0x1], dl    ; this[1]  = flag
    movabs rax,  0x4356534444495244 ; "DRIDDSVC"
    mov    qword [rdi+0x2], rax  ; this[2..9] = magic
    mov    byte  [rdi+0xa], sil  ; this[10] = opcode (mirror)
    mov    byte  [rdi+0xb], dl   ; this[11] = flag   (mirror)
    xor    eax, eax
    mov    byte  [rdi+0xc], al   ; this[12] = 0
    mov    byte  [rdi+0xd], al   ; this[13] = 0
    mov    dword [rdi+0xe], 0   ; this[14..17] = 0
```

Accessors (disassembly-confirmed):
- `Opcode` set @ `0x10000ca2c`: `this[0]=v; this[0xa]=v`. get @ `0x10000ca3a`: `return this[0xa]`.
- `DataLength` set @ `0x10000ca44`: `bswap(v); this[0xe]=v` (**big-endian u32 at `[14..17]`**).
  get @ `0x10000ca50`: `v=this[0xe]; bswap(v); return v`.
- `Send` @ `0x10000c974`: `NetSocket::Send(sock, this+2, 0x10, …)` — transmits 16 bytes at `this+2`.
- `Recv` @ `0x10000c9a2`: `NetSocket::Recv(sock, this+2, 0x10, …)`; then validates
  `*(this+2) == 0x4356534444495244` **and** `this[10] == this[0]` (magic + opcode mirror).

Because the wire carries `this+2`, the on-wire layout (struct `[2..17]`) is:

```
wire[0..7]   = "DRIDDSVC"      (struct[2..9])
wire[8]      = opcode          (struct[10], mirror of struct[0])
wire[9]      = flag            (struct[11], mirror of struct[1])
wire[10..11] = 00 00           (struct[12..13], reserved)
wire[12..15] = DataLength BE32 (struct[14..17])
```

Byte-exact header (`opcode=6`, `flag=1`, `len=4`): `44 49 52 44 44 53 56 43 06 01 00 00 00 00 00 04`.

### 5.2 Result — `CmdAdapter::SendTMCmdResult` @ `0x1000ddddc`

```c
TMSessionHeader h(6, 1);                 // opcode 6 (result), flag 1
TMSessionHeader::DataLength(h, strlen(result) + 1);
TMSessionHeader::Send(h, sock, 1, 0x3c, &e);   // 16-byte header (0x3c = timeout, sec)
NetSocket::Send(sock, result, strlen(result) + 1, 0, 0x1e, &e);  // payload + NUL
```

**Wire rules (byte-exact):**

| item | rule |
|---|---|
| opcode (result) | `0x06` (6) |
| flag `[9]` | `0x01` |
| DataLength | `strlen(result) + 1` — **includes the NUL** |
| payload | **NUL-terminated**; `len` counts the NUL byte |

> **A/B difference.** Both are 16-byte magic headers, but `DRINETTM` payload length
> *excludes* a NUL (receiver appends one), whereas `DRIDDSVC` payload length
> *includes* a NUL (sender appends one). Getting this backwards corrupts every read.

Reference: `esatm_socket.dds_result()`, `parse_dds_message()`.

Other observed `TMSessionHeader` opcodes: `0x07` (device-list update,
`RebroadcastUpdate` @ `0x1000deee6` builds `TMSessionHeader(7, 1)`).

---

## 6. Mode C — length-prefixed ACK (GUI → daemon)

`CmdAdapter::AcknowledgeCommand(uint, uint)` @ `0x1000ddee6`:

```c
sprintf(buf, "<TMCmdAck><CmdID>%d</CmdID><Timeout>%d</Timeout>%s</TMCmdAck>",
        cmdId, timeout, extra);
n = strlen(buf) + 1;                 // +1 for the NUL
uint pfx[2] = { n, 0 };
NetSocket::Send(sock, pfx, 4, 0, 5, &e);    // 4-byte NATIVE (little-endian) length
NetSocket::Send(sock, buf, n, 0, 10, &e);   // body = XML + NUL (n includes the NUL)
```

| item | rule |
|---|---|
| length prefix | **4-byte little-endian u32** (raw native store — unlike the BE length fields in A/B) |
| body | `<TMCmdAck><CmdID>n</CmdID><Timeout>t</Timeout>extra</TMCmdAck>` + NUL |
| length | `strlen(xml) + 1` — **includes the NUL** |
| `%s` slot | sits **before** `</TMCmdAck>` (so `extra` is injected just before the close tag) |

Byte-exact example (`cmdId=42`, `timeout=300`, `extra="note"`):
prefix `00 00 00 41` (0x41=65) + `3c544d…436b3e00` (the XML, NUL-terminated).

Reference: `esatm_socket.ack_envelope()`, `ack_frame()`, `parse_ack()`.

---

## 7. The XML command envelope (`TMCmd`)

The `DRINETTM` request payload (and the payload `RouteCommand` dispatches) is a
`TMCmd` XML document. Confirmed, byte-grounded facts:

- **Parse** — `TMCmd::TMCmd(char const*)` @ `0x1000087fe` wraps the XML string in a
  `UXMLDocument`; `operator=` @ `0x100008d52` loads it.
- **Command id node** — `TMCmd::operator TMCmd::ECommands()` @ `0x100008cca` does
  `UXMLNode::operator[](node)` then `UXMLNode::GetNodeLong()`, returning the **numeric**
  `eCmd*` value (0…103). `0xffffffff` (−1) is the "empty/unknown" sentinel
  (`eCmdEmpty`). The node **name** is a runtime argument to `TMCmd::operator[](char const*)`
  @ `0x100008d52` / `UXMLNode::operator[](char const*)` @ `0x10002988c` and is not a
  string literal in the decompiled bodies — so the exact node name is not asserted here
  (do not hard-code a spelling that the corpus does not confirm).
- **Device id** — `RouteCommand` logs `DeviceID = %s` (line 362) and resolves the
  device via `PNPManager::getActiveESADevice` + `ESATransportManager`; the
  `ESALUN::getESAID*` accessors (@ `0x10007fe02`/`0x10007fe5a`) and the `mESAID`
  field carry the ESA identity string.
- **Name table** — `TMCmd::GetCmdName(ECommands)` @ `0x100008d6e` returns
  `(&TMCmdNames)[eCmd]`; the 104-entry table is `analysis/ecmd-enum-table.txt`.
- **Router** — `ServiceCmdRouter::RouteCommand` @ `0x1000c6160` switches on the
  `eCmd` value (cases `0x2a…0x66` observed), forwarding to the active `ESADevice`;
  the locally-handled ones are `eCmdGetAppDataFile` (0x65), `eCmdGetUserEventLog`
  (0x5b), `eCmdPostUserEvent` (0x63).

Grounded node names (the only ones that survive as literals in the corpus) are in
`analysis/ecmd_node_names.txt`.

---

## 8. Putting it together — a client's message sequence

1. **Device command** (Mode A): build `DRINETTM` header (`opcode 0x0a`, BE length) +
   the `TMCmd` XML payload (the `<Command>` node = the numeric `eCmd*` value, the
   device-id node = the ESA identity). Send header, then exactly `len` payload bytes.
2. **Read device reply**: read 16 bytes, check magic `DRINETTM`, read the BE length,
   read exactly that many bytes, NUL-terminate locally.
3. **Control-client result** (Mode B): the daemon sends `DRIDDSVC` (`opcode 0x06`,
   flag `0x01`, BE length = `strlen+1`) + NUL-terminated payload.
4. **Acknowledge** (Mode C): the client sends 4-byte LE length + the `<TMCmdAck>`
   XML (NUL-terminated, length includes the NUL).

### Checklist for a replacement client
- Header is **16 bytes** in both magic modes; the "60"/`0x3c` you see in the code is a
  **timeout**, not a size.
- `DRINETTM` payload length **excludes** the NUL; `DRIDDSVC` payload length **includes** it.
- All three length fields are **big-endian** **except** the §6 ACK prefix, which is
  **little-endian**.
- Opcodes are small protocol message-types (`0x0a` device cmd, `0x06` result, `0x07`
  update) — **not** the `eCmd*` command ids (those are inside the XML `<Command>` node).
- Drive the command set by the numeric `eCmd*` value in `analysis/ecmd-enum-table.txt`.

### Provenance & caveats
- **Source of truth:** `objdump` disassembly of `PackHeader`/`TMSessionHeader`/
  `Opcode`/`DataLength`/`Send`/`Recv` + decompiled call sites in
  `analysis/decompiled_socket*/`. Reference implementation + self-tests:
  `analysis/esatm_socket.py` (passing).
- **Byte-exact:** both 16-byte header layouts, the BE/LE length conventions, the
  NUL-includes/excludes difference, the `<TMCmdAck>` envelope, all cited opcodes.
- **Not asserted (corpus does not confirm a literal):** the `TMCmd` command-node
  *name* (runtime arg) and per-command response node names — decode the specific
  `RouteCommand` case bodies on demand from `analysis/decompiled_socket/`.
- Re-derive any offset from the `// <name> @ 0x<addr>` headers if the binary is rebuilt.
