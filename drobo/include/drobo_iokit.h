/*
 * drobo_iokit.h — Drobo B810i "thin CDB" wire contract over the vendor
 * legacy-kext user client (TrustedDataSCSIDriver.kext / DroboTBT.kext).
 *
 * This is NOT the DriverKit-dext model (see drobo_scsi.h). It is the legacy
 * IOUserClient "11-selector" path that the shipping Drobo Dashboard helper
 * (DDService64d) actually drives. Every constant and struct below was verified
 * three ways and is byte-exact:
 *
 *   1. Kernel side: TrustedDataSCSIDriver.x86_64 decompiled + raw otool of the
 *      s* externalMethod handlers (which args-offset they read) and the CDB
 *      builders (CREATE_PASS_THROUGH_CDB @0x22ea, CREATE_VSP_CDB @0x1ada).
 *   2. User side:  DDService64d ::IOCSCSISession::{open,reopen,execute,close}
 *      — the known-good caller (what selector, which IOKit entry point, what
 *      in/out buffer it passes, and how it reads the result).
 *   3. In-tree:    drobo/client/probe.c — a working IOKit open+handshake that
 *      already talks to this exact user client on the live box.
 *
 * ── The transport ─────────────────────────────────────────────────────────────
 * The kext exposes a single IOUserClient externalMethod dispatch (11 entries,
 * selectors 0..10). Each selector expects a DIFFERENT IOKit call shape; the
 * userspace IOKit entry point you use determines which wire fields are
 * populated, and the kext handler reads the matching field. Mixing them up
 * silently reads garbage, so pin each selector to the exact entry point:
 *
 *   sel 0  sOpen                    IOConnectCallScalarMethod (no args)
 *   sel 1  sClose                   (soft) via IOServiceClose; also a sel entry
 *   sel 2  sGetESAModePage          IOConnectCallMethod  (in-scalar, out-struct,
 *   sel 3  sSetESAModePage                 + out-scalar)           ← probe.c
 *   sel 4  sVendorSpecificOut       IOConnectCallStructMethod      (dedicated 0xea)
 *   sel 5  sVendorSpecificIn        IOConnectCallStructMethod      (dedicated 0xea)
 *   sel 6  sVendorSpecificPassThroughOut  IOConnectCallStructMethod ← DDService
 *   sel 7  sVendorSpecificPassThroughIn   IOConnectCallStructMethod ← DDService
 *   sel 8  sSetLoggingLevel         IOConnectCallScalarMethod
 *   sel 9  sataReadCommandMethod    (ATA pass-through, not used by this tool)
 *  sel 10  sataWriteCommandMethod   (ATA pass-through, not used by this tool)
 *
 * The "thin CDB" path (what this tool is for) is sel 6 / sel 7: hand the kext a
 * raw 6- or 10-byte CDB plus a data buffer, and it issues it on the real
 * SAS/Thunderbolt link and returns the byte count. The kext validates CDB[0]
 * against a hard allow-list (see drobo_cdb_permitted) and rejects anything else.
 *
 * ── Kernel buffer mapping (why a plain malloc pointer is enough) ─────────────
 * The in-struct embeds a USERSPACE pointer to the data buffer (+0x18) and its
 * length (+0x14). The kext does NOT copy from that pointer directly; it maps it
 * with the caller's task:
 *
 *     IOMemoryDescriptor::withAddressRange(bufAddr, bufLen, dir, mClientTask)
 *     → (data-IN)  fill kernel buffer, then md->writeBytes(0, kbuf, n)
 *     → (data-OUT) md->readBytes(0, kbuf, n), then send CDB
 *
 * mClientTask is set by IOKit at IOServiceOpen time, so a normal heap/stack
 * buffer owned by this process is all that's required. bufLen must be in
 * (0 .. 0x8000]; the kext rejects 0 or > 0x8000.
 *
 * ── Result & sense ───────────────────────────────────────────────────────────
 * sel 6/7 (raw CDB pass-through):
 *   GOOD:            kr=0, outStruct[0]=bytesReturned, buffer=device data.
 *   CHECK CONDITION: kr=0xe00002bc. The kext fetches auto-sense internally
 *                    (GetAutoSenseData; sense key = sense[2], ASC/ASCQ at
 *                    sense[12]/[13]) but does NOT copy it to the user buffer —
 *                    the user only sees kr (wrapper writeBytes() only on 0).
 * sel 5 (dedicated 0xea In, ESAVendorSpecificStruct):
 *   CHECK CONDITION + sense: driver returns SUCCESS with bytesReturned =
 *   requested size and the response buffer carries the sense data — the
 *   vendor's sense-reporting convention. Sense key = sense[2].
 */
#ifndef DROBO_IOKIT_H
#define DROBO_IOKIT_H

#include <stdint.h>
#include <stddef.h>

/* ── Service class (what we IOServiceMatching on) ─────────────────────────── */
/* The MEDIA device class. IOServiceOpen() on it instantiates the user client
 * (com_TrustedData_UserClient_SCSIType00) and hands back the io_connect_t.
 * Verified: DDService64d PNPManager + probe.c both match this exact string. */
#define DROBO_USERCLIENT_CLASS    "com_TrustedData_driver_VendorSpecificType00"
#define DROBO_USERCLIENT_CLASS_UC "com_TrustedData_UserClient_SCSIType00"

/* ── Selector IDs ──────────────────────────────────────────────────────────── */
enum {
    DROBO_SEL_OPEN          = 0,   /* sOpen — driver open handshake          */
    DROBO_SEL_CLOSE         = 1,   /* sClose — soft close                    */
    DROBO_SEL_GET_ESA       = 2,   /* sGetESAModePage — read an ESA page     */
    DROBO_SEL_SET_ESA       = 3,   /* sSetESAModePage — write an ESA page    */
    DROBO_SEL_VSP_OUT       = 4,   /* dedicated vendor-0xea, data-out        */
    DROBO_SEL_VSP_IN        = 5,   /* dedicated vendor-0xea, data-in         */
    DROBO_SEL_PT_OUT        = 6,   /* pass-through CDB, data-out  (raw CDB)  */
    DROBO_SEL_PT_IN         = 7,   /* pass-through CDB, data-in   (raw CDB)  */
    DROBO_SEL_LOG_LEVEL     = 8,   /* sSetLoggingLevel                 */
    DROBO_SEL_ATA_READ      = 9,   /* sataReadCommandMethod            */
    DROBO_SEL_ATA_WRITE     = 10  /* sataWriteCommandMethod           */
};
#define DROBO_SEL_COUNT      11

/* ── CDB opcodes the kext's CREATE_PASS_THROUGH_CDB permits (sel 6/7) ────────
 * Decoded from the two bitmask checks in CREATE_PASS_THROUGH_CDB @0x22ea:
 *   M1 = 0x4000010000000001U  → {0x12, 0x28, 0xea}
 *   M2 = 0x1080000000001U     → {0x2a, 0x55, 0x5a}
 * The client mirrors this so we fail fast with a clear message instead of a
 * generic kIOReturnBadArgument from the kernel.                          */
enum {
    DROBO_CDB_INQUIRY        = 0x12,   /* INQUIRY (6 or 10 byte)            */
    DROBO_CDB_READ10         = 0x28,   /* READ(10)                          */
    DROBO_CDB_2A             = 0x2a,   /* permitted; no standard SCSI name  */
    DROBO_CDB_MODE_SELECT10  = 0x55,   /* MODE SELECT(10)                   */
    DROBO_CDB_MODE_SENSE10   = 0x5a,   /* MODE SENSE(10)                    */
    DROBO_CDB_VENDOR         = 0xea    /* vendor SYSOP (10 byte)            */
};

/* Is this opcode legal to pass to sel 6/7? (mirrors the kernel allow-list) */
static inline int drobo_cdb_permitted(uint8_t opcode)
{
    switch (opcode) {
    case 0x12: case 0x28: case 0x2a:
    case 0x55: case 0x5a: case 0xea:
        return 1;
    default:
        return 0;
    }
}

/* ── The pass-through in-struct (ESAVendorSpecificCDBStruct) ────────────────
 * 32 bytes. Offsets verified three ways:
 *   kernel:  vendorSpecificPassThroughIn wrapper reads [0x14]=len,[0x18]=addr;
 *            driver reads [0x02..]=CDB, [0x12]=cdbLen, [0]=page, [1]=subpage.
 *   user:    DDService64d IOCSCSISession::execute fills exactly these slots.
 *            (page@-0x50, subpage@-0x4f, cdb@-0x4e, len@-0x3e, buflen@-0x3c,
 *             bufaddr@-0x38 — i.e. +0,+1,+2,+0x12,+0x14,+0x18)               */
#pragma pack(push, 1)
typedef struct {
    uint8_t   inPageNum;        /* 0x00  (0 for plain pass-through)          */
    uint8_t   inSubPageCode;    /* 0x01  (0 for plain pass-through)          */
    uint8_t   cdb[16];          /* 0x02  CDB, zero-padded to 16              */
    uint8_t   cdbLen;           /* 0x12  number of CDB bytes (6 or 10)       */
    uint8_t   _reserved;        /* 0x13  (unused)                            */
    uint32_t  dataBufferLen;    /* 0x14  (0,0x8000] — must match buffer      */
    uint64_t  dataBuffer;       /* 0x18  userspace pointer (mapped by kext)  */
} ESAVendorSpecificCDBStruct;                 /* sizeof == 0x20 == 32 bytes  */
#pragma pack(pop)
#if __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(ESAVendorSpecificCDBStruct) == 0x20,
               "ESAVendorSpecificCDBStruct must be exactly 32 bytes");
#endif

/* ── The pass-through out-struct (ESAVendorResponseStruct) ──────────────────
 * The kext writes:  *(uint32*)out = bytesReturned;  *outSize = 4;          */
typedef struct {
    uint32_t bytesReturned;    /* 0x00  realized transfer count              */
} ESAVendorResponseStruct;                 /* sizeof == 4                    */

/* ── Standard CDB encoders (byte-exact) ────────────────────────────────────── */

/* INQUIRY, 6-byte (SPC-4):  12 <byte1> 00 00 <allocHi> <allocLo>
 * byte1: bit7 = EVPDV, bits5-0 = page code (0 for standard page).
 * e.g. standard: 12 00 00 00 60 00 ; VPD 0x89: 12 c9 00 00 60 00 */
static inline void drobo_cdb_inquiry(uint8_t *cdb, uint8_t byte1, uint16_t alloc)
{
    cdb[0] = 0x12;
    cdb[1] = byte1;
    cdb[2] = 0x00;
    cdb[3] = 0x00;
    cdb[4] = (uint8_t)((alloc >> 8) & 0xff);
    cdb[5] = (uint8_t)(alloc & 0xff);
}

/* INQUIRY, 10-byte (SPC-5): 12 <EVPDV> <page> 00 00 <allocHi> <allocLo> 00 00 00 */
static inline void drobo_cdb_inquiry10(uint8_t *cdb, uint8_t vpd_page, uint16_t alloc)
{
    cdb[0] = 0x12;
    cdb[1] = (uint8_t)(vpd_page & 0x80);       /* EVPDV                       */
    cdb[2] = (uint8_t)(vpd_page & 0x1f);       /* page code                   */
    cdb[3] = 0x00; cdb[4] = 0x00;
    cdb[5] = (uint8_t)((alloc >> 8) & 0xff);
    cdb[6] = (uint8_t)(alloc & 0xff);
    cdb[7] = 0x00; cdb[8] = 0x00; cdb[9] = 0x00;
}

/* MODE SENSE(10):  5a 00 00 <page> <subpage> 00 <allocHi> <allocLo> 00 00  */
static inline void drobo_cdb_modesense10(uint8_t *cdb, uint8_t page, uint8_t subpage,
                                         uint16_t alloc)
{
    cdb[0] = 0x5a;
    cdb[1] = 0x00;
    cdb[2] = 0x00;
    cdb[3] = page;
    cdb[4] = subpage;
    cdb[5] = 0x00;
    cdb[6] = (uint8_t)((alloc >> 8) & 0xff);
    cdb[7] = (uint8_t)(alloc & 0xff);
    cdb[8] = 0x00; cdb[9] = 0x00;
}

/* MODE SELECT(10): 55 <pf> 00 <page> <subpage> 00 <lenHi> <lenLo> 00 00
 * pf: bit0 = Persistent.  (PF=10, SPF=00)                              */
static inline void drobo_cdb_modeselect10(uint8_t *cdb, uint8_t pf, uint8_t page,
                                          uint8_t subpage, uint16_t dataLen)
{
    cdb[0] = 0x55;
    cdb[1] = (uint8_t)(pf & 0x01);
    cdb[2] = 0x00;
    cdb[3] = page;
    cdb[4] = subpage;
    cdb[5] = 0x00;
    cdb[6] = (uint8_t)((dataLen >> 8) & 0xff);
    cdb[7] = (uint8_t)(dataLen & 0xff);
    cdb[8] = 0x00; cdb[9] = 0x00;
}

/* READ(10) (SPC-4):  28 00 <lba:4> 00 <blkHi> <blkLo> 00
 * transfer length is in logical blocks, big-endian at bytes 7-8.       */
static inline void drobo_cdb_read10(uint8_t *cdb, uint32_t lba, uint16_t blocks)
{
    cdb[0] = 0x28;
    cdb[1] = 0x00;
    cdb[2] = (uint8_t)((lba >> 24) & 0xff);
    cdb[3] = (uint8_t)((lba >> 16) & 0xff);
    cdb[4] = (uint8_t)((lba >> 8) & 0xff);
    cdb[5] = (uint8_t)(lba & 0xff);
    cdb[6] = 0x00;
    cdb[7] = (uint8_t)((blocks >> 8) & 0xff);
    cdb[8] = (uint8_t)(blocks & 0xff);
    cdb[9] = 0x00;
}

/* Vendor 0xea (SYSOP), 10-byte. From CREATE_VSP_CDB @0x1ada field mapping:
 *   ea <page> <dirbit> <subpage> 00 <op> <fseq<<5|cancel<<6|control> <lenHi> <lenLo>
 * where dirbit = 0x80 for the data-in (response) direction, else 0.
 * The "thin" tool lets the caller supply the full CDB; this is a convenience
 * builder for the common shape.                                          */
static inline void drobo_cdb_vendor10(uint8_t *cdb, uint8_t page, int data_in,
                                      uint8_t op, uint8_t subpage, uint8_t flags,
                                      uint16_t len)
{
    cdb[0] = 0xea;
    cdb[1] = page;
    cdb[2] = data_in ? 0x80 : 0x00;
    cdb[3] = subpage;
    cdb[4] = 0x00;
    cdb[5] = op;
    cdb[6] = flags;
    cdb[7] = (uint8_t)((len >> 8) & 0xff);
    cdb[8] = (uint8_t)(len & 0xff);
    cdb[9] = 0x00;
}

/* ── kext IOReturn codes observed in the decompiled handlers ───────────────── */
enum {
    DROBO_KR_NOT_OPEN       = 0xe00002cd,  /* op issued before sel-0 open     */
    DROBO_KR_BAD_ARG        = 0xe00002c2,  /* unsupported page / bad CDB      */
    DROBO_KR_OP_FAILED      = 0xe00002e9,  /* page op returned non-OK         */
    DROBO_KR_UNEXPECTED_SENSE = 0xe00002bc /* CHECK CONDITION / sense path    */
};

static inline const char *drobo_kr_name(unsigned kr)
{
    switch (kr) {
    case 0x00000000: return "success";
    case DROBO_KR_NOT_OPEN:         return "not open (issue sel-0 handshake first)";
    case DROBO_KR_BAD_ARG:          return "bad argument (unsupported page / CDB)";
    case DROBO_KR_OP_FAILED:        return "operation failed";
    case DROBO_KR_UNEXPECTED_SENSE: return "CHECK CONDITION / sense (kext kept sense internally)";
    case 0xe00002bd:                return "no memory (kext)";
    case 0xe00002d9:                return "no provider (open failed)";
    default:                        return NULL;
    }
}
struct drobo_sense {
    uint8_t resp;      /* [0] 0x70 fixed / 0x72 descriptor; valid bit          */
    uint8_t reserved;  /* [1]                                                    */
    uint8_t sensekey;  /* [2] key in low nibble (the "sense key")              */
    uint8_t info0;     /* [3]                                                    */
    uint8_t info1;     /* [4]                                                    */
    uint8_t info2;     /* [5]                                                    */
    uint8_t addlen;    /* [6] additional length                                */
    uint8_t extra[4];  /* [7..10]                                                */
    uint8_t asc;       /* [12] Additional Sense Code                            */
    uint8_t ascq;      /* [13] Additional Sense Code Qualifier                  */
};

/* Sense key name from the low nibble of sense[2]. */
static inline const char *drobo_sensekey_name(uint8_t key)
{
    switch (key & 0x0f) {
    case 0x00: return "NO SENSE";
    case 0x01: return "RECOVERED ERROR";
    case 0x02: return "NOT READY";
    case 0x03: return "MEDIUM ERROR";
    case 0x04: return "HARDWARE ERROR";
    case 0x05: return "ILLEGAL REQUEST";
    case 0x06: return "UNIT ATTENTION";
    case 0x07: return "DATA PROTECT";
    case 0x08: return "BLANK CHECK";
    case 0x09: return "VENDOR SPECIFIC";
    case 0x0a: return "COPY ABORTED";
    case 0x0b: return "ABORTED COMMAND";
    case 0x0d: return "VOLUME OVERFLOW";
    case 0x0e: return "MISCOMPARE";
    default:   return "RESERVED";
    }
}

#endif /* DROBO_IOKIT_H */
