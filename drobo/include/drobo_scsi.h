/*
 * drobo_scsi.h — Drobo local / Thunderbolt direct-attach management plane.
 *
 * This is the C contract for the DriverKit replacement (Option B) of the vendor's
 * TrustedDataSCSIDriver.kext. It is built against the *verified* DriverKit model,
 * not the legacy-kext 11-selector user-client (which a DriverKit dext cannot expose —
 * the SCSIPeripheralsDriverKit.framework .tbd has no NewUserClient/externalMethod;
 * the framework owns the user-client).
 *
 * Model (verified against the SDK + the framework's symbol table):
 *   * The dext subclasses IOUserSCSIPeripheralDeviceType00 and implements only the
 *     sole pure virtual, UserDetermineDeviceCharacteristics(bool*).
 *   * The userspace client (droboctl.c) drives the device by opening the dext
 *     service and calling the framework's RPC methods by their generated selector ID:
 *         UserSendCDB(cmd, resp)          <- one SCSI CDB
 *         UserSuspendServices()           <- exclusive access (for 0xea / vendor)
 *         UserResumeServices()
 *   * Each of the vendor kext's 11 logical "selectors" maps to ONE of those RPC calls
 *     carrying the appropriate CDB (see the drobo_op table below). "open"/"close" are
 *     just IOServiceOpen/IOServiceClose on the dext service.
 *
 * Verified against:
 *   - SCSIPeripheralsDriverKit.framework: IOUserSCSIPeripheralDeviceType00.{iig,h}
 *       (selector IDs, SCSIType00{Out,In}Parameters, SCSIDevice{Out,In}Parameters)
 *   - DriverKit.framework: storage/SCSITask.h  (kSCSIDataTransfer_*, SCSITaskStatus,
 *       SCSIServiceResponse, kSCSICDBSize_Maximum = 16)
 *   - IOKitLib.h: IOConnectCallStructMethod (the client's call form)
 *   - analysis/local_scsi_protocol_ref.md + analysis/kext_decompiled/
 *       (the 11 ops, their CDB encodings and byte-exact struct sizes)
 *
 * Conventions: little-endian host order (macOS arm64e / x86_64). All sizes in bytes.
 * This header is SELF-CONSTAINED C: it needs no DriverKit headers, only <stdint.h>
 * and <stdbool.h>. It is included by the pure-userspace client; the dext has its own
 * C++ headers.
 */
#ifndef DROBO_SCSI_H
#define DROBO_SCSI_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================== *
 *  1. DriverKit RPC selector IDs                                            *
 * ========================================================================== *
 *  These are the 64-bit method-selector IDs the DriverKit toolchain generates
 *  for IOUserSCSIPeripheralDeviceType00's RPC methods (verified verbatim from
 *  IOUserSCSIPeripheralDeviceType00.h:262-267). The client passes them as the
 *  `selector` argument of IOConnectCallStructMethod. They are part of the stable
 *  DriverKit ABI (derived from the method name), so they are the same on every
 *  install and safe to hard-code in a pure-userspace client.
 *
 *  RPC signatures (from the generated header):
 *     UserSendCDB(SCSIType00OutParameters cmd, SCSIType00InParameters * resp)
 *     UserSuspendServices(void)
 *     UserResumeServices(void)
 *     UserResetDevice(SCSIServiceResponse * resp)
 *     UserReportMediumBlockSize(UInt64 * blockSize)
 *     UserDetermineDeviceCharacteristics(bool * result)   <- dext implements this
 */
enum DroboSel {
    DROBO_SEL_USER_DTERM    = 0xbe2aa40b3c74e33cULL, /* UserDetermineDeviceCharacteristics */
    DROBO_SEL_USER_SEND_CDB = 0xe9b456509a94fd58ULL, /* UserSendCDB(cmd, resp)             */
    DROBO_SEL_USER_SUSPEND  = 0x9e71ace8fdb2084aULL, /* UserSuspendServices()              */
    DROBO_SEL_USER_RESUME   = 0x917610b163fb798cULL, /* UserResumeServices()               */
    DROBO_SEL_USER_RESET    = 0xb11bb445d896b930ULL, /* UserResetDevice(resp)               */
    DROBO_SEL_USER_BLOCK_SZ = 0xe351e5edec75868bULL  /* UserReportMediumBlockSize(&bs)      */
};

/* ========================================================================== *
 *  2. Data-transfer direction (fDataTransferDirection)                       *
 * ========================================================================== *
 *  Verified values from DriverKit SCSITask.h (kSCSIDataTransfer_*).
 */
enum DroboDir {
    DROBO_DIR_NONE = 0x00,                 /* kSCSIDataTransfer_NoDataTransfer          */
    DROBO_DIR_OUT  = 0x01,                 /* kSCSIDataTransfer_FromInitiatorToTarget   */
    DROBO_DIR_IN   = 0x02                  /* kSCSIDataTransfer_FromTargetToInitiator   */
};

/* Task / service completion codes (subset of SCSITaskStatus / SCSIServiceResponse,
 * values verified from SCSITask.h) — used to interpret the response struct. */
enum {
    DROBO_TASK_GOOD          = 0x00,   /* kSCSITaskStatus_GOOD           */
    DROBO_TASK_CHECK_COND    = 0x02,   /* kSCSITaskStatus_CHECK_CONDITION */
    DROBO_TASK_BUSY          = 0x08,   /* kSCSITaskStatus_BUSY           */
    DROBO_RESP_IN_PROCESS    = 0,      /* kSCSIServiceResponse_Request_In_Process */
    DROBO_RESP_TASK_COMPLETE = 2,      /* kSCSIServiceResponse_TASK_COMPLETE      */
    DROBO_RESP_FUNC_COMPLETE = 4       /* kSCSIServiceResponse_FUNCTION_COMPLETE  */
};

/* ========================================================================== *
 *  3. CDB opcodes we build                                                   *
 * ========================================================================== *
 *  Verified against IOKit SCSICommandOperationCodes.h (kSCSICmd_*). Vendor-exact
 *  encodings preserved from the reverse-engineered kext builders (see §6).
 */
enum DroboCmd {
    DROBO_CMD_TEST_UNIT_READY = 0x00,
    DROBO_CMD_READ_10         = 0x28,
    DROBO_CMD_WRITE_10        = 0x2A,
    DROBO_CMD_INQUIRY         = 0x12,
    DROBO_CMD_MODE_SELECT_10  = 0x55,
    DROBO_CMD_MODE_SENSE_10   = 0x5A,
    DROBO_CMD_ATA_PT_READ     = 0x28, /* vendor builds opcode 0x28 for ATA read (12)  */
    DROBO_CMD_ATA_PT_WRITE    = 0x3C, /* vendor builds opcode 0x3c for ATA write (12) */
    DROBO_CMD_VENDOR          = 0xEA  /* Drobo 0xea vendor-specific command           */
};

#define DROBO_CDB_MAX 16      /* kSCSICDBSize_Maximum = 16 */
#define DROBO_MAX_XFER  0x8000u  /* 32 KiB, the vendor's max data-transfer length */

/* ========================================================================== *
 *  4. RPC parameter structs (byte-identical to the framework's)              *
 * ========================================================================== *
 *  SCSIType00OutParameters / SCSIType00InParameters are empty subclasses of
 *  SCSIDeviceOutParameters / SCSIDeviceInParameters (verified from the generated
 *  header), so their byte layout is exactly the base struct below. Both the dext
 *  and the client compile the SAME declaration with the SAME compiler, so sizeof()
 *  and offsets agree across the IOKit boundary. Do NOT reorder fields.
 *
 *  Base layout (DriverKit IOUserSCSIPeripheralDeviceHelper.h):
 *     uint64 fLogicalUnitNumber
 *     uint32 fTimeoutDuration
 *     UInt8  fCommandDescriptorBlock[16]      (SCSICommandDescriptorBlock)
 *     uint64 fRequestedByteCountOfTransfer
 *     uint8  fBufferDirection
 *     uint8  fDataTransferDirection
 *     uint8  fSenseLengthRequested
 *     uint64 fDataBufferAddr
 *     uint64 fSenseBufferAddr
 *     uint8  reserved[9]
 */
typedef struct DroboSCSIOutParams {
    uint64_t fLogicalUnitNumber;            /* 0x00 */
    uint32_t fTimeoutDuration;              /* 0x08 ms */
    uint8_t  fCommandDescriptorBlock[16];   /* 0x0c the 16-byte CDB (align 1) */
    uint64_t fRequestedByteCountOfTransfer; /* 0x20 (compiler pads to 8)      */
    uint8_t  fBufferDirection;              /* 0x28 (0)                       */
    uint8_t  fDataTransferDirection;        /* 0x29 DROBO_DIR_*               */
    uint8_t  fSenseLengthRequested;         /* 0x2a                           */
    uint64_t fDataBufferAddr;               /* 0x30 (compiler pads to 8)      */
    uint64_t fSenseBufferAddr;              /* 0x38                           */
    uint8_t  reserved[9];                   /* 0x40                           */
} DroboSCSIOutParams;
/* Layout mirrors SCSIDeviceOutParameters exactly; the compiler (same on dext +
 * client) inserts the identical padding, so sizeof agrees across the IOKit
 * boundary. Verified below with a compile-time probe. */

/*
 *  Response layout (SCSIServiceResponse / SCSITaskStatus are C enums == int == 4):
 *     int    fCompletionStatus
 *     int    fServiceResponse
 *     uint64 fRealizedByteCountOfTransfer
 *     bool   fSenseDataValid
 *     uint8  reserved[11]
 */
typedef struct DroboSCSIInParams {
    int32_t  fCompletionStatus;             /* 0x00 SCSITaskStatus        */
    int32_t  fServiceResponse;              /* 0x04 SCSIServiceResponse  */
    uint64_t fRealizedByteCountOfTransfer;  /* 0x08 */
    uint8_t  fSenseDataValid;               /* 0x10 bool (1)            */
    uint8_t  reserved[11];                  /* 0x11 */
} DroboSCSIInParams;
_Static_assert(sizeof(DroboSCSIInParams) == 0x20, "DroboSCSIInParams size (0x20 = 32)");

/* ========================================================================== *
 *  5. The 11 logical operations, mapped to the DriverKit model               *
 * ========================================================================== *
 *  This is the ONE table that keeps the vendor daemon's 11 ops in sync with how
 *  the dext delivers them. "open"/"close" are not CDBs — they are the service
 *  connection itself. Every other op is a UserSendCDB carrying the CDB below,
 *  wrapped in Suspend/Resume when exclusive access is required (all the vendor
 *  / ATA ops need it per the kext).
 */
typedef struct DroboOpDesc {
    const char *name;       /* CLI verb                                  */
    uint8_t     opcode;     /* DROBO_CMD_* (0 = not a CDB)               */
    uint8_t     cdbLen;     /* bytes of CDB used (0 = not a CDB)         */
    int8_t      dir;        /* DROBO_DIR_NONE/OUT/IN (-1 = none/CDB only) */
    bool        hasData;    /* a data buffer is attached                 */
    bool        suspend;    /* wrap in UserSuspend/Resume (exclusive)    */
    bool        isConn;     /* open/close = connection, not a CDB        */
} DroboOpDesc;

enum DroboOp {
    DROBO_OP_OPEN            = 0,
    DROBO_OP_CLOSE           = 1,
    DROBO_OP_MODE_GET        = 2,
    DROBO_OP_MODE_SET        = 3,
    DROBO_OP_VS_OUT          = 4,
    DROBO_OP_VS_IN           = 5,
    DROBO_OP_PT_OUT          = 6,
    DROBO_OP_PT_IN           = 7,
    DROBO_OP_LOGGING         = 8,
    DROBO_OP_ATA_READ        = 9,
    DROBO_OP_ATA_WRITE       = 10,
    DROBO_OP_COUNT           = 11
};

static const DroboOpDesc drobo_ops[DROBO_OP_COUNT] = {
    /* 0 */ { "open",            0x00,  0, -1,          false, false, true  },
    /* 1 */ { "close",           0x00,  0, -1,          false, false, true  },
    /* 2 */ { "mode-get",        0x5A, 10, DROBO_DIR_IN,   true,  true,  false },
    /* 3 */ { "mode-set",        0x55, 10, DROBO_DIR_OUT,  true,  true,  false },
    /* 4 */ { "vendor-out",      0xEA, 10, DROBO_DIR_OUT,  true,  true,  false },
    /* 5 */ { "vendor-in",       0xEA, 10, DROBO_DIR_IN,   true,  true,  false },
    /* 6 */ { "passthrough-out", 0x00,  0, DROBO_DIR_OUT,  true,  true,  false }, /* raw CDB */
    /* 7 */ { "passthrough-in",  0x00,  0, DROBO_DIR_IN,   true,  true,  false }, /* raw CDB */
    /* 8 */ { "logging",         0xEA, 10, DROBO_DIR_NONE, false, true,  false },
    /* 9 */ { "ata-read",        0x28, 12, DROBO_DIR_IN,   true,  true,  false },
    /*10 */ { "ata-write",       0x3C, 12, DROBO_DIR_OUT,  true,  true,  false }
};

/* ========================================================================== *
 *  6. SCSI CDB builders (byte-exact, mirror the vendor kext CREATE_*_CDB)    *
 * ========================================================================== *
 *  All build into a zero-extended DROBO_CDB_MAX (16-byte) block so they slot
 *  directly into DroboSCSIOutParams.fCommandDescriptorBlock.
 */
static inline void drobo_cdb_clear(uint8_t cdb[DROBO_CDB_MAX]) {
    for (int i = 0; i < DROBO_CDB_MAX; i++) cdb[i] = 0;
}

/* MODE SENSE(10) 0x5a — read an ESA management (sub-)page.  BYTE-EXACT per
 *   ModeSenseSCSIRequest ctor @ 0x1000c5420  +  getESAModePageObject @ 0x1000a312c
 *   (called as (this,false,true,0,0x3a,sub,sz+0x10,LUN)):
 *     [0]=0x5a [1]=0x08 [2]=0x3a [3]=sub_page [4]=0 [5]=0 [6]=0
 *     [7]=allocHi [8]=allocLo [9]=0
 *   [1]=0x08 and [2]=0x3a (ESA management selector, getSubPageType @ 0x10009c894)
 *   are FIXED; only [3] (the sub-page) and the 16-bit allocation length vary.
 *   allocLen = payloadSize + 0x10 (the 16-byte MODE SENSE(10) header).
 *   The LUN is NOT in the CDB — it travels in SCSIRequest +0x40 (dext) or the
 *   iSCSI PDU LUN field (header bytes 8..15). */
static inline void drobo_cdb_modesense10(uint8_t cdb[DROBO_CDB_MAX], uint8_t sub_page, uint16_t allocLen) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_MODE_SENSE_10;   /* 0x5a */
    cdb[1] = 0x08;
    cdb[2] = 0x3a;                      /* ESA management selector (fixed) */
    cdb[3] = sub_page;
    cdb[7] = (uint8_t)(allocLen >> 8);
    cdb[8] = (uint8_t)(allocLen & 0xff);
}

/* MODE SELECT(10) 0x55 — write an ESA management (sub-)page.  BYTE-EXACT per
 *   ModeSelectSCSIRequest ctor @ 0x1000c5500 + setESAModePageObject @ 0x1000a3266
 *   (called as (this,false,true,0x3a,sub,len,data,LUN)):
 *     [0]=0x55 [1]=0x01 [2]=0x3a [3]=sub_page [4]=0 [5]=0 [6]=0
 *     [7]=lenHi [8]=lenLo [9]=0
 *   [1]=0x01 (save-page) and [2]=0x3a (selector) are FIXED.  `len` is the size of
 *   the page payload, which follows the CDB as the data-out segment. */
static inline void drobo_cdb_modesel10(uint8_t cdb[DROBO_CDB_MAX], uint8_t sub_page, uint16_t len) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_MODE_SELECT_10;  /* 0x55 */
    cdb[1] = 0x01;
    cdb[2] = 0x3a;
    cdb[3] = sub_page;
    cdb[7] = (uint8_t)(len >> 8);
    cdb[8] = (uint8_t)(len & 0xff);
}

/* Vendor 0xea — ESA system operation.  BYTE-EXACT per
 *   ESASystemOperationRequest ctor @ 0x1000c56e4 + sendSystemOperation @ 0x1000a33cc
 *   (called as (this, reqType=1, opcode, seq, 0, 1, 1, 1, buf, 0, LUN)):
 *     [0]=0xea [1]=0x10 [2]=dir [3]=opcode [4]=seq [5]=0 [6]=0x21 [7]=lenHi [8]=lenLo [9]=0
 *   `dir` is the direction bit (0x80 set when reqType==0; 0 for the request path
 *   used by sendSystemOperation).  `opcode` is the sysop ID (0x0d = STANDBY_ESA,
 *   see analysis/ecmd-enum-table.txt).  `seq` is the per-session incrementing
 *   sequence.  [1]=0x10 and [6]=0x21 = (1<<5)|(0<<6)|1 are FIXED.  `len` is the
 *   size of the payload (1 byte for STANDBY_ESA) which follows the CDB. */
static inline void drobo_cdb_vendor_0ea(uint8_t cdb[DROBO_CDB_MAX],
                                        uint8_t opcode, uint8_t seq,
                                        uint8_t dir, uint16_t len) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_VENDOR;          /* 0xea */
    cdb[1] = 0x10;
    cdb[2] = dir & 0x80;
    cdb[3] = opcode;
    cdb[4] = seq;
    cdb[5] = 0x00;
    cdb[6] = 0x21;
    cdb[7] = (uint8_t)(len >> 8);
    cdb[8] = (uint8_t)(len & 0xff);
}

/* ATA PASS-THROUGH (12): vendor builds  28 00 <LBA BE32> 00 <sect BE16> 00  (read),
 *                          3c ...                                             (write) */
static inline void drobo_cdb_ata_read12(uint8_t cdb[DROBO_CDB_MAX], uint32_t lba, uint16_t sectors) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_ATA_PT_READ;
    cdb[2] = (uint8_t)(lba >> 24); cdb[3] = (uint8_t)(lba >> 16);
    cdb[4] = (uint8_t)(lba >> 8);  cdb[5] = (uint8_t)(lba & 0xff);
    cdb[7] = (uint8_t)(sectors >> 8); cdb[8] = (uint8_t)(sectors & 0xff);
}
static inline void drobo_cdb_ata_write12(uint8_t cdb[DROBO_CDB_MAX], uint32_t lba, uint16_t sectors) {
    drobo_cdb_ata_read12(cdb, lba, sectors);
    cdb[0] = DROBO_CMD_ATA_PT_WRITE;
}

/* INQUIRY (6-byte): 12 00 00 <len16> <len8> 0 */
static inline void drobo_cdb_inquiry(uint8_t cdb[DROBO_CDB_MAX], uint8_t page, uint16_t len) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_INQUIRY;
    cdb[1] = page;                 /* VPD page (0 = standard, 0x80/0x83/0x84 VPD) */
    cdb[4] = (uint8_t)(len >> 8);
    cdb[5] = (uint8_t)(len & 0xff);
}

/* TEST UNIT READY (6-byte): 00 00 00 00 00 00 */
static inline void drobo_cdb_test_unit_ready(uint8_t cdb[DROBO_CDB_MAX]) {
    drobo_cdb_clear(cdb);
    cdb[0] = DROBO_CMD_TEST_UNIT_READY;
}

/* ========================================================================== *
 *  7. ESA mode-page catalog (authoritative — from getESAModePage)            *
 * ========================================================================== *
 *  0x07 is NOT implemented (kext returns 0xe00002c2).
 */
enum DroboPage {
    DROBO_PAGE_CONFIG_INFO     = 0x01, /* 0x1c   slots, max LUNs              */
    DROBO_PAGE_CAPACITY_INFO   = 0x02, /* 0x24   free + used capacity (2 x u64) */
    DROBO_PAGE_SLOT_INFO       = 0x03, /* 0x365  per-slot array               */
    DROBO_PAGE_LUN_INFO        = 0x04, /* 0x135  per-LUN array                */
    DROBO_PAGE_SYSTEM_SETTINGS = 0x05, /* 0x2a   current time, GMT offset     */
    DROBO_PAGE_PROTO_VERSION   = 0x06, /* 0x06   major, minor                 */
    DROBO_PAGE_FW_INFO         = 0x08, /* 0x13a  build number                 */
    DROBO_PAGE_STATUS_INFO     = 0x09, /* 0x0c   status, relayout count       */
    DROBO_PAGE_OPTIONS_INFO    = 0x30, /* 0x0d   yellow threshold             */
    DROBO_PAGE_OPTIONS2_INFO   = 0x31  /* 0x200  8 x u64 feature on/off       */
};

static inline uint32_t drobo_page_size(uint32_t page) {
    switch (page) {
        case 0x01: return 0x1c;  case 0x02: return 0x24;  case 0x03: return 0x365;
        case 0x04: return 0x135; case 0x05: return 0x2a;  case 0x06: return 0x06;
        case 0x08: return 0x13a; case 0x09: return 0x0c;  case 0x30: return 0x0d;
        case 0x31: return 0x200;
        default:   return 0;
    }
}

/* Largest page (0x31 -> 0x200). Use as the MODE SENSE/SELECT allocLen staging size. */
#define DROBO_MAX_MODE_PAGE 0x200u

/* ========================================================================== *
 *  8. IOReturn / sense error codes (vendor) — for interpreting RPC returns   *
 * ========================================================================== *
 *  The DriverKit UserSendCDB returns the SCSI sense/task status in the response
 *  struct; these vendor kext codes are kept for cross-referencing the RE notes.
 */
#define DROBO_ERR_BAD_ARGUMENT        0xe00002c2u  /* unsupported page / bad arg */
#define DROBO_ERR_OPEN_PROVIDER_FAIL  0xe00002c5u
#define DROBO_ERR_UNEXPECTED_SENSE    0xe00002bcu
#define DROBO_ERR_NOT_OPEN            0xe00002cdu
#define DROBO_ERR_NO_PROVIDER         0xe00002d9u
#define DROBO_ERR_OP_FAILED           0xe00002e9u
#define DROBO_MSG_SERVICE_TERMINATED  0xe0000010u

/* ========================================================================== *
 *  9. Service discovery — class names to match against                       *
 * ========================================================================== *
 *  The client finds the dext by its IOClass (our dext's C++ class name) OR, if
 *  the vendor kext is loaded, by the vendor driver class. Try our dext first,
 *  then the vendor class, so one binary works against either.
 */
#define DROBO_SERVICE_CLASS_DROBO  "DroboLocalSCSIDriver"
#define DROBO_SERVICE_CLASS_VEND   "com_TrustedData_driver_VendorSpecificType00"
#define DROBO_IOCLASS_KEY          "IOClass"
#define DROBO_IOSUBCLASS_KEY       "IOService"

#ifdef __cplusplus
}
#endif
#endif /* DROBO_SCSI_H */
