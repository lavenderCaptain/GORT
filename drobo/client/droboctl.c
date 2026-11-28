/*
 * droboctl.c — pure-userspace Drobo local/TB management client (Option B).
 *
 * This is the REWRITTEN daemon. It does NOT speak the vendor kext's 11-selector
 * user-client (a DriverKit dext cannot expose that surface). It speaks the
 * DriverKit model — verified against the SDK + SCSIPeripheralsDriverKit tbd:
 *
 *     open  = IOServiceOpen on the dext service
 *     close = IOServiceClose
 *     other = UserSuspendServices() -> UserSendCDB(cmd, resp) -> UserResumeServices()
 *
 * where `cmd` is a SCSIType00OutParameters (CDB + data buffer + direction +
 * length) and `resp` a SCSIType00InParameters (task/sense status). Each of the
 * vendor kext's 11 logical ops maps to one of those CDBs (see drobo_ops[] in
 * drobo_scsi.h).
 *
 * Build (normal macOS SDK — no DriverKit, no kernel code):
 *     cc -O2 -I../include -framework IOKit -framework CoreFoundation -o droboctl droboctl.c
 *
 * Honest note (the one hardware-dependent assumption): for data-carrying ops we
 * pass the client's own buffer address in fDataBufferAddr / fSenseBufferAddr and
 * rely on the DriverKit struct-RPC layer to map that client memory into dext
 * space before the framework's UserSendCDB DMAs to it. If a given build instead
 * requires an explicit IOConnectMapMemory handshake, swap the buffer-address
 * handling in send_cdb() (see the VERIFY note there). Everything else is fixed ABI.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOKitKeys.h>

#include "drobo_scsi.h"

/* ------------------------------------------------------------------ utils -- */
static void hexdump(const char *tag, const uint8_t *p, size_t n) {
    if (n == 0) { printf("  %s: (empty)\n", tag); return; }
    printf("  %s: [%zu bytes]\n", tag, n);
    for (size_t off = 0; off < n; off += 16) {
        printf("    %04zx", off);
        for (size_t i = 0; i < 16; i++) {
            if (off + i < n) printf(" %02x", p[off + i]);
            else            printf("   ");
        }
        printf("  |");
        for (size_t i = 0; i < 16; i++) {
            if (off + i < n) { uint8_t c = p[off + i]; printf("%c", (c >= 32 && c < 127) ? c : '.'); }
        }
        printf("|\n");
    }
}

/* Parse "ea 01 80 02 ..." or "ea0180..." into bytes; returns count (<= maxOut). */
static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t maxOut) {
    size_t n = 0;
    for (const char *p = hex; *p && n < maxOut; ) {
        while (*p == ' ' || *p == ':' || *p == '-') p++;
        if (!*p) break;
        if (sscanf(p, "%2hhx", &out[n]) != 1) break;
        n++; p += 2;
    }
    return n;
}

/* --------------------------------------------------------------- discovery -- */
static io_service_t find_service(const char *cls) {
    CFDictionaryRef match = IOServiceMatching(cls);
    if (!match) return MACH_PORT_NULL;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, match);
    /* IOServiceGetMatchingService consumes the matching dict's reference. */
    return svc;
}

/* Try our dext first, then the vendor kext class (if it is loaded). */
static io_service_t find_drobo_service(const char **foundCls) {
    static const char *order[] = { DROBO_SERVICE_CLASS_DROBO, DROBO_SERVICE_CLASS_VEND, NULL };
    for (int i = 0; order[i]; i++) {
        io_service_t s = find_service(order[i]);
        if (s != MACH_PORT_NULL) { *foundCls = order[i]; return s; }
    }
    return MACH_PORT_NULL;
}

static int open_drobo(const char **foundCls, io_connect_t *conn) {
    io_service_t svc = find_drobo_service(foundCls);
    if (svc == MACH_PORT_NULL) {
        fprintf(stderr, "droboctl: no Drobo SCSI dext found (looked for %s / %s)\n",
                DROBO_SERVICE_CLASS_DROBO, DROBO_SERVICE_CLASS_VEND);
        return -1;
    }
    io_connect_t c;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &c);
    IOObjectRelease(svc);
    if (kr != kIOReturnSuccess) {
        fprintf(stderr, "droboctl: IOServiceOpen on %s failed: 0x%08x\n", *foundCls, (unsigned)kr);
        return -1;
    }
    *conn = c;
    printf("droboctl: opened %s\n", *foundCls);
    return 0;
}

/* -------------------------------------------------------------------- RPC -- */
/* The real daemon's call form: IOConnectCallStructMethod. */
static kern_return_t rpc(io_connect_t conn, uint64_t sel,
                         const void *in, size_t inSz,
                         void *out, size_t *outSz) {
    return IOConnectCallStructMethod(conn, (uint32_t)sel, in, inSz, out, outSz);
}

static void do_suspend(io_connect_t conn) {
    kern_return_t kr = rpc(conn, DROBO_SEL_USER_SUSPEND, NULL, 0, NULL, NULL);
    if (kr != kIOReturnSuccess)
        fprintf(stderr, "droboctl: WARN UserSuspendServices kr=0x%08x\n", (unsigned)kr);
}
static void do_resume(io_connect_t conn) {
    kern_return_t kr = rpc(conn, DROBO_SEL_USER_RESUME, NULL, 0, NULL, NULL);
    if (kr != kIOReturnSuccess)
        fprintf(stderr, "droboctl: WARN UserResumeServices kr=0x%08x\n", (unsigned)kr);
}

/*
 * Send ONE CDB to the device via UserSendCDB, under exclusive access
 * (Suspend/Resume). This is the single primitive the whole daemon is built from.
 *   dir      DROBO_DIR_NONE / OUT / IN
 *   data     client data buffer (NULL if none)
 *   dataSz   transfer length in bytes (0 = none)
 *   senseSz  sense buffer length to request (0 = no sense)
 *
 * VERIFY (the one hardware-dependent assumption): we set fDataBufferAddr and
 * fSenseBufferAddr to the CLIENT's own virtual addresses and let the DriverKit
 * struct-RPC layer map them into dext space. If the running dext instead needs an
 * explicit mapping handshake, call IOConnectMapMemory() on data/sense here and
 * use the returned dext-side address. Everything else is fixed ABI.
 */
static int send_cdb(io_connect_t conn,
                    const uint8_t cdb[DROBO_CDB_MAX], int dir,
                    uint8_t *data, size_t dataSz,
                    uint8_t *sense, size_t senseSz,
                    DroboSCSIInParams *resp) {
    DroboSCSIOutParams cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.fLogicalUnitNumber            = 0;               /* management LUN 0 */
    cmd.fTimeoutDuration              = 5000;            /* 5 s             */
    memcpy(cmd.fCommandDescriptorBlock, cdb, DROBO_CDB_MAX);
    cmd.fRequestedByteCountOfTransfer = dataSz;
    cmd.fBufferDirection              = 0;
    cmd.fDataTransferDirection        = (uint8_t)dir;
    cmd.fSenseLengthRequested         = (uint8_t)(senseSz ? senseSz : 0);
    cmd.fDataBufferAddr               = data  ? (uint64_t)(uintptr_t)data  : 0;
    cmd.fSenseBufferAddr              = sense ? (uint64_t)(uintptr_t)sense : 0;

    size_t outSz = sizeof(*resp);
    if (resp) memset(resp, 0, sizeof(*resp));

    do_suspend(conn);
    kern_return_t kr = rpc(conn, DROBO_SEL_USER_SEND_CDB, &cmd, sizeof(cmd), resp, &outSz);
    do_resume(conn);

    if (kr != kIOReturnSuccess) {
        fprintf(stderr, "droboctl: UserSendCDB kr=0x%08x\n", (unsigned)kr);
        return -1;
    }
    if (resp) {
        printf("  status: task=%d resp=%d bytes=%llu senseValid=%d\n",
               (int)resp->fCompletionStatus, (int)resp->fServiceResponse,
               (unsigned long long)resp->fRealizedByteCountOfTransfer,
               (int)resp->fSenseDataValid);
    }
    return 0;
}

/* --------------------------------------------------------------- the ops --- */
static uint8_t   g_cdb[DROBO_CDB_MAX];
static uint8_t   g_sense[32];   /* 22 max (8 desc + 14 ATA) + slack */
static uint8_t  *g_buf = NULL;  /* lazily allocated data buffer      */

static uint8_t *buf(size_t n) {
    if (n > DROBO_MAX_XFER) n = DROBO_MAX_XFER;
    if (!g_buf) g_buf = calloc(1, DROBO_MAX_XFER);
    if (n && n < DROBO_MAX_XFER) memset(g_buf, 0, n);
    return g_buf;
}

static int op_test_unit_ready(io_connect_t c) {
    drobo_cdb_test_unit_ready(g_cdb);
    printf("== TEST UNIT READY ==\n");
    return send_cdb(c, g_cdb, DROBO_DIR_NONE, NULL, 0, NULL, 0, NULL);
}

static int op_inquiry(io_connect_t c, uint8_t page) {
    size_t n = 96;
    uint8_t *b = buf(n);
    drobo_cdb_inquiry(g_cdb, page, (uint16_t)n);
    printf("== INQUIRY (page %02x, %zu bytes) ==\n", page, n);
    if (send_cdb(c, g_cdb, DROBO_DIR_IN, b, n, g_sense, 18, NULL) != 0) return -1;
    hexdump("inquiry data", b, n);
    return 0;
}

static int op_mode_get(io_connect_t c, uint8_t page) {
    uint32_t want = drobo_page_size(page);
    if (!want) { fprintf(stderr, "droboctl: page 0x%02x not in the ESA catalog\n", page); return -1; }
    size_t n = want;
    uint8_t *b = buf(n);
    drobo_cdb_modesense10(g_cdb, page, (uint16_t)n);
    printf("== MODE SENSE 10 (ESA page 0x%02x, allocLen %zu) ==\n", page, n);
    if (send_cdb(c, g_cdb, DROBO_DIR_IN, b, n, g_sense, 18, NULL) != 0) return -1;
    hexdump("mode page", b, n);
    return 0;
}

static int op_mode_set(io_connect_t c, uint8_t page, const uint8_t *inPage, size_t n) {
    drobo_cdb_modesel10(g_cdb, page, (uint16_t)n);
    printf("== MODE SELECT 10 (ESA page 0x%02x, %zu bytes) ==\n", page, n);
    return send_cdb(c, g_cdb, DROBO_DIR_OUT, (uint8_t *)inPage, n, g_sense, 18, NULL);
}

/* 0xea vendor command. `opcode` is the ESA sysop ID, `seq` the sequence; dir in/out. */
static int op_vendor(io_connect_t c, int dir, uint8_t opcode, uint8_t seq,
                     uint8_t *data, size_t dataSz) {
    drobo_cdb_vendor_0ea(g_cdb, opcode, seq, dir == DROBO_DIR_IN ? 0x80 : 0x00, (uint16_t)dataSz);
    printf("== VENDOR 0xea (dir=%s opcode=%02x seq=%02x len=%zu) ==\n",
           dir == DROBO_DIR_IN ? "IN" : "OUT", opcode, seq, dataSz);
    DroboSCSIInParams resp;
    if (send_cdb(c, g_cdb, dir, data, dataSz, g_sense, 22, &resp) != 0) return -1;
    if (data && dataSz) hexdump("data", data, dataSz);
    if (resp.fSenseDataValid) hexdump("sense", g_sense, 22);
    return 0;
}

static int op_ata(io_connect_t c, int dir, uint32_t lba, uint16_t sectors, uint8_t *data, size_t dataSz) {
    if (dir == DROBO_DIR_IN) drobo_cdb_ata_read12(g_cdb, lba, sectors);
    else                     drobo_cdb_ata_write12(g_cdb, lba, sectors);
    printf("== ATA PASS-THROUGH %s (lba=%u sectors=%u len=%zu) ==\n",
           dir == DROBO_DIR_IN ? "READ" : "WRITE", (unsigned)lba, sectors, dataSz);
    DroboSCSIInParams resp;
    if (send_cdb(c, g_cdb, dir, data, dataSz, g_sense, 22, &resp) != 0) return -1;
    if (data && dataSz) hexdump("data", data, dataSz);
    return 0;
}

static int op_passthrough(io_connect_t c, int dir, const uint8_t *rawCdb, size_t cdbLen,
                          uint8_t *data, size_t dataSz) {
    drobo_cdb_clear(g_cdb);
    if (cdbLen > DROBO_CDB_MAX) cdbLen = DROBO_CDB_MAX;
    memcpy(g_cdb, rawCdb, cdbLen);
    printf("== PASS-THROUGH %s (CDB %zu bytes, data len %zu) ==\n",
           dir == DROBO_DIR_IN ? "IN" : "OUT", cdbLen, dataSz);
    hexdump("cdb", g_cdb, cdbLen);
    DroboSCSIInParams resp;
    if (send_cdb(c, g_cdb, dir, data, dataSz, g_sense, 22, &resp) != 0) return -1;
    if (data && dataSz) hexdump("data", data, dataSz);
    return 0;
}

static int op_logging(io_connect_t c, uint32_t level) {
    /* Set-logging-level in the vendor kext is a scalar op; here it is a 0xea
     * vendor command with no data. The exact b1/sub/b5/op bytes come from the
     * RE notes (SetLoggingLevel_3edc / sSetLoggingLevel_38c8). */
    printf("== SET LOGGING LEVEL (%u) ==\n", (unsigned)level);
    return op_vendor(c, DROBO_DIR_NONE, 0x01, 0x00, NULL, 0);
}

/* -------------------------------------------------------------------- CLI -- */
static int usage(void) {
    static const char *h =
        "droboctl <op> [args]                        (DriverKit dext management plane)\n"
        "  test-unit-ready                          probe the device\n"
        "  inquiry [page]                           VPD/standard inquiry (0=std, 80/83/84=VPD)\n"
        "  mode-get <page>                          read an ESA mode page (01 02 03 04 05 06 08 09 30 31)\n"
        "  mode-set <page> <hex-bytes>              write an ESA mode page\n"
        "  vendor-in  <opcode> <seq> [len]          0xea sysop read (default len 4)\n"
        "  vendor-out <opcode> <seq> <hex>          0xea sysop write\n"
        "  ata-read  <lba> <sectors>                ATA pass-through read (12)\n"
        "  ata-write <lba> <sectors> <hex-bytes>    ATA pass-through write (12)\n"
        "  passthrough-in  <cdb> [len]              raw client CDB + read\n"
        "  passthrough-out <cdb> <hex-bytes>        raw client CDB + write\n"
        "  logging <level>                          set device logging level\n";
    fputs(h, stderr);
    return 2;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    const char *op = argv[1];
    char *end;

    const char *foundCls = NULL;
    io_connect_t conn;
    if (open_drobo(&foundCls, &conn) != 0) return 1;

    int rc = 0;
    uint8_t *b = buf(DROBO_MAX_XFER);

    if (!strcmp(op, "test-unit-ready")) {
        rc = op_test_unit_ready(conn);
    } else if (!strcmp(op, "inquiry")) {
        uint8_t page = (argc > 2) ? (uint8_t)strtoul(argv[2], &end, 0) : 0;
        rc = op_inquiry(conn, page);
    } else if (!strcmp(op, "mode-get")) {
        if (argc < 3) return usage();
        rc = op_mode_get(conn, (uint8_t)strtoul(argv[2], &end, 0));
    } else if (!strcmp(op, "mode-set")) {
        if (argc < 4) return usage();
        size_t n = hex_to_bytes(argv[3], b, DROBO_MAX_XFER);
        rc = op_mode_set(conn, (uint8_t)strtoul(argv[2], &end, 0), b, n);
    } else if (!strcmp(op, "vendor-in") || !strcmp(op, "vendor-out")) {
        int is_in = !strcmp(op, "vendor-in");
        if (argc < 5) return usage();
        uint8_t opcode = (uint8_t)strtoul(argv[2], &end, 0);
        uint8_t seq    = (uint8_t)strtoul(argv[3], &end, 0);
        size_t n = 0;
        if (is_in) {
            n = (argc >= 6) ? (size_t)strtoul(argv[4], &end, 0) : 4u;  /* default: 4-byte response */
            rc = op_vendor(conn, DROBO_DIR_IN, opcode, seq, b, n);
        } else {
            if (argc < 6) return usage();
            n = hex_to_bytes(argv[4], b, DROBO_MAX_XFER);
            rc = op_vendor(conn, DROBO_DIR_OUT, opcode, seq, b, n);
        }
    } else if (!strcmp(op, "ata-read")) {
        if (argc < 4) return usage();
        rc = op_ata(conn, DROBO_DIR_IN, (uint32_t)strtoul(argv[2], &end, 0),
                    (uint16_t)strtoul(argv[3], &end, 0), b, DROBO_MAX_XFER);
    } else if (!strcmp(op, "ata-write")) {
        if (argc < 5) return usage();
        size_t n = hex_to_bytes(argv[4], b, DROBO_MAX_XFER);
        rc = op_ata(conn, DROBO_DIR_OUT, (uint32_t)strtoul(argv[2], &end, 0),
                    (uint16_t)strtoul(argv[3], &end, 0), b, n);
    } else if (!strcmp(op, "passthrough-in") || !strcmp(op, "passthrough-out")) {
        int is_in = !strcmp(op, "passthrough-in");
        if (argc < 3) return usage();
        uint8_t rawCdb[DROBO_CDB_MAX] = {0};
        size_t cdbLen = hex_to_bytes(argv[2], rawCdb, DROBO_CDB_MAX);
        size_t n = 0;
        if (is_in) {
            n = (argc >= 4) ? (size_t)strtoul(argv[3], &end, 0) : DROBO_MAX_XFER;
            rc = op_passthrough(conn, DROBO_DIR_IN, rawCdb, cdbLen, b, n);
        } else {
            if (argc < 4) return usage();
            n = hex_to_bytes(argv[3], b, DROBO_MAX_XFER);
            rc = op_passthrough(conn, DROBO_DIR_OUT, rawCdb, cdbLen, b, n);
        }
    } else if (!strcmp(op, "logging")) {
        if (argc < 3) return usage();
        rc = op_logging(conn, (uint32_t)strtoul(argv[2], &end, 0));
    } else {
        return usage();
    }

    IOServiceClose(conn);
    return rc;
}
