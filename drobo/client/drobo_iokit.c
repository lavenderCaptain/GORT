/*
 * drobo_iokit.c — thin, known-working CDB tool for a Drobo B810i over the
 * vendor legacy-kext user client (TrustedDataSCSIDriver.kext / DroboTBT.kext).
 *
 * This is the "thin CDB tool" deliverable: it talks the 11-selector IOUserClient
 * directly (no /dev/rdiskN, no block I/O, no ATTO/iSCSI path) and issues raw
 * 6-/10-byte CDBs over the real local Thunderbolt/SAS link. The wire contract is
 * byte-exact against the vendor kext — see ../include/drobo_iokit.h for the full
 * derivation (kernel decompilation + DDService64d reference + in-tree probe.c).
 *
 * Core mechanism (proven against the live box by DDService64d ::execute):
 *
 *   open   : IOServiceMatching(class) → IOServiceOpen → sel 0 handshake
 *   CDB    : IOConnectCallStructMethod(conn, 6|7, inStruct[32], 0x20, out, cnt)
 *             sel 6 = pass-through data-OUT (MODE SELECT, 0xea-out)
 *             sel 7 = pass-through data-IN  (INQUIRY, MODE SENSE, READ, 0xea-in)
 *             out[0] = bytesReturned (u32); on CHECK CONDITION the kext fetches
 *                       auto-sense internally (sense key = sense[2])
 *   close  : IOServiceClose
 *
 * Commands (CDB[0] must be in the kext allow-list {0x12,0x28,0x2a,0x55,0x5a,0xea}):
 *
 *   drobo_iokit list                     enumerate Drobo user-client services
 *   drobo_iokit open  [class]            open + sel-0 handshake, print conn
 *   drobo_iokit close                    close the connection
 *   drobo_iokit inquiry [page] [len]     INQUIRY 0x12 (default page 0x00, len 96)
 *   drobo_iokit modesense <page> [sub] [len]   MODE SENSE(10) 0x5a (default sub 0)
 *   drobo_iokit modeselect <page> <sub> <hex-data> [pf]   MODE SELECT(10) 0x55
 *   drobo_iokit read10 <lba> [blocks] [len] READ(10) 0x28
 *   drobo_iokit vsp <hex-cdb10> [--in|--out] [--data hex]  vendor 0xea
 *   drobo_iokit raw <hex-cdb> [--in|--out] [--data hex] [--alloc N]
 *   drobo_iokit getesa <page>            (experimental) ESA mode page, sel 2
 *
 * Global flags:
 *   -v            verbose: dump the exact inStruct/outStruct bytes
 *   -c <class>    override the IOKit class name (default: the B810i media class)
 *   --hex         hexdump every data buffer returned
 *
 * Build (macOS, root not required to build; opening the service is):
 *   cc -O2 -std=c11 -framework IOKit -framework CoreFoundation \
 *      -o drobo_iokit drobo_iokit.c
 *
 * Notes:
 *   - Requires the vendor kext loaded (a Drobo B810i attached) — otherwise the
 *     class match fails and we exit with a clear message.
 *   - Opening the user client may require root on some setups; run with sudo if
 *     IOServiceOpen returns kIOReturnNotPrivileged (0xe00002c1).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include <mach/mach.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#include "../include/drobo_iokit.h"

/* ── global connection state ──────────────────────────────────────────────── */
static io_connect_t  g_conn = 0;
static io_service_t  g_svc  = 0;
static bool          g_verbose = false;
static bool          g_always_hex = false;
static const char   *g_class = DROBO_USERCLIENT_CLASS;

/* ── small utilities ──────────────────────────────────────────────────────── */
static void hexdump(const char *tag, const uint8_t *p, size_t n) {
    if (n == 0) { printf("  %s: (empty)\n", tag); return; }
    printf("  %s: [%zu bytes]\n", tag, n);
    for (size_t off = 0; off < n; off += 16) {
        printf("    %04zx", off);
        for (int i = 0; i < 16; i++)
            printf((off + i < n) ? " %02x" : "   ", (off + i < n) ? p[off+i] : 0);
        printf("  |");
        for (int i = 0; i < 16; i++) {
            if (off + i < n) { uint8_t c = p[off+i]; putchar((c >= 32 && c < 127) ? c : '.'); }
        }
        printf("|\n");
    }
}

/* Parse hex into bytes. Accepts "aabbcc", "aa bb cc", "aa,bb,cc".
 * Tokens of odd length are left-padded: "abc" -> {0a, bc}.               */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *s, uint8_t *out, size_t max) {
    size_t n = 0;
    const char *p = s;
    while (*p && n < max) {
        while (*p == ' ' || *p == ',' || *p == ':') p++;
        if (!*p) break;
        const char *q = p;
        while (hexval(*q) >= 0) q++;
        size_t len = (size_t)(q - p);
        if (len == 0) break;
        if (len & 1) {                                   /* odd: high nibble first */
            if (n >= max) break;
            out[n++] = (uint8_t)(hexval(p[0]) << 4);
            p++; len--;
        }
        for (; len >= 2 && n < max; p += 2, len -= 2)
            out[n++] = (uint8_t)(hexval(p[0]) * 16 + hexval(p[1]));
    }
    return n;
}

static uint32_t parse_u32(const char *s) {
    char *end;
    return (uint32_t)strtoul(s, &end, 0);
}

/* ── connection management ────────────────────────────────────────────────── */
static int find_and_open(const char *cls) {
    CFDictionaryRef m = IOServiceMatching(cls);
    if (!m) { fprintf(stderr, "IOServiceMatching(\"%s\") failed\n", cls); return 1; }
    g_svc = IOServiceGetMatchingService(kIOMainPortDefault, m);
    /* NOTE: do NOT CFRelease(m) here. On this OS the dict returned by
     * IOServiceMatching for a kext class is not standard-releasable —
     * CFRelease() crashes in objc_release (verified empirically; the
     * known-good probe.c deliberately leaks it). One-shot CLI: leak is fine. */
    if (g_svc == MACH_PORT_NULL) {
        fprintf(stderr, "no service found for class '%s' (is a Drobo attached + kext loaded?)\n", cls);
        return 1;
    }
    kern_return_t kr = IOServiceOpen(g_svc, mach_task_self(), 0, &g_conn);
    if (kr != kIOReturnSuccess) {
        fprintf(stderr, "IOServiceOpen failed: kr=0x%08x%s\n", (unsigned)kr,
                (kr == kIOReturnNotPrivileged) ? "  (try: sudo ...)" : "");
        IOObjectRelease(g_svc); g_svc = 0;
        return 1;
    }
    if (g_verbose) printf("IOServiceOpen OK: conn=0x%08x\n", (unsigned)g_conn);

    /* sel 0 handshake — required before any CDB op (driver returns "not open"
     * otherwise). Verified shape (DDService64d ::reopen, probe.c). */
    kern_return_t kr0 = IOConnectCallScalarMethod(g_conn, DROBO_SEL_OPEN,
                                                  NULL, 0, NULL, NULL);
    if (kr0 != kIOReturnSuccess) {
        fprintf(stderr, "sel0 (sOpen) handshake failed: kr=0x%08x — continuing, CDBs may fail\n",
                (unsigned)kr0);
    } else if (g_verbose) {
        printf("sel0 (sOpen) handshake OK\n");
    }
    return 0;
}

static int ensure_open(void) {
    if (g_conn != 0) return 0;
    return find_and_open(g_class);
}

static void close_client(void) {
    if (g_conn != 0) {
        IOServiceClose(g_conn);
        if (g_verbose) printf("IOServiceClose(conn=0x%08x)\n", (unsigned)g_conn);
        g_conn = 0;
    }
    if (g_svc != 0) { IOObjectRelease(g_svc); g_svc = 0; }
}

static int cmd_list(void) {
    CFDictionaryRef m = IOServiceMatching(g_class);
    if (!m) { fprintf(stderr, "IOServiceMatching failed\n"); return 1; }
    io_iterator_t it = MACH_PORT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != kIOReturnSuccess ||
        it == MACH_PORT_NULL) return 2;
    /* (m is intentionally leaked — see find_and_open note) */
    int count = 0;
    for (;;) {
        io_service_t s = IOIteratorNext(it);
        if (s == MACH_PORT_NULL) break;
        char name[128] = "?";
        (void)IORegistryEntryGetName(s, name);
        uint64_t eid = 0;
        IORegistryEntryGetRegistryEntryID(s, &eid);
        printf("  entry 0x%016llx  %s\n", (unsigned long long)eid, name);
        IOObjectRelease(s);
        count++;
    }
    IOObjectRelease(it);
    if (count == 0) printf("  (none — attach a Drobo and ensure the kext is loaded)\n");
    return count ? 0 : 2;
}

/* ── the core pass-through CDB path (sel 6 / sel 7) ───────────────────────── */
static int issue_cdb(const uint8_t *cdb, size_t cdbLen, bool data_in,
                     const uint8_t *outData, size_t outDataLen,
                     uint8_t *resp, size_t respLen, size_t *respRet)
{
    if (ensure_open()) return 1;
    if (cdbLen < 1 || cdbLen > 16) { fprintf(stderr, "cdbLen %zu out of range [1,16]\n", cdbLen); return 1; }
    if (!drobo_cdb_permitted(cdb[0])) {
        fprintf(stderr, "refuse: CDB[0]=0x%02x not in kext allow-list {0x12,0x28,0x2a,0x55,0x5a,0xea}\n",
                cdb[0]);
        fprintf(stderr, "        (the kernel would reject it with kIOReturnBadArgument)\n");
        return 1;
    }

    /* pick the data buffer: data-IN → the response buffer we hand the kext;
     * data-OUT → the request data. The kext REQUIRES a non-NULL buffer with a
     * length in (0, 0x8000] even if a command has little/no data.           */
    uint8_t  *buf;
    uint32_t  bufLen;
    if (data_in) {
        buf = resp;
        bufLen = (uint32_t)respLen;
        if (bufLen == 0 || bufLen > 0x8000) {
            fprintf(stderr, "data-in buffer %zu out of range (1..0x8000)\n", respLen); return 1;
        }
    } else {
        if (outData && outDataLen > 0) { buf = (uint8_t*)outData; bufLen = (uint32_t)outDataLen; }
        else { buf = (uint8_t*)calloc(1, 1); bufLen = 1; }   /* minimal valid buffer */
        if (bufLen == 0 || bufLen > 0x8000) {
            fprintf(stderr, "data-out buffer %u out of range (1..0x8000)\n", (unsigned)bufLen); return 1;
        }
    }

    /* build the 32-byte in-struct exactly as DDService64d does */
    ESAVendorSpecificCDBStruct in;
    memset(&in, 0, sizeof in);
    in.inPageNum      = 0;
    in.inSubPageCode  = 0;
    memcpy(in.cdb, cdb, cdbLen);
    in.cdbLen         = (uint8_t)cdbLen;
    in.dataBufferLen  = bufLen;
    in.dataBuffer     = (uint64_t)(uintptr_t)buf;

    if (g_verbose) {
        printf("[inStruct 0x20] ");
        for (int i = 0; i < (int)sizeof in; i++) printf("%02x", ((uint8_t*)&in)[i]);
        printf("\n        cdb=");
        for (size_t i = 0; i < cdbLen; i++) printf("%02x ", cdb[i]);
        printf("len=%u dir=%s buflen=%u buf=%p\n",
               in.cdbLen, data_in ? "IN" : "OUT", bufLen, (void*)buf);
    }

    uint32_t bytesReturned = 0;
    size_t   outSize = 4;
    uint32_t sel = data_in ? DROBO_SEL_PT_IN : DROBO_SEL_PT_OUT;
    kern_return_t kr;
    if (data_in)
        kr = IOConnectCallStructMethod(g_conn, sel, &in, sizeof in, &bytesReturned, &outSize);
    else
        kr = IOConnectCallStructMethod(g_conn, sel, &in, sizeof in, NULL, NULL);

    if (g_verbose)
        printf("[result] kr=0x%08x bytesReturned=%u\n", (unsigned)kr, (unsigned)bytesReturned);

    if (kr != kIOReturnSuccess) {
        const char *nm = drobo_kr_name((unsigned)kr);
        if (nm)
            printf("FAIL sel=%u kr=0x%08x — %s\n", (unsigned)sel, (unsigned)kr, nm);
        else
            printf("FAIL sel=%u kr=0x%08x\n", (unsigned)sel, (unsigned)kr);
        if ((unsigned)kr == DROBO_KR_UNEXPECTED_SENSE)
            printf("      -> CHECK CONDITION: the kext fetched auto-sense internally\n"
                   "         (sense key = sense[2]) but this selector does not\n"
                   "         surface it to user space — expected behavior per kext.\n");
        return 1;
    }

    printf("OK   sel=%u  bytesReturned=%u\n", (unsigned)sel, (unsigned)bytesReturned);
    if (data_in) {
        size_t n = bytesReturned;
        if (n > respLen) n = respLen;
        if (n > 0) hexdump("data-in", resp, n);
        if (respRet) *respRet = n;
    }
    return 0;
}

/* ── command wrappers ─────────────────────────────────────────────────────── */
static int cmd_inquiry(uint8_t page, size_t alloc, int form10) {
    uint8_t cdb[16]; memset(cdb, 0, sizeof cdb);
    uint8_t b1 = page;
    if (b1 & 0x80) b1 = (uint8_t)(0x80 | (b1 & 0x7f));   /* explicit EVPDV */
    if (form10) drobo_cdb_inquiry10(cdb, b1, (uint16_t)alloc);
    else        drobo_cdb_inquiry(cdb, b1, (uint16_t)alloc);
    size_t len = form10 ? 10 : 6;
    uint8_t resp[1024];
    printf("-- INQUIRY%s (page byte1 0x%02x, alloc %zu) --\n",
           form10 ? "(10)" : "", b1, alloc);
    return issue_cdb(cdb, len, true /*data-in*/, NULL, 0, resp, sizeof resp, NULL);
}

static int cmd_modesense(uint8_t page, uint8_t sub, size_t alloc) {
    uint8_t cdb[16]; memset(cdb, 0, sizeof cdb);
    drobo_cdb_modesense10(cdb, page, sub, (uint16_t)alloc);
    uint8_t resp[4096];
    printf("-- MODE SENSE(10) page 0x%02x sub 0x%02x (alloc %zu) --\n", page, sub, alloc);
    return issue_cdb(cdb, 10, true, NULL, 0, resp, sizeof resp, NULL);
}

static int cmd_modeselect(uint8_t page, uint8_t sub, int pf,
                          const uint8_t *data, size_t dlen) {
    uint8_t cdb[16]; memset(cdb, 0, sizeof cdb);
    drobo_cdb_modeselect10(cdb, (uint8_t)pf, page, sub, (uint16_t)dlen);
    printf("-- MODE SELECT(10) page 0x%02x sub 0x%02x pf=%d (%zu bytes out) --\n",
           page, sub, pf, dlen);
    return issue_cdb(cdb, 10, false /*data-out*/, data, dlen, NULL, 0, NULL);
}

static int cmd_read10(uint32_t lba, uint16_t blocks, size_t bufsize) {
    uint8_t cdb[16]; memset(cdb, 0, sizeof cdb);
    drobo_cdb_read10(cdb, lba, blocks);
    uint8_t resp[8192];
    size_t cap = bufsize < sizeof resp ? bufsize : sizeof resp;
    printf("-- READ(10) lba 0x%x (%u blocks) --\n", (unsigned)lba, blocks);
    return issue_cdb(cdb, 10, true, NULL, 0, resp, cap, NULL);
}

static int cmd_raw(const uint8_t *cdb, size_t len, bool data_in,
                   const uint8_t *data, size_t dlen) {
    if (len == 0) { fprintf(stderr, "empty CDB\n"); return 1; }
    printf("-- RAW CDB dir=%s (%zu bytes) %s --\n",
           data_in ? "IN" : "OUT", len, (data_in ? "" : "with data out"));
    if (data_in) {
        uint8_t resp[8192];
        return issue_cdb(cdb, len, true, NULL, 0, resp, sizeof resp, NULL);
    }
    return issue_cdb(cdb, len, false, data, dlen, NULL, 0, NULL);
}

/* Experimental: ESA mode page via sel 2 (sGetESAModePage). This path is the
 * in-tree probe.c shape; it is less certain than the pass-through path because
 * the handler reads page from an in-struct and subpage from a scalar. We issue
 * both the in-scalar (pageNum, 0) and a 4-byte in-struct {pageNum,0,0,0} so the
 * handler finds pageNum where it looks. */
static int cmd_getesa(uint32_t page) {
    if (ensure_open()) return 1;
    uint8_t  buf[0x600]; memset(buf, 0, sizeof buf);
    size_t   outStructCnt = sizeof buf;
    uint64_t inScalars[2] = { page, 0 };           /* pageNum, pageSize(advisory) */
    uint64_t outScalar = 0;                        /* bytesReturned */
    uint32_t outCnt = 1;
    uint32_t inStruct[4] = { page, 0, 0, 0 };      /* page in-struct (handler reads [0]) */

    kern_return_t kr = IOConnectCallMethod(g_conn, DROBO_SEL_GET_ESA,
        (const uint64_t *)inScalars, 2,      /* 2 in-scalars                  */
        (const void *)inStruct, sizeof inStruct, /* in-struct {page,...}      */
        (uint64_t *)&outScalar, &outCnt,      /* 1 out-scalar: bytesReturned  */
        buf, &outStructCnt);                   /* out-struct: page data       */

    printf("-- GET ESA MODE PAGE 0x%02x (sel 2) --\n", (unsigned)(page & 0xff));
    if (kr != kIOReturnSuccess) {
        printf("FAIL sel=2 kr=0x%08x\n", (unsigned)kr);
        return 1;
    }
    size_t n = outScalar; if (n > outStructCnt) n = outStructCnt;
    if (n > sizeof buf) n = sizeof buf;
    printf("OK   bytesReturned=%zu\n", n);
    hexdump("page", buf, n);
    return 0;
}

/* ── usage ────────────────────────────────────────────────────────────────── */
static void usage(const char *p) {
    printf(
"Drobo B810i thin CDB tool (IOKit user client, 11-selector path)\n"
"Usage:\n"
"  %s list                     enumerate Drobo user-client services\n"
"  %s open  [class]            open the user client + sel-0 handshake\n"
"  %s close                    close the connection\n"
"  %s inquiry [page] [len]     INQUIRY 0x12          (def page 0x00, len 96)\n"
"  %s modesense <page> [sub] [len]   MODE SENSE(10) 0x5a (def sub 0, len 512)\n"
"  %s modeselect <page> <sub> <hex-data> [pf]   MODE SELECT(10) 0x55\n"
"  %s read10 <lba> [blocks] [len]   READ(10) 0x28     (def blocks 1, len 512)\n"
"  %s vsp <hex-cdb10> [--in|--out] [--data hex]   vendor 0xea\n"
"  %s raw <hex-cdb> [--in|--out] [--data hex]     any permitted CDB\n"
"  %s getesa <page>            (experimental) ESA mode page, sel 2\n"
"\n"
"Flags: -v verbose bytes, -c <class> override IOKit class, --hex force hexdump\n"
"Permitted CDB[0] (kext allow-list): 0x12 0x28 0x2a 0x55 0x5a 0xea\n",
    p,p,p,p,p,p,p,p,p,p);
}

/* ── main ─────────────────────────────────────────────────────────────────── */
int main(int argc, char **argv) {
    int i = 1;
    const char *data = NULL;
    size_t dataLen = 0; uint8_t dataBuf[8192];
    bool data_in = true;
    bool have_data = false;
    int pf = 1;
    uint8_t cdb[16]; size_t cdbLen = 0;

    /* global flags (position-independent, scanned first) */
    for (; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) { g_verbose = true; }
        else if (!strcmp(argv[i], "--hex")) { g_always_hex = true; }
        else if (!strcmp(argv[i], "-c") && i+1 < argc) { g_class = argv[++i]; }
        else break;
    }

    if (i >= argc) { usage(argv[0]); return (argc > 1) ? 1 : 0; }
    const char *cmd = argv[i++];

    if (!strcmp(cmd, "usage") || !strcmp(cmd, "-h") || !strcmp(cmd, "--help")) { usage(argv[0]); return 0; }

    if (!strcmp(cmd, "list")) {
        int r = cmd_list();
        return r;
    }
    if (!strcmp(cmd, "open")) {
        if (i < argc && argv[i][0] != '-') g_class = argv[i++];
        int r = find_and_open(g_class);
        printf("open: %s (conn=0x%08x)\n", r ? "FAILED" : "OK", (unsigned)g_conn);
        /* keep the process alive only if explicitly asked; otherwise close so
         * the CLI one-shot model works. */
        return r;
    }
    if (!strcmp(cmd, "close")) { close_client(); printf("closed\n"); return 0; }

    /* commands that parse a CDB inline */
    if (!strcmp(cmd, "inquiry")) {
        uint8_t page = (i < argc) ? (uint8_t)parse_u32(argv[i++]) : 0x00;
        size_t len   = (i < argc) ? parse_u32(argv[i++]) : 96;
        int r = cmd_inquiry(page, len, 0);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "inquiry10")) {
        uint8_t page = (i < argc) ? (uint8_t)parse_u32(argv[i++]) : 0x00;
        size_t len   = (i < argc) ? parse_u32(argv[i++]) : 96;
        int r = cmd_inquiry(page, len, 1);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "modesense")) {
        if (i >= argc) { fprintf(stderr, "modesense needs <page>\n"); usage(argv[0]); return 1; }
        uint8_t page = (uint8_t)parse_u32(argv[i++]);
        uint8_t sub  = (i < argc) ? (uint8_t)parse_u32(argv[i++]) : 0;
        size_t len   = (i < argc) ? parse_u32(argv[i++]) : 512;
        int r = cmd_modesense(page, sub, len);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "modeselect")) {
        if (i+2 >= argc) { fprintf(stderr, "modeselect needs <page> <sub> <hex-data>\n"); usage(argv[0]); return 1; }
        uint8_t page = (uint8_t)parse_u32(argv[i++]);
        uint8_t sub  = (uint8_t)parse_u32(argv[i++]);
        size_t dl = parse_hex(argv[i++], dataBuf, sizeof dataBuf);
        if (dl == 0) { fprintf(stderr, "empty data\n"); return 1; }
        if (i < argc) pf = (int)parse_u32(argv[i++]);
        int r = cmd_modeselect(page, sub, pf, dataBuf, dl);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "read10")) {
        if (i >= argc) { fprintf(stderr, "read10 needs <lba>\n"); usage(argv[0]); return 1; }
        uint32_t lba = parse_u32(argv[i++]);
        uint16_t blocks = (i < argc) ? (uint16_t)parse_u32(argv[i++]) : 1;
        size_t len   = (i < argc) ? parse_u32(argv[i++]) : (size_t)blocks * 512;
        int r = cmd_read10(lba, blocks, len);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "vsp")) {
        if (i >= argc) { fprintf(stderr, "vsp needs <hex-cdb10>\n"); usage(argv[0]); return 1; }
        cdbLen = parse_hex(argv[i++], cdb, sizeof cdb);
        for (; i < argc; i++) {
            if (!strcmp(argv[i], "--in")) data_in = true;
            else if (!strcmp(argv[i], "--out")) data_in = false;
            else if (!strcmp(argv[i], "--data") && i+1 < argc) { have_data = true; data = argv[++i]; }
        }
        if (have_data) dataLen = parse_hex(data, dataBuf, sizeof dataBuf);
        uint8_t resp[8192];
        int r;
        if (data_in) r = issue_cdb(cdb, cdbLen, true, NULL, 0, resp, sizeof resp, NULL);
        else         r = issue_cdb(cdb, cdbLen, false, dataBuf, dataLen, NULL, 0, NULL);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "raw")) {
        if (i >= argc) { fprintf(stderr, "raw needs <hex-cdb>\n"); usage(argv[0]); return 1; }
        cdbLen = parse_hex(argv[i++], cdb, sizeof cdb);
        for (; i < argc; i++) {
            if (!strcmp(argv[i], "--in")) data_in = true;
            else if (!strcmp(argv[i], "--out")) data_in = false;
            else if (!strcmp(argv[i], "--data") && i+1 < argc) { have_data = true; data = argv[++i]; }
        }
        if (have_data) dataLen = parse_hex(data, dataBuf, sizeof dataBuf);
        int r = cmd_raw(cdb, cdbLen, data_in, dataBuf, dataLen);
        close_client();
        return r;
    }
    if (!strcmp(cmd, "getesa")) {
        if (i >= argc) { fprintf(stderr, "getesa needs <page>\n"); usage(argv[0]); return 1; }
        uint32_t page = parse_u32(argv[i++]);
        int r = cmd_getesa(page);
        close_client();
        return r;
    }

    fprintf(stderr, "unknown command '%s'\n", cmd);
    usage(argv[0]);
    return 1;
}
