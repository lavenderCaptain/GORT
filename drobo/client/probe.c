/*
 * probe.c — READ-ONLY proof that the live Drobo B810i (iSCSI LUN) is manageable
 * through the vendor kext's legacy IOUserClient (Option A).
 *
 * It opens the vendor kext user-client and issues ONLY GetESAModePage (selector 2)
 * for safe, read-only pages (config / capacity / status). It never issues a write,
 * vendor-0xea, or ATA command. If it returns real device data, Option A is proven
 * and we can build the full client on that transport.
 *
 * Selector 2 contract (from analysis/local_scsi_protocol_ref.md §2,§3,§4,
 * verified against the decompiled handler sGetESAModePage @ 0x380c):
 *   IN  scalars (2):   pageNum (u32), pageSize (u32)
 *   OUT struct (1):    _ESAModePageStruct  (0x51c bytes)
 *   OUT scalar (1):    bytesReturned (u32)
 *
 * Build:
 *   cc -O2 -framework IOKit -framework CoreFoundation -o probe probe.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#define MODEPAGE_SIZE 0x51c

static void hexdump(const char *tag, const uint8_t *p, size_t n) {
    if (n == 0) { printf("  %s: (empty)\n", tag); return; }
    printf("  %s: [%zu bytes]\n", tag, n);
    for (size_t off = 0; off < n; off += 16) {
        printf("    %04zx", off);
        for (int i = 0; i < 16; i++) printf((off + i < n) ? " %02x" : "   ", (off + i < n) ? p[off+i] : 0);
        printf("  |");
        for (int i = 0; i < 16; i++) {
            if (off + i < n) { uint8_t c = p[off+i]; putchar((c >= 32 && c < 127) ? c : '.'); }
        }
        printf("|\n");
    }
}

/* Call selector 2 (GetESAModePage) — read-only. */
static void get_modepage(io_connect_t conn, uint32_t pageNum) {
    uint32_t in[2]   = { pageNum, 0 };   /* pageSize is advisory; the driver picks the real per-page size */
    uint32_t outScalar = 0;              /* bytesReturned */
    uint32_t outCnt    = 1;
    uint8_t  buf[MODEPAGE_SIZE];
    memset(buf, 0, sizeof buf);
    size_t outStructCnt = sizeof buf;

    kern_return_t kr = IOConnectCallMethod(conn, 2,
        (const uint64_t *)in, 2,      /* 2 in scalars: pageNum, pageSize        */
        NULL, 0,                       /* no in-struct                           */
        (uint64_t *)&outScalar, &outCnt,  /* 1 out scalar: bytesReturned        */
        buf, &outStructCnt);            /* 1 out struct: mode page buffer         */

    if (kr != kIOReturnSuccess) {
        printf("  sel2 page=0x%02x: IOConnectCallMethod kr=0x%08x\n", pageNum, (unsigned)kr);
        return;
    }
    printf("  sel2 page=0x%02x: kr=OK bytesReturned=%u\n", pageNum, (unsigned)outScalar);
    size_t n = outScalar ? outScalar : (outStructCnt < MODEPAGE_SIZE ? outStructCnt : 0);
    if (n > MODEPAGE_SIZE) n = MODEPAGE_SIZE;
    hexdump("mode page", buf, n);
}

int main(void) {
    const char *cls = "com_TrustedData_driver_VendorSpecificType00";
    CFDictionaryRef m = IOServiceMatching(cls);
    if (!m) { fprintf(stderr, "IOServiceMatching failed\n"); return 1; }
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, m);
    if (svc == MACH_PORT_NULL) { fprintf(stderr, "no Drobo service found for %s\n", cls); return 1; }

    io_connect_t conn;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != kIOReturnSuccess) { fprintf(stderr, "IOServiceOpen failed: 0x%08x\n", (unsigned)kr); return 1; }
    printf("opened vendor kext user-client (%s)\n", cls);

    /* Driver-level open handshake (kext selector 0, sOpen) — required before any
     * get/set/vendor/ATA op or the driver returns 0xe00002cd "not open". */
    uint32_t outCnt0 = 0;
    kern_return_t kr0 = IOConnectCallMethod(conn, 0, NULL, 0, NULL, 0,
                                            NULL, &outCnt0, NULL, NULL);
    printf("sel0 (sOpen): kr=0x%08x\n", (unsigned)kr0);

    /* Safe read-only mode pages: 0x01 config, 0x02 capacity, 0x09 status. */
    const uint32_t pages[] = { 0x01, 0x02, 0x09 };
    for (size_t i = 0; i < sizeof pages / sizeof *pages; i++)
        get_modepage(conn, pages[i]);

    IOServiceClose(conn);
    printf("done\n");
    return 0;
}
