/*
 * gort_disk_ctl.c — thin SCSI-CDB tool for a B810i visible as /dev/diskN.
 *
 * Pivot deliverable: a known-good initiator / kernel SCSI path is used to reach
 * the B810i (local TB-attached unit, or an iSCSI-mapped LUN); this tool only
 * issues the B810i-specific CDBs — the "B810i utility package" management plane:
 *
 *   - TEST UNIT READY
 *   - INQUIRY (standard + VPD)
 *   - MODE SENSE(10) / MODE SELECT(10)  0x5a/0x55 08/01 3a <sub-page>   (ESA pages)
 *   - Vendor 0xea SYSOP                  ea 10 <dir> <op> <seq> 00 21 <len> 00
 *   - raw CDB (hex) with optional data-in / data-out
 *
 * CDB encodings and the ESA page catalog come from ../include/gort_scsi.h,
 * which is byte-exact against the vendor kext (TrustedDataSCSIDriver) RE.
 *
 * Transport: macOS DKIOCSCSICOMMAND (legacy <disk.h> struct, declared locally
 * because modern SDKs dropped disk.h). Requires root to open /dev/rdiskN.
 *
 * Usage:
 *   gort_disk_ctl -d /dev/rdisk13 tur
 *   gort_disk_ctl -d /dev/rdisk13 inquiry [vpd_page] [len]        (def: 0x00, 96)
 *   gort_disk_ctl -d /dev/rdisk13 modesense <subpage> [alloc]     (def alloc = page+0x10)
 *   gort_disk_ctl -d /dev/rdisk13 modesel   <subpage> <hexpayload>
 *   gort_disk_ctl -d /dev/rdisk13 sysop     <opcode> [hexpayload] [seq]
 *   gort_disk_ctl -d /dev/rdisk13 raw       <cdbhex> [inlen] [outhex]
 *   gort_disk_ctl -d /dev/rdisk13 pages                            (list ESA catalog)
 *   gort_disk_ctl -d /dev/rdisk13 getall                           (MODE SENSE every page)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/ioccom.h>

#include "../include/gort_scsi.h"

/* ---- legacy macOS SCSI passthrough (from pre-2020 <disk.h>) ------------- */
struct ioscicmd {
    uint8_t   cdb[16];
    uint8_t * dataout;
    uint8_t * datain;
    uint32_t  dataoutlen;
    uint32_t  datainlen;
    uint8_t * sense;
    uint32_t  senselen;
    uint32_t  timeout;      /* seconds */
};
#define DKIOCSCSICOMMAND _IOR('d', 141, struct ioscicmd)

/* ---- helpers ------------------------------------------------------------ */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* "5a083a06" or "5a 08 3a 06" -> bytes; returns count or -1 */
static int hex2bin(const char *s, uint8_t *out, int cap) {
    int n = 0;
    while (*s) {
        while (*s == ' ' || *s == ':' || *s == ',') s++;
        if (!*s) break;
        int hi = hexval(*s++);
        if (hi < 0) return -1;
        if (!*s) return -1;
        int lo = hexval(*s++);
        if (lo < 0) return -1;
        if (n >= cap) return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}
static void hexdump(const char *label, const uint8_t *p, int n) {
    if (n <= 0) { printf("%-8s (none)\n", label); return; }
    printf("%-8s %d bytes:\n", label, n);
    for (int i = 0; i < n; i += 16) {
        printf("  %04x  ", i);
        for (int j = 0; j < 16 && i + j < n; j++)
            printf("%02x%c", p[i+j], (j == 7 ? ' ' : ' '));
        printf("\n");
    }
}

static uint8_t g_sense[32];

static int send_cdb(int fd, const uint8_t cdb[16],
                    uint8_t *out, uint32_t outlen,
                    uint8_t *in, uint32_t inlen,
                    uint32_t *sensed_out, uint32_t timeout_s,
                    int *io_rc) {
    memset(g_sense, 0, sizeof g_sense);
    struct ioscicmd cmd;
    memset(&cmd, 0, sizeof cmd);
    memcpy(cmd.cdb, cdb, 16);
    cmd.dataout = out;
    cmd.datain = in;
    cmd.dataoutlen = outlen;
    cmd.datainlen = inlen;
    cmd.sense = g_sense;
    cmd.senselen = (uint32_t)sizeof g_sense;
    cmd.timeout = timeout_s;
    int rc = ioctl(fd, DKIOCSCSICOMMAND, &cmd);
    if (io_rc) *io_rc = rc;
    if (sensed_out) *sensed_out = sizeof g_sense;
    return rc;
}

static void show_result(int io_rc, const uint8_t *in, uint32_t inlen) {
    printf("ioctl   : rc=%d errno=%d (%s)\n", io_rc, errno, strerror(errno));
    /* SCSI sense key lives at offset 2 (byte 0 = valid bit + code) */
    if (g_sense[0] || inlen) printf("sense   : ");
    if (g_sense[0]) {
        for (int i = 0; i < 16; i++) printf("%02x ", g_sense[i]);
        printf(" (key=%02x asc=%02x ascq=%02x)\n",
               g_sense[2], g_sense[12], g_sense[13]);
    } else {
        printf("(no sense)\n");
    }
    if (in && inlen) hexdump("data-in", in, inlen);
}

/* ---- verbs --------------------------------------------------------------- */
static int v_tur(int fd) {
    uint8_t cdb[16]; gort_cdb_test_unit_ready(cdb);
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, NULL, 0, NULL, 0, &ss, 30, NULL);
    printf("CDB     : 00 00 00 00 00 00\n");
    show_result(rc, NULL, 0);
    return (rc == 0) ? 0 : 1;
}

static int v_inquiry(int fd, uint8_t page, uint16_t len) {
    uint8_t cdb[16]; gort_cdb_inquiry(cdb, page, len);
    uint8_t in[1024];
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, NULL, 0, in, len, &ss, 30, NULL);
    char c[16]; for (int i = 0; i < 6 && i < 16; i++) c[i] = cdb[i];
    printf("CDB     : %02x %02x %02x %02x %02x %02x\n", cdb[0],cdb[1],cdb[2],cdb[3],cdb[4],cdb[5]);
    show_result(rc, in, len);
    if (rc == 0 && len > 4) {
        printf("vendor  : %3.3s  product: %-16.16s  rev: %4.4s\n",
               in + 8, in + 16, in + 32);
    }
    return (rc == 0) ? 0 : 1;
}

static int v_modesense(int fd, uint8_t subpage, uint32_t alloc) {
    uint32_t sz = gort_page_size(subpage);
    if (alloc == 0) alloc = (sz ? sz : 0x200) + 0x10;   /* + MODE SENSE(10) header */
    uint8_t cdb[16]; gort_cdb_modesense10(cdb, subpage, (uint16_t)alloc);
    uint8_t in[4096];
    if (alloc > sizeof in) return fprintf(stderr, "alloc too big\n"), 2;
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, NULL, 0, in, alloc, &ss, 60, NULL);
    printf("CDB     : 5a 08 3a %02x ... alloc=%u (page size %s%u)\n",
           subpage, alloc, sz ? "" : "?", sz);
    show_result(rc, in, alloc);
    return (rc == 0) ? 0 : 1;
}

static int v_modesel(int fd, uint8_t subpage, const char *hexpayload) {
    uint8_t out[4096];
    int outlen = hex2bin(hexpayload, out, sizeof out);
    if (outlen < 0) return fprintf(stderr, "bad hex payload\n"), 2;
    uint8_t cdb[16]; gort_cdb_modesel10(cdb, subpage, (uint16_t)outlen);
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, out, outlen, NULL, 0, &ss, 60, NULL);
    printf("CDB     : 55 01 3a %02x ... len=%u\n", subpage, outlen);
    hexdump("data-out", out, outlen);
    show_result(rc, NULL, 0);
    return (rc == 0) ? 0 : 1;
}

static int v_sysop(int fd, uint8_t opcode, const char *hexpayload, uint8_t seq) {
    uint8_t out[4096];
    int outlen = 0;
    if (hexpayload && *hexpayload) {
        outlen = hex2bin(hexpayload, out, sizeof out);
        if (outlen < 0) return fprintf(stderr, "bad hex payload\n"), 2;
    }
    uint8_t cdb[16]; gort_cdb_vendor_0ea(cdb, opcode, seq, 0, (uint16_t)outlen);
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, out, outlen, NULL, 0, &ss, 60, NULL);
    printf("CDB     : ea 10 00 %02x %02x 00 21 %02x %02x 00\n", opcode, seq, (outlen>>8)&0xff, outlen&0xff);
    if (outlen) hexdump("data-out", out, outlen);
    show_result(rc, NULL, 0);
    return (rc == 0) ? 0 : 1;
}

static int v_raw(int fd, const char *cdbhex, const char *inhex_len, const char *outhex) {
    uint8_t cdb[16];
    int cdbn = hex2bin(cdbhex, cdb, sizeof cdb);
    if (cdbn <= 0 || cdbn > 16) return fprintf(stderr, "bad CDB hex\n"), 2;
    uint32_t inlen = inhex_len ? (uint32_t)strtoul(inhex_len, NULL, 0) : 0;
    uint8_t in[4096], out[4096];
    int outlen = 0;
    if (outhex && *outhex) {
        outlen = hex2bin(outhex, out, sizeof out);
        if (outlen < 0) return fprintf(stderr, "bad out hex\n"), 2;
    }
    if (inlen > sizeof in) return fprintf(stderr, "inlen too big\n"), 2;
    int rc; uint32_t ss;
    rc = send_cdb(fd, cdb, out, outlen, in, inlen, &ss, 60, NULL);
    printf("CDB     : ");
    for (int i = 0; i < 16; i++) printf("%02x ", cdb[i]);
    printf("\n");
    if (outlen) hexdump("data-out", out, outlen);
    show_result(rc, in, inlen);
    return (rc == 0) ? 0 : 1;
}

static void v_pages(void) {
    static const struct { uint32_t p; const char *n; } tbl[] = {
        {GORT_PAGE_CONFIG_INFO,     "CONFIG_INFO (slots, max LUNs)"},
        {GORT_PAGE_CAPACITY_INFO,   "CAPACITY_INFO (free + used)"},
        {GORT_PAGE_SLOT_INFO,       "SLOT_INFO (per-slot array)"},
        {GORT_PAGE_LUN_INFO,        "LUN_INFO (per-LUN array)"},
        {GORT_PAGE_SYSTEM_SETTINGS, "SYSTEM_SETTINGS (time, GMT)"},
        {GORT_PAGE_PROTO_VERSION,   "PROTO_VERSION (major, minor)"},
        {GORT_PAGE_FW_INFO,         "FW_INFO (build number)"},
        {GORT_PAGE_STATUS_INFO,     "STATUS_INFO (status, relayouts)"},
        {GORT_PAGE_OPTIONS_INFO,    "OPTIONS_INFO (yellow threshold)"},
        {GORT_PAGE_OPTIONS2_INFO,   "OPTIONS2_INFO (8x u64 features)"},
    };
    printf("ESA mode-page catalog (selector 0x3a):\n");
    for (size_t i = 0; i < sizeof tbl / sizeof *tbl; i++)
        printf("  0x%02x  size=0x%03x  %s\n", tbl[i].p, gort_page_size(tbl[i].p), tbl[i].n);
    printf("  (0x07 is NOT implemented by the kext: 0xe00002c2)\n");
}

static int v_getall(int fd) {
    static const uint32_t pages[] = {0x01,0x02,0x03,0x04,0x05,0x06,0x08,0x09,0x30,0x31};
    int fails = 0;
    for (size_t i = 0; i < sizeof pages / sizeof *pages; i++) {
        printf("\n==== page 0x%02x ====\n", pages[i]);
        if (v_modesense(fd, (uint8_t)pages[i], 0) != 0) fails++;
    }
    return fails ? 1 : 0;
}

/* ---- main ---------------------------------------------------------------- */
static void usage(void) {
    fprintf(stderr,
        "usage: gort_disk_ctl -d /dev/rdiskN <verb> [args]\n"
        "  tur | inquiry [vpd] [len] | modesense <sub> [alloc] | modesel <sub> <hex>\n"
        "  sysop <op> [hex] [seq] | raw <cdbhex> [inlen] [outhex] | pages | getall\n");
    exit(2);
}

int main(int argc, char **argv) {
    /* argv: gort_disk_ctl -d DEV VERB A1 A2 ... */
    if (argc < 4 || strcmp(argv[1], "-d") != 0) usage();
    const char *dev = argv[2];
    const char *verb = argv[3];
    int fd = open(dev, O_RDWR);
    int ro = 0;
    if (fd < 0 && errno == EBUSY) {
        /* macOS refuses O_RDWR on a whole-disk raw node while a volume on that
         * disk is mounted; read-only still allows data-in CDBs through the
         * kernel SCSI path. */
        fd = open(dev, O_RDONLY);
        ro = 1;
    }
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", dev, strerror(errno));
        if (errno == EBUSY)
            fprintf(stderr,
                "  disk is busy. Find its mounts and unmount them first:\n"
                "    mount | grep disk<NN>\n"
                "    sudo diskutil unmountDisk disk<NN>\n");
        else if (errno == EPERM || errno == EACCES)
            fprintf(stderr, "  try sudo\n");
        return 3;
    }
    if (ro)
        fprintf(stderr,
            "note: opened read-only (disk has mounted volume); MODE SELECT / SYSOP\n"
            "      data-out may be refused — unmount the volume first if needed.\n");

    int rc = 1;
    if (!strcmp(verb, "tur"))           rc = v_tur(fd);
    else if (!strcmp(verb, "inquiry")) {
        uint8_t page = argc > 4 ? (uint8_t)strtoul(argv[4], NULL, 16) : 0;
        uint16_t len  = argc > 5 ? (uint16_t)strtoul(argv[5], NULL, 0) : 96;
        rc = v_inquiry(fd, page, len);
    }
    else if (!strcmp(verb, "modesense")) {
        if (argc < 5) usage();
        uint8_t sub = (uint8_t)strtoul(argv[4], NULL, 16);
        uint32_t alloc = argc > 5 ? strtoul(argv[5], NULL, 16) : 0;
        rc = v_modesense(fd, sub, alloc);
    }
    else if (!strcmp(verb, "modesel")) {
        if (argc < 6) usage();
        rc = v_modesel(fd, (uint8_t)strtoul(argv[4], NULL, 16), argv[5]);
    }
    else if (!strcmp(verb, "sysop")) {
        if (argc < 5) usage();
        uint8_t op = (uint8_t)strtoul(argv[4], NULL, 16);
        const char *payload = argc > 5 ? argv[5] : NULL;
        uint8_t seq = (argc > 6 && payload) ? (uint8_t)strtoul(argv[6], NULL, 16) :
                      (argc > 5 ? (uint8_t)strtoul(argv[5], NULL, 16) : 0);
        /* NOTE: ambiguous arg handling — prefer explicit: sysop <op> [seq] [payload]
         * For now treat argv[5] as seq when payload absent. */
        if (payload) rc = v_sysop(fd, op, payload, seq);
        else         rc = v_sysop(fd, op, NULL, seq);
    }
    else if (!strcmp(verb, "raw")) {
        if (argc < 5) usage();
        rc = v_raw(fd, argv[4],
                   argc > 5 ? argv[5] : NULL,
                   argc > 6 ? argv[6] : NULL);
    }
    else if (!strcmp(verb, "pages")) v_pages();
    else if (!strcmp(verb, "getall")) rc = v_getall(fd);
    else usage();

    close(fd);
    return rc;
}
