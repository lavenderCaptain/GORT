/*
 * iscsi_transport.c — native arm64 iSCSI CDB transport for the Drobo B810i.
 *
 * This is the "vendor CDB path" (Path 1). It speaks RFC 7147 iSCSI over plain
 * TCP:3260, does the login negotiation, and then issues SCSI Command PDUs that
 * wrap the byte-exact CDB builders in drobo_scsi.h:
 *
 *     MODE SENSE(10) 0x5a   drobo_cdb_modesense10   5a 08 3a <sub> 00 00 00 <len> 00
 *     MODE SELECT(10) 0x55  drobo_cdb_modesel10     55 01 3a <sub> 00 00 00 <len> 00  [+data]
 *     vendor 0xea          drobo_cdb_vendor_0ea     ea 10 <dir> <op> <seq> 00 21 <len> 00  [+data]
 *     INQUIRY     0x12     drobo_cdb_inquiry        12 <vpd> 00 00 <len> 00
 *
 * The LUN is NOT in the CDB — it travels in the PDU LUN field (header bytes
 * 8..15).  This matches the vendor daemon, which carries the 20-bit LUN in
 * SCSIRequest+0x40 = (session_lun_index << 6)  (getESAModePageObject etc.).
 *
 * TWO MODES
 *   --selftest   Offline: verify the CDB builders and the PDU encoders byte-for-byte
 *                against the decompiled ground truth. No network. ALWAYS safe.
 *   (default)    Live: connect, login, and issue CDBs against the B810i.
 *
 *   Read-only ops (default):  test-unit-ready, report-luns, inquiry, mode-get
 *   Write ops (gated):        mode-set, sysop         <- require  --allow-write
 *
 * GROUNDING (byte-exact)
 *   PDU layouts  : linux include/scsi/iscsi_proto.h
 *                   struct iscsi_scsi_req / iscsi_scsi_rsp / iscsi_login_req /
 *                   iscsi_login_rsp / iscsi_r2t_rsp / iscsi_data / iscsi_data_rsp
 *   CDB bytes    : analysis/decompiled/{getESAModePageObject,setESAModePageObject,
 *                   sendSystemOperation,ModeSenseSCSIRequest,
 *                   ModeSelectSCSIRequest_1000c5500,ESASystemOperationRequest_1000c56e4}.c
 *   reference    : analysis/esacipher.py (MODE SENSE corrected to 5a 08 3a <sub>)
 *
 * Build (normal macOS SDK, no Rosetta):
 *     cc -O2 -Wall -Wextra -I../include -o iscsi_transport iscsi_transport.c
 */

#define _DARWIN_C_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#include <stdarg.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

#include "drobo_scsi.h"   /* byte-exact CDB builders + DROBO_CMD_* opcodes */

/* ========================================================================== *
 *  iSCSI PDU constants (linux include/scsi/iscsi_proto.h)                   *
 * ========================================================================== */
#define ISCSI_HDR_LEN   48

/* opcodes (6-bit, top bits of byte 0) */
#define OP_NOOP_OUT       0x00
#define OP_SCSI_CMD       0x01
#define OP_LOGIN          0x03
#define OP_TEXT           0x04
#define OP_SCSI_DATA_OUT  0x05
#define OP_NOOP_IN        0x20
#define OP_SCSI_CMD_RSP   0x21
#define OP_LOGIN_RSP      0x23
#define OP_TEXT_RSP       0x24
#define OP_SCSI_DATA_IN   0x25
#define OP_R2T            0x31

/* F (Final) bit in the opcode byte: marks the last PDU of a sequence.
 * A Login/SCSI-Cmd PDU is a single PDU, so F must be set (ATTO sends 0x43,
 * not 0x03; a target that sees F=0 waits for more PDUs and can drop the conn). */
#define PDU_FINAL         0x40

/* SCSI command PDU flags (byte 1) */
#define FLAG_CMD_FINAL    0x80
#define FLAG_CMD_READ     0x40
#define FLAG_CMD_WRITE    0x20

/* login PDU flags (byte 1) */
#define LOGIN_TRANSIT     0x80
#define LOGIN_CUR_1       0x04
#define LOGIN_CUR_2       0x08
#define LOGIN_CUR_3       0x0c
#define LOGIN_NEXT_1      0x01
#define LOGIN_NEXT_2      0x02
#define LOGIN_NEXT_3      0x03

/* login status (header byte 36/37) */
#define LOGIN_STATUS_SUCCESS  0x00

/* ========================================================================== *
 *  Defaults (overridable on the command line)                               *
 * ========================================================================== */
#define DEF_PORTAL    "192.168.2.3"
#define DEF_PORT      3260
#define DEF_TARGET    "iqn.2005-06.com.drobo:b810i.dra184801c00172.id0"
#define DEF_INITIATOR "iqn.2026-11.com.drobo.reversing:client01"

/* ========================================================================== *
 *  Big-endian byte helpers                                                  *
 * ========================================================================== */
static void put_u16(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put_u24(uint8_t *p, uint32_t v) { p[0] = (v >> 16) & 0xff; p[1] = (v >> 8) & 0xff; p[2] = v & 0xff; }
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}
static uint16_t get_u16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get_u24(const uint8_t *p) { return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]; }
static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static int g_verbose = 1;
static void vlog(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    va_start(ap, fmt);
    fputs("  ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ========================================================================== *
 *  Session state                                                            *
 * ========================================================================== */
typedef struct {
    int      fd;
    uint32_t itt_next;      /* next Initiator Task Tag (start at 1)          */
    uint32_t cmdsn;         /* our Command Sequence Number (start at 1)      */
    uint32_t exp_statsn;    /* our Expected Statistics Sequence Number (1)   */
    uint32_t datasn;        /* per-command DATA-Out sequence (start at 1)    */
    uint16_t tsih;          /* Target Session ID Handle (from login)         */
    char     target[256];
    char     initiator[256];
    int      max_r2t;       /* MaxRecvDataSegmentLength (negotiated)         */
} sess_t;

/* ========================================================================== *
 *  TCP helpers                                                              *
 * ========================================================================== */
static int connect_portal(const char *host, int port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char pserv[16];
    snprintf(pserv, sizeof pserv, "%d", port);
    if (getaddrinfo(host, pserv, &hints, &res) != 0) {
        fprintf(stderr, "iscsi: getaddrinfo(%s) failed\n", host);
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "iscsi: connect(%s:%d) failed: %s\n", host, port, strerror(errno));
        close(fd); freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    /* Bound reads so a silent target can't hang the client forever. */
    struct timeval tv;
    tv.tv_sec = 15; tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct timeval tvs;
    tvs.tv_sec = 15; tvs.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tvs, sizeof tvs);
    return fd;
}

/* read exactly n bytes (loop on partial reads / EINTR) */
static int read_n(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r == 0) return -1;             /* EOF */
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_n(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, buf + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

/* ========================================================================== *
 *  PDU encoders (byte-exact per iscsi_proto.h)                             *
 * ========================================================================== */

/* iscsi_login_req (48 bytes) */
static void build_login(uint8_t h[ISCSI_HDR_LEN], uint8_t flags, const uint8_t *isid,
                        uint16_t tsih, uint32_t itt, uint32_t cmdsn, uint32_t exp_statsn,
                        uint32_t dlen) {
    memset(h, 0, ISCSI_HDR_LEN);
    h[0] = OP_LOGIN | PDU_FINAL;      /* opcode (F set)  — ATTO sends 0x43     */
    h[1] = flags;                    /* flags         */
    h[2] = 0;                        /* max_version   */
    h[3] = 0;                        /* min_version   */
    h[4] = 0;                        /* hlength (ahs) */
    put_u24(h + 5, dlen);            /* dlength[3]    */
    if (isid) memcpy(h + 8, isid, 6); /* isid[6]      */
    put_u16(h + 14, tsih);           /* tsih          */
    put_u32(h + 16, itt);            /* itt           */
    /* h[20..21] cid, h[22..23] rsvd3 = 0 */
    put_u32(h + 24, cmdsn);          /* cmdsn         */
    put_u32(h + 28, exp_statsn);     /* exp_statsn    */
    /* h[32..47] rsvd5 = 0 */
}

/* iscsi_scsi_req (48 bytes): CDB embedded at bytes 32..47 */
static void build_scsi_cmd(uint8_t h[ISCSI_HDR_LEN], uint8_t flags, const uint8_t *lun,
                           uint32_t itt, uint32_t dlen, uint32_t cmdsn, uint32_t exp_statsn,
                           const uint8_t *cdb, int cdb_len) {
    memset(h, 0, ISCSI_HDR_LEN);
    h[0] = OP_SCSI_CMD | PDU_FINAL;  /* opcode (0x40 I->T bit set — target requires it) */
    h[1] = flags;                    /* flags         */
    h[2] = 0; h[3] = 0;              /* rsvd2         */
    h[4] = 0;                        /* hlength (no AHS for <=16-byte CDB) */
    put_u24(h + 5, dlen);            /* dlength[3]    */
    if (lun) memcpy(h + 8, lun, 8);  /* lun[8] (zero-extended by memset) */
    put_u32(h + 16, itt);            /* itt           */
    put_u32(h + 20, dlen);           /* data_length   */
    put_u32(h + 24, cmdsn);          /* cmdsn         */
    put_u32(h + 28, exp_statsn);     /* exp_statsn    */
    if (cdb && cdb_len > 0) {
        int n = cdb_len < 16 ? cdb_len : 16;
        memcpy(h + 32, cdb, n);      /* cdb[16]       */
    }
}

/* iscsi_data (48 bytes) — DATA-Out */
static void build_data_out(uint8_t h[ISCSI_HDR_LEN], uint8_t flags, const uint8_t *lun,
                           uint32_t itt, uint32_t ttt, uint32_t dlen,
                           uint32_t exp_statsn, uint32_t datasn, uint32_t offset) {
    memset(h, 0, ISCSI_HDR_LEN);
    h[0] = OP_SCSI_DATA_OUT;         /* opcode        */
    h[1] = flags;                    /* flags         */
    h[2] = 0; h[3] = 0;              /* rsvd2         */
    h[4] = 0;                        /* rsvd3         */
    put_u24(h + 5, dlen);            /* dlength[3]    */
    if (lun) memcpy(h + 8, lun, 8);  /* lun[8]        */
    put_u32(h + 16, itt);            /* itt           */
    put_u32(h + 20, ttt);            /* ttt           */
    h[24] = 0; h[25] = 0; h[26] = 0; h[27] = 0; /* rsvd4 */
    put_u32(h + 28, exp_statsn);     /* exp_statsn    */
    h[32] = 0; h[33] = 0; h[34] = 0; h[35] = 0; /* rsvd5 */
    put_u32(h + 36, datasn);         /* datasn        */
    put_u32(h + 40, offset);         /* offset        */
    h[44] = 0; h[45] = 0; h[46] = 0; h[47] = 0; /* rsvd6 */
}

/* iscsi_nopout (48 bytes) — NOOP-Out (request a R2T's data for a read) */
static void build_noop_out(uint8_t h[ISCSI_HDR_LEN], uint32_t itt, uint32_t ttt,
                           uint32_t cmdsn, uint32_t exp_statsn) {
    memset(h, 0, ISCSI_HDR_LEN);
    h[0] = OP_NOOP_OUT;              /* opcode        */
    h[1] = 0;                        /* flags         */
    h[2] = 0; h[3] = 0;              /* rsvd2         */
    h[4] = 0;                        /* rsvd3         */
    put_u24(h + 5, 0);               /* dlength = 0   */
    /* lun[8] = 0 */
    put_u32(h + 16, itt);            /* itt           */
    put_u32(h + 20, ttt);            /* ttt (from R2T) */
    put_u32(h + 24, cmdsn);          /* cmdsn         */
    put_u32(h + 28, exp_statsn);     /* exp_statsn    */
    /* rsvd4[16] = 0 */
}

/* ========================================================================== *
 *  NegotiationData (key=value) encoding/parsing                            *
 *  Each pair:  len16(key) key  len16(value) value                           *
 *  A zero-length key (00 00) terminates the list.                           *
 * ========================================================================== */
typedef struct { char key[80]; char value[256]; } nparam_t;
#define MAX_PARAMS 64

/*
 * NegotiationData (RFC 3720 section 8.4): a byte string of
 *   "key=value" NUL-terminated pairs.
 * Verified byte-exact against the live B810i wire capture: ATTO's working
 * login PDU1 is exactly
 *   SessionType=Normal\0 InitiatorName=...\0 TargetName=...\0 ... IFMarker=No\0
 * with dlen 0x01e6 and NO trailing empty-key byte; PDU2 (dlen 42) is
 *   OFMarkInt=Irrelevant\0 IFMarkInt=Irrelevant\0
 * (i.e. each pair carries its own NUL; no extra terminator is sent).
 * The old u16-length-prefixed draft encoding was silently rejected by the
 * target (2/7 MISSING_FIELDS or a TCP reset).
 */
static size_t encode_params(uint8_t *out, size_t cap, nparam_t *p, int n, int terminate) {
    size_t sz = 0;
    for (int i = 0; i < n; i++) {
        size_t kl = strlen(p[i].key);
        size_t vl = strlen(p[i].value);
        if (sz + kl + 1 + vl + 1 > cap) return 0;
        memcpy(out + sz, p[i].key, kl); sz += kl;
        out[sz++] = '=';
        memcpy(out + sz, p[i].value, vl); sz += vl;
        out[sz++] = 0;
    }
    if (terminate && sz + 1 <= cap) out[sz++] = 0;   /* optional zero-length key */
    return sz;
}

/*
 * NegotiationData layout (RFC 3720 / RFC 7147): a sequence of
 *   u16 key_len | key_bytes | u16 value_len | value_bytes
 * terminated by a zero-length key (u16 0x0000).  A lone zero key/value pair is
 * also legal; an empty payload is a no-op.
 */
static int parse_params(const uint8_t *data, size_t len, nparam_t *out, int max) {
    /* String format: "key=value\0" pairs (RFC 3720 8.4).  The key ends at the
     * first '='; the value runs to the next NUL.  A NUL where a key is
     * expected (zero-length key) is the sequence terminator. */
    int n = 0;
    size_t i = 0;
    while (i < len && n < max) {
        size_t keq = i;
        while (keq < len && data[keq] != '=' && data[keq] != 0) keq++;
        if (keq == i) break;                      /* empty key: terminator    */
        if (keq >= len) break;                    /* truncated key, no '='    */
        if (data[keq] == 0) break;                /* key with no value        */
        size_t klen = keq - i;
        size_t ve = keq + 1;
        while (ve < len && data[ve] != 0) ve++;
        size_t vlen = ve - keq - 1;
        size_t kc = klen < sizeof(out[n].key) ? klen : sizeof(out[n].key) - 1;
        size_t vc = vlen < sizeof(out[n].value) ? vlen : sizeof(out[n].value) - 1;
        memcpy(out[n].key, data + i, kc); out[n].key[kc] = 0;
        memcpy(out[n].value, data + keq + 1, vc); out[n].value[vc] = 0;
        n++;
        i = ve + 1;                               /* skip the pair's NUL      */
    }
    return n;
}

/* ========================================================================== *
 *  Response field getters (byte offsets per iscsi_proto.h)                *
 * ========================================================================== */
static uint8_t  r_login_status_class(const uint8_t h[ISCSI_HDR_LEN]) { return h[36]; }
static uint8_t  r_login_status_detail(const uint8_t h[ISCSI_HDR_LEN]) { return h[37]; }
static uint8_t  r_login_active_version(const uint8_t h[ISCSI_HDR_LEN]) { return h[3]; }

static uint32_t r_r2t_ttt(const uint8_t h[ISCSI_HDR_LEN]) { return get_u32(h + 20); }
static uint32_t r_r2t_data_length(const uint8_t h[ISCSI_HDR_LEN]) { return get_u32(h + 44); }

static uint8_t  r_scsi_rsp_response(const uint8_t h[ISCSI_HDR_LEN]) { return h[2]; }
static uint8_t  r_scsi_rsp_cmd_status(const uint8_t h[ISCSI_HDR_LEN]) { return h[3]; }
static uint32_t r_scsi_rsp_residual(const uint8_t h[ISCSI_HDR_LEN]) { return get_u32(h + 44); }
static uint32_t r_data_in_offset(const uint8_t h[ISCSI_HDR_LEN]) { return get_u32(h + 40); }

/* ========================================================================== *
 *  Login                                                                    *
 * ========================================================================== */
/* Combined-login flags (byte 1), exactly as ATTO/xtendsan sends and as the B810i
 * accepts: T=0x80 (transit), C=0 (use the next-stage field), current stage =
 * operational (0x04), next stage = normal (0x03).  i.e. 0x87.
 * A staged (3-phase) login is rejected by the target with 2/7 MISSING_FIELDS. */
#define LOGIN_COMBINED_FLAGS 0x87

/* Send one combined-login PDU with explicit flags/TSIH/cmdsn (no stage model). */
static int send_login_pdu(sess_t *s, uint8_t flags, uint16_t tsih, uint32_t cmdsn,
                          uint32_t exp_statsn, nparam_t *params, int nparams) {
    uint8_t h[ISCSI_HDR_LEN];
    /* Present ATTO's PAIRED ISID.  Evidence (live B810i): with all ATTO
     * sessions released, a login under a random ISID is still reset — the
     * target pairs the initiator name with the ISID it learned at first
     * provisioning and requires both.  ATTO's ISID 00 10 86 00 00 02 is fixed
     * per host (see iscsid capture).  ITT kept at the proven-working value
     * (ITTs are per-session, so no cross-session clash). */
    static const uint8_t isid[6] = { 0x00, 0x10, 0x86, 0x00, 0x00, 0x02 };
    static const uint32_t login_itt = 0xabadbeef;

    uint8_t data[2048];
    size_t dlen_real = 0;
    uint32_t dlen = 0;
    if (nparams > 0) {
        /* Byte-exact with ATTO's proven PDU: each pair NUL-terminated, NO
         * extra zero-key terminator (PDU1 dlen 0x1e6, PDU2 dlen 0x2a both
         * equal exactly the sum of the "key=value\0" pairs).
         *
         * B810i quirk (verified live, 2026-11-22): after reading the dlen
         * data bytes, the target's parser also consumes THREE more bytes
         * from the stream before responding (content-agnostic: NULs or
         * arbitrary bytes both work; 0/1/2 bytes cause the target to hang
         * until the connection is dropped). ATTO always appends exactly 3
         * NULs after the last pair — we do the same. */
        dlen_real = encode_params(data, sizeof data, params, nparams, /*terminate=*/0);
        dlen = (uint32_t)dlen_real;
        if (dlen_real + 3 <= sizeof data) {
            data[dlen_real + 0] = 0;
            data[dlen_real + 1] = 0;
            data[dlen_real + 2] = 0;
            dlen_real += 3;
        }
    }
    build_login(h, flags, isid, tsih, login_itt, cmdsn, exp_statsn, dlen);
    vlog("login -> flags=%02x tsih=0x%04x cmdsn=%u exp_statsn=%u dlen=%u (+3B trailer)",
         flags, tsih, cmdsn, exp_statsn, dlen);
    if (write_n(s->fd, h, ISCSI_HDR_LEN) != 0) return -1;
    if (dlen_real && write_n(s->fd, data, dlen_real) != 0) return -1;
    return 0;
}

/* Read one login response (header + data).  Fills status_class/detail, tsih, and
 * optionally the proposed params (out/maxp).  Returns 0 on success, -1 on I/O/op error. */
static int read_login_rsp(sess_t *s, uint8_t *status_class, uint8_t *status_detail,
                          uint16_t *tsih, nparam_t *out, int maxp, int *nparams) {
    uint8_t h[ISCSI_HDR_LEN];
    if (read_n(s->fd, h, ISCSI_HDR_LEN) != 0) { vlog("login: EOF reading RSP"); return -1; }
    if (h[0] != OP_LOGIN_RSP) {
        fprintf(stderr, "login: unexpected op 0x%02x (expected login RSP 0x23)\n", h[0]);
        return -1;
    }
    uint32_t dlen = get_u24(h + 5);
    *status_class = h[36];            /* stat_class  (per iscsi_proto.h)   */
    *status_detail = h[37];           /* stat_detail                        */
    *tsih = (uint16_t)((h[14] << 8) | h[15]);
    uint8_t dseg[4096];
    uint8_t *dptr = NULL;
    *nparams = 0;
    if (dlen > 0) {
        if (dlen <= sizeof dseg) {
            if (read_n(s->fd, dseg, dlen) != 0) return -1;
            dptr = dseg;
        } else {
            uint8_t *tmp = malloc(dlen);
            if (!tmp || read_n(s->fd, tmp, dlen) != 0) { free(tmp); return -1; }
            dptr = tmp;
        }
        if (out && maxp > 0) {
            *nparams = parse_params(dptr, dlen, out, maxp);
            for (int i = 0; i < *nparams; i++)
                vlog("  [target proposes] %s = %s", out[i].key, out[i].value);
        }
        free(dptr != dseg ? dptr : NULL);
    }
    vlog("login RSP: status_class=%u status_detail=%u tsih=0x%04x active_ver=%u dlen=%u nparams=%d",
         *status_class, *status_detail, *tsih, r_login_active_version(h), dlen, *nparams);
    return 0;
}

static int login(sess_t *s) {
    vlog("=== iSCSI LOGIN (target=%s) ===", s->target);

    /* Combined login (single security+operational PDU), mirroring the exact
     * ATTO/xtendsan PDU the B810i accepts.  A staged 3-phase login is rejected
     * by the target with 2/7 (initiator error / MISSING_FIELDS).  No CHAP: the
     * target authenticates purely on the InitiatorName identity. */
    nparam_t p1[MAX_PARAMS];
    int n1 = 0;
    #define LP(K, V) do { \
        snprintf(p1[n1].key,   sizeof p1[n1].key,   "%s", (K)); \
        snprintf(p1[n1].value, sizeof p1[n1].value, "%s", (V)); n1++; } while (0)
    LP("SessionType",              "Normal");
    LP("InitiatorName",            s->initiator);
    LP("TargetName",               s->target);
    LP("InitiatorAlias",           "Shinagawa.local");
    LP("MaxConnections",           "1");
    LP("InitialR2T",               "No");
    LP("ImmediateData",            "Yes");
    LP("MaxBurstLength",           "1048576");
    LP("FirstBurstLength",         "1048576");
    LP("DefaultTime2Wait",         "2");
    LP("DefaultTime2Retain",       "20");
    LP("MaxOutstandingR2T",        "1");
    LP("DataPDUInOrder",           "Yes");
    LP("DataSequenceInOrder",      "Yes");
    LP("ErrorRecoveryLevel",       "0");
    LP("MaxRecvDataSegmentLength", "1048576");
    LP("HeaderDigest",             "None");
    LP("DataDigest",               "None");
    LP("OFMarker",                 "No");
    LP("IFMarker",                 "No");
    #undef LP

    if (send_login_pdu(s, LOGIN_COMBINED_FLAGS, /*tsih*/0, /*cmdsn*/0, /*exp_statsn*/0, p1, n1) != 0)
        return -1;

    uint8_t sc, sd; uint16_t tsih = 0; int tn = 0;
    if (read_login_rsp(s, &sc, &sd, &tsih, NULL, 0, &tn) != 0) return -1;
    if (sc != 0) {
        fprintf(stderr, "login FAILED: status_class=%u status_detail=%u\n", sc, sd);
        if (sc == 2) {
            const char *det =
                (sd == 1) ? "AUTH_FAILED" :
                (sd == 7) ? "MISSING_FIELDS" :
                (sd == 3) ? "TGT_NOT_FOUND" : "?";
            fprintf(stderr, "  -> initiator error (%s)\n", det);
        }
        return -1;
    }
    s->tsih = tsih;
    vlog("login: RSP1 success (status 0/0), tsih=0x%04x, target proposed %d param(s)", tsih, tn);

    /* PDU 2: confirm the marker-interval params as Irrelevant (mirrors ATTO). */
    nparam_t p2[2];
    snprintf(p2[0].key,   sizeof p2[0].key,   "OFMarkInt");
    snprintf(p2[0].value, sizeof p2[0].value, "Irrelevant");
    snprintf(p2[1].key,   sizeof p2[1].key,   "IFMarkInt");
    snprintf(p2[1].value, sizeof p2[1].value, "Irrelevant");
    if (send_login_pdu(s, LOGIN_COMBINED_FLAGS, tsih, /*cmdsn*/1, /*exp_statsn*/0, p2, 2) != 0)
        return -1;

    if (read_login_rsp(s, &sc, &sd, &tsih, NULL, 0, &tn) != 0) return -1;
    if (sc != 0) {
        fprintf(stderr, "login RSP2 FAILED: status_class=%u status_detail=%u\n", sc, sd);
        return -1;
    }
    vlog("login: RSP2 success (status 0/0) — session established");

    /* Post-login: two login PDUs consumed cmdsn 0 and 1; SCSI tasks continue at 2. */
    s->cmdsn = 2;
    s->exp_statsn = 1;
    vlog("=== iSCSI LOGIN COMPLETE (tsih=0x%04x) ===", s->tsih);
    return 0;
}

/* ========================================================================== *
 *  CDB dispatch (handles R2T / DATA-IN / DATA-OUT exchange)               *
 * ========================================================================== */
enum { DIR_NONE = 0, DIR_IN = 1, DIR_OUT = 2 };

/*
 * Send one CDB.  dir: DIR_NONE (no data), DIR_IN (expect data back), DIR_OUT (send out_data).
 * Returns SCSI status (0 = GOOD) on success, or -1 on transport error.
 * On DIR_IN, `in_buf`/`in_cap` receive the data; `*in_len` the actual length.
 * Sense data (if any) is copied into `sense` (>= 4 bytes).
 */
static int send_cdb(sess_t *s, const uint8_t cdb[16], int cdb_len,
                    const uint8_t *lun, int dir,
                    const uint8_t *out_data, uint32_t out_len,
                    uint8_t *in_buf, uint32_t in_cap, uint32_t *in_len,
                    uint8_t sense[32]) {
    if (in_len) *in_len = 0;
    if (sense) memset(sense, 0, 32);

    /* Every SCSI command PDU is a single final PDU (data travels in
     * separate DATA-OUT PDUs for writes).  The B810i, like the login path,
     * hangs waiting for more if F is not set — so F (0x80) is always set. */
    uint8_t flags = FLAG_CMD_FINAL;
    /* SCMD dlength = length of the DATA-IN the target will return.
     * A write (DIR_OUT) has no data-in, so dlength stays 0 — its data-out
     * travels in separate DATA-OUT PDUs authorized by the target's R2T. */
    uint32_t cmd_dlen = 0;
    if (dir == DIR_IN)  { flags |= FLAG_CMD_READ;  cmd_dlen = in_cap; }
    if (dir == DIR_OUT) { flags |= FLAG_CMD_WRITE; }

    uint32_t itt = s->itt_next++;
    uint8_t h[ISCSI_HDR_LEN];
    build_scsi_cmd(h, flags, lun, itt, cmd_dlen, s->cmdsn, s->exp_statsn, cdb, cdb_len);
    s->cmdsn++;
    vlog("CDB -> itt=0x%08x flags=0x%02x dlen=%u  cdb=%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
         itt, flags, cmd_dlen, cdb[0], cdb[1], cdb[2], cdb[3], cdb[4], cdb[5], cdb[6], cdb[7], cdb[8], cdb[9]);
    if (write_n(s->fd, h, ISCSI_HDR_LEN) != 0) return -1;

    uint32_t out_sent = 0;
    uint32_t total_in = 0;
    s->datasn = 1;

    for (int guard = 0; guard < 256; guard++) {
        uint8_t rh[ISCSI_HDR_LEN];
        if (read_n(s->fd, rh, ISCSI_HDR_LEN) != 0) return -1;
        uint8_t op = rh[0];
        uint32_t dlen = get_u24(rh + 5);
        uint8_t dseg[65536];
        uint8_t *dptr = NULL;
        if (dlen <= sizeof dseg) {
            if (dlen && read_n(s->fd, dseg, dlen) != 0) return -1;
            dptr = dseg;
        } else {
            uint8_t *tmp = malloc(dlen);
            if (!tmp || read_n(s->fd, tmp, dlen) != 0) { free(tmp); return -1; }
            dptr = tmp;
        }

        if (op == OP_R2T) {
            /* R2T (Ready-to-Transfer) authorizes a DATA-OUT (write) segment.
             * It is write-only — a read just yields Data-In + Command Response. */
            uint32_t ttt = r_r2t_ttt(rh);
            uint32_t want = r_r2t_data_length(rh);
            vlog("R2T  <- ttt=0x%08x want=%u (dir=%d)", ttt, want, dir);
            if (dir == DIR_OUT) {
                uint32_t chunk = want < (out_len - out_sent) ? want : (out_len - out_sent);
                int last = (out_sent + chunk >= out_len);
                uint8_t dh[ISCSI_HDR_LEN];
                build_data_out(dh, last ? FLAG_CMD_FINAL : 0, lun, itt, ttt, chunk,
                               s->exp_statsn, s->datasn, out_sent);
                s->datasn++;
                if (write_n(s->fd, dh, ISCSI_HDR_LEN) != 0) { free(dptr != dseg ? dptr : NULL); return -1; }
                if (chunk && write_n(s->fd, out_data + out_sent, chunk) != 0) { free(dptr != dseg ? dptr : NULL); return -1; }
                out_sent += chunk;
                vlog("DATA-OUT -> ttt=0x%08x chunk=%u sent=%u/%u", ttt, chunk, out_sent, out_len);
            } else {
                vlog("R2T received for a non-write op — ignoring");
            }
            free(dptr != dseg ? dptr : NULL);
            continue;
        } else if (op == OP_SCSI_DATA_IN) {
            uint32_t off = r_data_in_offset(rh);
            vlog("DATA-IN <- offset=%u len=%u", off, dlen);
            if (dir == DIR_IN && in_buf && dlen) {
                uint32_t cp = dlen < (in_cap - total_in) ? dlen : (in_cap - total_in);
                memcpy(in_buf + total_in, dptr, cp);
                total_in += cp;
            }
            free(dptr != dseg ? dptr : NULL);
            continue;
        } else if (op == OP_SCSI_CMD_RSP) {
            uint8_t rsp = r_scsi_rsp_response(rh);
            uint8_t st = r_scsi_rsp_cmd_status(rh);
            uint32_t resid = r_scsi_rsp_residual(rh);
            vlog("SCSI-RSP <- response=%u cmd_status=%02x residual=%u", rsp, st, resid);
            free(dptr != dseg ? dptr : NULL);
            if (dir == DIR_IN && in_len) *in_len = total_in;
            if (st == 0x2) {  /* CHECK CONDITION: sense data present */
                if (dptr && dlen >= 4 && sense) {
                    uint32_t cp = dlen < 32 ? dlen : 32;
                    memcpy(sense, dptr, cp);
                }
            }
            return (int)st;
        } else if (op == OP_NOOP_IN) {
            uint32_t ttt = get_u32(rh + 20);
            uint8_t nh[ISCSI_HDR_LEN];
            build_noop_out(nh, s->itt_next++, ttt, s->cmdsn, s->exp_statsn);
            s->cmdsn++;
            write_n(s->fd, nh, ISCSI_HDR_LEN);
            free(dptr != dseg ? dptr : NULL);
            continue;
        } else if (op == OP_TEXT_RSP) {
            /* mid-session text (rare) — login already completed; just consume it */
            vlog("send_cdb: mid-session TEXT_RSP (dlen=%u) — ignored", dlen);
            free(dptr != dseg ? dptr : NULL);
            continue;
        } else {
            fprintf(stderr, "send_cdb: unexpected op 0x%02x\n", op);
            free(dptr != dseg ? dptr : NULL);
            return -1;
        }
    }
    fprintf(stderr, "send_cdb: no SCSI-RSP received\n");
    return -1;
}

/* ========================================================================== *
 *  Commands                                                                 *
 * ========================================================================== */
static int hexdump(const char *t, const uint8_t *b, size_t n) {
    printf("%s (%zu bytes):\n", t, n);
    for (size_t i = 0; i < n; i += 16) {
        printf("  %04zx  ", i);
        for (size_t j = 0; j < 16; j++)
            if (i + j < n) printf("%02x ", b[i + j]);
            else printf("   ");
        printf(" |");
        for (size_t j = 0; j < 16 && i + j < n; j++) {
            char c = (char)b[i + j];
            putchar((c >= 0x20 && c < 0x7f) ? c : '.');
        }
        printf("|\n");
    }
    return 0;
}

/*
 * Build the 8-byte iSCSI LUN field (header bytes 8..15) from a vendor LUN value.
 * iSCSI uses a relative LUN: byte0's low 3 bits = number of *additional* LUN
 * bytes, the value follows in big-endian.  We always emit a 4-byte LUN, which
 * covers the vendor 20-bit range (index << 6 => 0, 0x40, 0x80, 0xC0, ...).
 *   value 0x00 -> 03 00 00 00 00 00 00 00
 *   value 0x40 -> 03 00 00 40 00 00 00 00
 */
static void make_lun(uint8_t lun[8], uint32_t value) {
    memset(lun, 0, 8);
    lun[0] = 0x03;                                   /* relative, 4-byte LUN */
    lun[1] = (uint8_t)((value >> 16) & 0xff);
    lun[2] = (uint8_t)((value >> 8) & 0xff);
    lun[3] = (uint8_t)(value & 0xff);
    /* lun[4..7] = 0 */
}

static int cmd_report_luns(sess_t *s, const uint8_t *lun, int allow_write) {
    (void)allow_write;
    uint8_t cdb[16];
    drobo_cdb_clear(cdb);
    cdb[0] = 0xa0;                 /* REPORT LUNS (10) */
    cdb[7] = 0x00; cdb[8] = 0x40;  /* allocation 0x40 (64 bytes) */
    uint8_t out[256]; uint32_t n = 0;
    int st = send_cdb(s, cdb, 10, lun, DIR_IN, NULL, 0, out, sizeof out, &n, NULL);
    printf("REPORT LUNS: status=%d bytes=%u\n", st, n);
    if (st == 0 && n) {
        hexdump("lun list", out, n);
        int count = n >= 4 ? n / 8 : 0;
        printf("  %d LUN(s):\n", count);
        for (int i = 0; i < count; i++) {
            uint8_t *l = out + 8 + i * 8;
            printf("    [%d] %02x %02x %02x %02x %02x %02x %02x %02x\n", i,
                   l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7]);
        }
    }
    return st;
}

static int cmd_inquiry(sess_t *s, const uint8_t *lun, uint8_t page) {
    uint8_t cdb[16];
    size_t n = 96;
    uint8_t out[512]; uint32_t got = 0;
    drobo_cdb_inquiry(cdb, page, (uint16_t)n);
    int st = send_cdb(s, cdb, 10, lun, DIR_IN, NULL, 0, out, sizeof out, &got, NULL);
    printf("INQUIRY (page %02x): status=%d bytes=%u\n", page, st, got);
    if (st == 0 && got) {
        if (got >= 32) {
            char vendor[9] = {0}, prod[17] = {0};
            memcpy(vendor, out + 8, 8);  vendor[8] = 0;
            memcpy(prod,  out + 16, 16); prod[16] = 0;
            printf("  vendor=\"%s\" product=\"%s\"\n", vendor, prod);
        }
        hexdump("inquiry", out, got);
    }
    return st;
}

static int cmd_mode_get(sess_t *s, const uint8_t *lun, uint8_t sub_page, size_t *outlen, uint8_t **out) {
    uint32_t want = drobo_page_size(sub_page);
    if (!want) { fprintf(stderr, "mode-get: sub-page 0x%02x not in the ESA catalog\n", sub_page); return -1; }
    uint32_t alloc = want + 0x10;   /* +16-byte MODE SENSE(10) header */
    if (alloc > 65535) alloc = 65535;
    uint8_t cdb[16];
    drobo_cdb_modesense10(cdb, sub_page, (uint16_t)alloc);
    uint8_t *b = malloc(alloc);
    if (!b) return -1;
    uint32_t got = 0;
    int st = send_cdb(s, cdb, 10, lun, DIR_IN, NULL, 0, b, alloc, &got, NULL);
    printf("MODE SENSE (sub 0x%02x): status=%d alloc=%u got=%u\n", sub_page, st, alloc, got);
    if (st == 0 && got) hexdump("mode page", b, got);
    *outlen = got; *out = b;
    return st;
}

static int cmd_mode_set(sess_t *s, const uint8_t *lun, uint8_t sub_page, const uint8_t *page, size_t n, int allow_write) {
    if (!allow_write) { fprintf(stderr, "mode-set: writes are gated — pass --allow-write\n"); return -1; }
    uint8_t cdb[16];
    drobo_cdb_modesel10(cdb, sub_page, (uint16_t)n);
    int st = send_cdb(s, cdb, 10, lun, DIR_OUT, page, (uint32_t)n, NULL, 0, NULL, NULL);
    printf("MODE SELECT (sub 0x%02x, %zu bytes): status=%d\n", sub_page, n, st);
    return st;
}

static int cmd_sysop(sess_t *s, const uint8_t *lun, uint8_t opcode, uint8_t seq,
                     int dir, const uint8_t *data, size_t n, int allow_write) {
    if (dir == DIR_OUT && !allow_write) { fprintf(stderr, "sysop: writes are gated — pass --allow-write\n"); return -1; }
    uint8_t cdb[16];
    uint8_t dirbit = (dir == DIR_IN) ? 0x80 : 0x00;
    drobo_cdb_vendor_0ea(cdb, opcode, seq, dirbit, (uint16_t)n);
    uint8_t out[512]; uint32_t got = 0;
    int st = send_cdb(s, cdb, 10, lun, dir == DIR_IN ? DIR_IN : (dir == DIR_OUT ? DIR_OUT : DIR_NONE),
                      data, (uint32_t)n, out, sizeof out, &got, NULL);
    printf("SYSOP 0xea (op=0x%02x seq=0x%02x dir=%s len=%zu): status=%d resp=%u\n",
           opcode, seq, dir == DIR_IN ? "IN" : (dir == DIR_OUT ? "OUT" : "-"), n, st, got);
    if (got) hexdump("resp", out, got);
    return st;
}

static int cmd_test_unit_ready(sess_t *s, const uint8_t *lun) {
    uint8_t cdb[16];
    drobo_cdb_test_unit_ready(cdb);
    int st = send_cdb(s, cdb, 6, lun, DIR_NONE, NULL, 0, NULL, 0, NULL, NULL);
    printf("TEST UNIT READY: status=%d %s\n", st, st == 0 ? "(ready)" : "(not ready)");
    return st;
}

/* ========================================================================== *
 *  Self-test: prove the CDB + PDU encoders are byte-exact (no device)       *
 * ========================================================================== */
static int selftest(void) {
    int fails = 0;
    #define CHECK(expr, msg) do { \
        if (expr) { printf("PASS  %s\n", msg); } \
        else      { printf("FAIL  %s\n", msg); fails++; } \
    } while (0)

    uint8_t cdb[16];

    /* MODE SENSE — must be 5a 08 3a <sub> 00 00 00 <len> 00 */
    drobo_cdb_modesense10(cdb, 0x12, 0x0200);
    const uint8_t expect_ms[10] = {0x5a,0x08,0x3a,0x12,0,0,0,0x02,0x00,0};
    CHECK(memcmp(cdb, expect_ms, 10) == 0, "MODE SENSE CDB = 5a 08 3a 12 00 00 00 02 00 00");
    printf("      got: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
           cdb[0],cdb[1],cdb[2],cdb[3],cdb[4],cdb[5],cdb[6],cdb[7],cdb[8],cdb[9]);

    /* MODE SELECT — must be 55 01 3a <sub> 00 00 00 <len> 00 */
    drobo_cdb_modesel10(cdb, 0x12, 0x0200);
    const uint8_t expect_md[10] = {0x55,0x01,0x3a,0x12,0,0,0,0x02,0x00,0};
    CHECK(memcmp(cdb, expect_md, 10) == 0, "MODE SELECT CDB = 55 01 3a 12 00 00 00 02 00 00");

    /* 0xea SYSOP — must be ea 10 <dir> <op> <seq> 00 21 <len> 00 */
    drobo_cdb_vendor_0ea(cdb, 0x0d, 0x01, 0x00, 0x0001);
    const uint8_t expect_0ea[10] = {0xea,0x10,0x00,0x0d,0x01,0,0x21,0x00,0x01,0};
    CHECK(memcmp(cdb, expect_0ea, 10) == 0, "SYSOP 0xea CDB = ea 10 00 0d 01 00 21 00 01 00");

    /* INQUIRY — 12 <vpd> 00 00 <len> 00 */
    drobo_cdb_inquiry(cdb, 0x00, 0x60);
    CHECK(cdb[0]==0x12 && cdb[1]==0x00 && cdb[4]==0x00 && cdb[5]==0x60 && cdb[6]==0,
          "INQUIRY CDB = 12 00 00 00 60 00");

    /* --- PDU encoders --- */
    uint8_t h[ISCSI_HDR_LEN];
    uint8_t lun[8] = {0,0,0,0,0,0,0,0x40};   /* LUN 0x40 (vendor id1) */

    /* cdb currently holds the INQUIRY bytes; rebuild the MODE SENSE CDB so the
     * embedded-CDB check below compares against expect_ms. */
    drobo_cdb_modesense10(cdb, 0x12, 0x0200);
    build_scsi_cmd(h, FLAG_CMD_READ, lun, 0x11, 0x200, 0x22, 0x33, cdb, 10);
    CHECK(h[0] == OP_SCSI_CMD, "SCSI-CMD opcode = 0x01");
    CHECK(h[1] == FLAG_CMD_READ, "SCSI-CMD flags = READ(0x40)");
    CHECK(h[5]==0x00 && h[6]==0x02 && h[7]==0x00, "SCSI-CMD dlength = 0x000200 @5-7");
    CHECK(h[8]==0 && h[9]==0 && h[14]==0x00 && h[15]==0x40, "SCSI-CMD LUN = .. 00 40 @8-15");
    CHECK(get_u32(h+16)==0x11, "SCSI-CMD itt @16");
    CHECK(get_u32(h+20)==0x200, "SCSI-CMD data_length @20");
    CHECK(get_u32(h+24)==0x22, "SCSI-CMD cmdsn @24");
    CHECK(get_u32(h+28)==0x33, "SCSI-CMD exp_statsn @28");
    CHECK(memcmp(h+32, expect_ms, 10)==0, "SCSI-CMD CDB embedded @32-41");

    build_login(h, LOGIN_COMBINED_FLAGS,
                (const uint8_t[]){0,0x11,0x22,0x33,0x44,0x55}, 0x1234,
                0x55, 0x66, 0x77, 0);
    CHECK(h[0] == (OP_LOGIN | PDU_FINAL), "LOGIN opcode = 0x43 (F bit set, matches ATTO)");
    CHECK(h[1] == LOGIN_COMBINED_FLAGS, "LOGIN flags = 0x87 (combined, matches ATTO)");
    CHECK(h[8]==0 && h[9]==0x11 && h[13]==0x55, "LOGIN isid @8-13");
    CHECK(get_u16(h+14)==0x1234, "LOGIN tsih @14-15");
    CHECK(get_u32(h+16)==0x55, "LOGIN itt @16");
    CHECK(get_u32(h+24)==0x66, "LOGIN cmdsn @24");
    CHECK(get_u32(h+28)==0x77, "LOGIN exp_statsn @28");

    /* login status offset */
    h[36] = 0x02; h[37] = 0x01;
    CHECK(r_login_status_class(h)==0x02 && r_login_status_detail(h)==0x01,
          "LOGIN-RSP status_class@36 detail@37");

    /* R2T field offsets */
    put_u32(h+20, 0xABCD); put_u32(h+44, 0x1234);
    CHECK(r_r2t_ttt(h)==0xABCD, "R2T ttt @20-23");
    CHECK(r_r2t_data_length(h)==0x1234, "R2T data_length @44-47");

    /* SCSI-RSP field offsets */
    h[2]=0x02; h[3]=0x02; put_u32(h+44, 0x0005);
    CHECK(r_scsi_rsp_response(h)==0x02 && r_scsi_rsp_cmd_status(h)==0x02,
          "SCSI-RSP response@2 cmd_status@3");
    CHECK(r_scsi_rsp_residual(h)==0x0005, "SCSI-RSP residual @44-47");

    /* negotiation encoding: byte-exact string format vs ATTO's wire capture */
    uint8_t nb[512];
    nparam_t p[2];
    snprintf(p[0].key,sizeof p[0].key,"OFMarkInt"); snprintf(p[0].value,sizeof p[0].value,"Irrelevant");
    snprintf(p[1].key,sizeof p[1].key,"IFMarkInt"); snprintf(p[1].value,sizeof p[1].value,"Irrelevant");
    size_t el = encode_params(nb, sizeof nb, p, 2, /*terminate=*/0);
    /* ATTO PDU2 (dlen 42): "OFMarkInt=Irrelevant\0" "IFMarkInt=Irrelevant\0" */
    CHECK(el==42 && memcmp(nb, "OFMarkInt=Irrelevant\0", 21)==0
              && memcmp(nb+21, "IFMarkInt=Irrelevant\0", 21)==0,
          "negotiation encode = string format (ATTO PDU2 byte-exact)");
    nparam_t q[8];
    int qn = parse_params(nb, el, q, 8);
    CHECK(qn==2 && strcmp(q[0].key,"OFMarkInt")==0 && strcmp(q[0].value,"Irrelevant")==0
              && strcmp(q[1].key,"IFMarkInt")==0 && strcmp(q[1].value,"Irrelevant")==0,
          "negotiation parse (string format)");
    /* parse a payload excerpted from the live ATTO RSP1 capture */
    static const uint8_t cap[] = "MaxConnections=1\0InitialR2T=Yes\0OFMarker=No\0";
    nparam_t c[8];
    int cn = parse_params(cap, sizeof cap, c, 8);
    CHECK(cn==3 && strcmp(c[0].key,"MaxConnections")==0 && strcmp(c[0].value,"1")==0
              && strcmp(c[1].key,"InitialR2T")==0 && strcmp(c[1].value,"Yes")==0
              && strcmp(c[2].key,"OFMarker")==0 && strcmp(c[2].value,"No")==0,
          "negotiation parse (live-capture payload)");

    printf("\n%s (%d failure%s)\n", fails ? "SELF-TEST FAILED" : "ALL SELF-TESTS PASSED",
           fails, fails==1?"":"s");
    return fails ? 1 : 0;
}

/* ========================================================================== *
 *  CLI                                                                      *
 * ========================================================================== */
static int usage(void) {
    static const char *h =
        "iscsi_transport [options] <command>\n"
        "\n"
        "Options:\n"
        "  --portal <ip:port>     iSCSI portal (default " DEF_PORTAL ":3260)\n"
        "  --target <iqn>         target IQN (default iqn.2005-06.com.drobo:b810i.dra184801c00172.id0)\n"
        "  --initiator <iqn>      initiator IQN\n"
        "  --lun <value>          vendor LUN value (index<<6; 0,64,128,...) default 0\n"
        "  --allow-write          enable write ops (mode-set, sysop-out)\n"
        "  --quiet                less verbose\n"
        "  --selftest             verify CDB + PDU byte layouts offline, then exit\n"
        "\n"
        "Read-only commands:\n"
        "  test-unit-ready        probe the LUN\n"
        "  report-luns            list LUNs on the target\n"
        "  inquiry [vpd]          standard/VPD inquiry (default std)\n"
        "  mode-get <sub-page>    read an ESA mode page (alloc = pageSize+0x10)\n"
        "Write commands (need --allow-write):\n"
        "  mode-set <sub-page> <hex>      write an ESA mode page\n"
        "  sysop <op> <seq> [hex]         0xea system operation (hex => data-out)\n"
        "\n";
    fputs(h, stderr);
    return 2;
}

static uint8_t *hex_to_bytes(const char *s, uint8_t *out, size_t cap, size_t *n) {
    size_t i = 0;
    while (s[i] && s[i+1] && i + 2 < cap) {
        char h1 = s[i], h2 = s[i+1];
        int v1 = (h1>='a'&&h1<='f')?h1-'a'+10:(h1>='A'&&h1<='F')?h1-'A'+10:(h1>='0'&&h1<='9')?h1-'0':-1;
        int v2 = (h2>='a'&&h2<='f')?h2-'a'+10:(h2>='A'&&h2<='F')?h2-'A'+10:(h2>='0'&&h2<='9')?h2-'0':-1;
        if (v1 < 0 || v2 < 0) break;
        out[i] = (uint8_t)((v1 << 4) | v2);
        i++;
    }
    *n = i;
    return out;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();

    char portal_buf[256];
    const char *portal = DEF_PORTAL;
    int port = DEF_PORT;
    const char *target = DEF_TARGET;
    const char *initiator = DEF_INITIATOR;
    uint32_t lun_value = 0;
    int allow_write = 0;
    const char *cmd = NULL;
    const char *pos[4];
    int npos = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--selftest")) {
            return selftest();
        } else if (!strcmp(a, "--portal")) {
            if (i+1 >= argc) return usage();
            const char *spec = argv[++i];
            const char *colon = strrchr(spec, ':');
            if (colon && colon != spec) {
                size_t hl = (size_t)(colon - spec);
                if (hl >= sizeof portal_buf) hl = sizeof portal_buf - 1;
                memcpy(portal_buf, spec, hl);
                portal_buf[hl] = 0;
                portal = portal_buf;
                long pv = strtol(colon + 1, NULL, 10);
                if (pv > 0) port = (int)pv;
            } else {
                strncpy(portal_buf, spec, sizeof portal_buf - 1);
                portal_buf[sizeof portal_buf - 1] = 0;
                portal = portal_buf;
            }
        } else if (!strcmp(a, "--target")) {
            if (i+1 >= argc) return usage(); target = argv[++i];
        } else if (!strcmp(a, "--initiator")) {
            if (i+1 >= argc) return usage(); initiator = argv[++i];
        } else if (!strcmp(a, "--lun")) {
            if (i+1 >= argc) return usage(); lun_value = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (!strcmp(a, "--allow-write")) {
            allow_write = 1;
        } else if (!strcmp(a, "--quiet")) {
            g_verbose = 0;
        } else if (a[0] == '-') {
            return usage();
        } else if (!cmd) {
            cmd = a;
        } else if (npos < 4) {
            pos[npos++] = a;
        } else {
            return usage();
        }
    }

    if (!cmd) return usage();

    sess_t s;
    memset(&s, 0, sizeof s);
    s.itt_next = 1; s.cmdsn = 1; s.exp_statsn = 1; s.datasn = 1;
    s.max_r2t = 65536;
    snprintf(s.target, sizeof s.target, "%s", target);
    snprintf(s.initiator, sizeof s.initiator, "%s", initiator);

    if (lun_value & ~0xFFFFF) {
        fprintf(stderr, "warning: LUN value 0x%x exceeds 20 bits\n", lun_value);
    }
    uint8_t lun[8];
    make_lun(lun, lun_value);

    s.fd = connect_portal(portal, port);
    if (s.fd < 0) return 1;
    vlog("connected to %s:%d", portal, port);

    if (login(&s) != 0) {
        fprintf(stderr, "login failed\n");
        close(s.fd);
        return 1;
    }

    int rc = 0;
    if (!strcmp(cmd, "test-unit-ready")) {
        rc = cmd_test_unit_ready(&s, lun);
    } else if (!strcmp(cmd, "report-luns")) {
        rc = cmd_report_luns(&s, lun, allow_write);
    } else if (!strcmp(cmd, "inquiry")) {
        uint8_t page = npos ? (uint8_t)strtoul(pos[0], NULL, 0) : 0;
        rc = cmd_inquiry(&s, lun, page);
    } else if (!strcmp(cmd, "mode-get")) {
        if (!npos) return usage();
        uint8_t *out = NULL; size_t outlen = 0;
        uint8_t sub = (uint8_t)strtoul(pos[0], NULL, 0);
        rc = cmd_mode_get(&s, lun, sub, &outlen, &out);
        if (out) free(out);
    } else if (!strcmp(cmd, "mode-set")) {
        if (npos < 2) return usage();
        uint8_t *b = malloc(4096);
        size_t n = 0;
        hex_to_bytes(pos[1], b, 4096, &n);
        uint8_t sub = (uint8_t)strtoul(pos[0], NULL, 0);
        rc = cmd_mode_set(&s, lun, sub, b, n, allow_write);
        free(b);
    } else if (!strcmp(cmd, "sysop")) {
        /* sysop <op> <seq> [hex]   — hex present => data-out (needs --allow-write) */
        if (npos < 2) return usage();
        uint8_t op  = (uint8_t)strtoul(pos[0], NULL, 0);
        uint8_t seq = (uint8_t)strtoul(pos[1], NULL, 0);
        if (npos >= 3) {
            uint8_t b[4096]; size_t n = 0;
            hex_to_bytes(pos[2], b, 4096, &n);
            rc = cmd_sysop(&s, lun, op, seq, DIR_OUT, b, n, allow_write);
        } else {
            rc = cmd_sysop(&s, lun, op, seq, DIR_NONE, NULL, 0, allow_write);
        }
    } else {
        return usage();
    }

    /* best-effort logout (NOOP/logout not strictly needed; close socket) */
    close(s.fd);
    return rc ? (rc > 0 ? 1 : 2) : 0;
}
