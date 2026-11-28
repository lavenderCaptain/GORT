/*
 * login_replay.c — surgical login tester for the B810i.
 *
 * Sends one of several candidate login PDUs and dumps the target's response.
 * Variants:
 *   A  ATTO's exact 536-byte blob (ISID ...0a, ITT ab ad ba be, 3 trailing NULs)
 *   B  Variant A but with ISID ...02 substituted (my ISID)
 *   C  My PDU (ISID ...02, ITT ab ad be ef, no trailing NULs) + 3 NULs appended
 *   D  My PDU as-is (control; previously fails with EOF)
 *
 * Usage: login_replay <portal> <port> <variant> [path-to-atto-blob]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int connect_portal(const char *host, int port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char pserv[16];
    snprintf(pserv, sizeof pserv, "%d", port);
    if (getaddrinfo(host, pserv, &hints, &res) != 0) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) { close(fd); freeaddrinfo(res); return -1; }
    freeaddrinfo(res);
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}

static int read_n(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r == 0) return -1;
        if (r < 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_n(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, buf + sent, n - sent);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* my 20-param data section (485 bytes), same order/values as ATTO */
static size_t build_my_data(uint8_t *out) {
    const char *pairs[] = {
        "SessionType=Normal",
        "InitiatorName=iqn.1995-12.com.attotech:xtendsan:ser.G7WKCG9065",
        "TargetName=iqn.2005-06.com.drobo:b810i.dra184801c00172.id0",
        "InitiatorAlias=Shinagawa.local",
        "MaxConnections=1",
        "InitialR2T=No",
        "ImmediateData=Yes",
        "MaxBurstLength=1048576",
        "FirstBurstLength=1048576",
        "DefaultTime2Wait=2",
        "DefaultTime2Retain=20",
        "MaxOutstandingR2T=1",
        "DataPDUInOrder=Yes",
        "DataSequenceInOrder=Yes",
        "ErrorRecoveryLevel=0",
        "MaxRecvDataSegmentLength=1048576",
        "HeaderDigest=None",
        "DataDigest=None",
        "OFMarker=No",
        "IFMarker=No",
    };
    size_t sz = 0;
    for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
        size_t l = strlen(pairs[i]);
        memcpy(out + sz, pairs[i], l);
        out[sz + l] = 0;
        sz += l + 1;
    }
    return sz;
}

static void hexdump(const char *tag, const uint8_t *b, size_t n) {
    for (size_t off = 0; off < n; off += 16) {
        printf("%s %04zX  ", tag, off);
        for (size_t i = 0; i < 16 && off + i < n; i++)
            printf("%02x%s", b[off + i], (i == 7) ? " " : " ");
        printf(" |");
        for (size_t i = 0; i < 16 && off + i < n; i++) {
            uint8_t c = b[off + i];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }
        printf("|\n");
    }
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <portal> <port> <variant A|B|C|D> [atto-blob]\n", argv[0]);
        return 2;
    }
    const char *portal = argv[1];
    int port = atoi(argv[2]);
    char variant = argv[3][0];
    const char *blob_path = (argc > 4) ? argv[4] : "/tmp/atto_pdu.bin";

    /* load ATTO blob (variant A source) */
    uint8_t atto[2048];
    size_t atto_len = 0;
    FILE *f = fopen(blob_path, "rb");
    if (f) {
        atto_len = fread(atto, 1, sizeof atto, f);
        fclose(f);
    }

    uint8_t mine[1024];
    size_t dlen = build_my_data(mine);
    printf("my data section: %zu bytes\n", dlen);

    /* build candidate payload */
    uint8_t payload[2048];
    size_t plen = 0;
    if (variant == 'A' || variant == 'B') {
        if (atto_len < 533) { fprintf(stderr, "blob too short\n"); return 2; }
        memcpy(payload, atto, atto_len);
        plen = atto_len;
        if (variant == 'B') {
            /* substitute ISID last byte to 0x02 (bytes 8..13 = isid) */
            printf("ISID before: %02x %02x %02x %02x %02x %02x\n",
                   payload[8], payload[9], payload[10], payload[11], payload[12], payload[13]);
            payload[13] = 0x02;
            printf("ISID after : %02x %02x %02x %02x %02x %02x\n",
                   payload[8], payload[9], payload[10], payload[11], payload[12], payload[13]);
        }
    } else if (variant == 'C' || variant == 'E' || variant == 'F' || variant == 'G') {
        /* ATTO-style header (from blob, ISID ...02) + my 485 data + N trailing bytes */
        if (atto_len < 48) { fprintf(stderr, "blob too short\n"); return 2; }
        memcpy(payload, atto, 48);
        payload[13] = 0x02;  /* my ISID last byte */
        plen = 48;
        memcpy(payload + plen, mine, dlen);
        plen += dlen;
        if (variant == 'G') { payload[plen++]='A'; payload[plen++]='B'; payload[plen++]='C'; }
        else {
            int nnul = (variant == 'C') ? 3 : (variant == 'E') ? 1 : 2;
            for (int i = 0; i < nnul; i++) payload[plen++] = 0;
        }
    } else { /* D: my PDU as-is */
        memcpy(payload, atto, 48);  /* ATTO header shape (ISID/ITT as in blob) */
        payload[13] = 0x02;
        plen = 48;
        memcpy(payload + plen, mine, dlen);
        plen += dlen;
    }

    printf("variant %c: sending %zu bytes\n", variant, plen);

    int fd = connect_portal(portal, port);
    if (fd < 0) { fprintf(stderr, "connect failed\n"); return 1; }
    printf("connected\n");

    if (write_n(fd, payload, plen) != 0) { fprintf(stderr, "write failed\n"); close(fd); return 1; }
    printf("sent %zu bytes, awaiting response...\n", plen);

    uint8_t h[64];
    ssize_t r = read(fd, h, sizeof h);
    if (r <= 0) {
        if (r < 0)
            printf("RESULT: read error/timeout (errno=%d) — target never responded\n", errno);
        else
            printf("RESULT: EOF/reset — target closed the connection\n");
        close(fd);
        return 1;
    }
    if (r < 48) {
        printf("RESULT: short response (%zd bytes):\n", r);
        hexdump("  ", h, (size_t)r);
        close(fd);
        return 1;
    }
    uint32_t dl = ((uint32_t)h[5] << 16) | ((uint32_t)h[6] << 8) | h[7];
    printf("response header (%zd bytes):\n", r);
    hexdump("  ", h, 48);
    printf("  op=0x%02x dlen=%u status_class=%u status_detail=%u\n",
           h[0], dl, h[36], h[37]);
    if (dl > 0) {
        uint8_t data[4096];
        uint32_t got = (r > 48) ? (uint32_t)(r - 48) : 0;
        uint8_t *dp = (r > 48) ? h + 48 : data;
        while (got < dl && got < 4096) {
            ssize_t rr = read(fd, data + got, dl - got);
            if (rr <= 0) break;
            got += (size_t)rr;
            dp = data;
        }
        printf("response data (%u bytes):\n", got);
        if (got > 0) hexdump("  ", dp, (size_t)got);
    }
    close(fd);
    return 0;
}
