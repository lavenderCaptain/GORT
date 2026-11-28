// ---------------------------------------------------------------------------
// drobo::esa -- implementation. Byte-for-byte port of analysis/esacipher.py.
// Provenance addresses (Ghidra decompilation of DDService64d) per function.
// ---------------------------------------------------------------------------

#include "drobo/esa.hpp"

#include <algorithm>
#include <stdexcept>

namespace drobo::esa {

namespace {
[[noreturn]] void die(const char* what) { throw std::runtime_error(what); }
std::uint16_t be16(const std::uint8_t* p) { return (std::uint16_t)((p[0] << 8) | p[1]); }
std::uint64_t be64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
void put_be16(std::uint8_t* p, std::uint16_t v) { p[0] = std::uint8_t(v >> 8); p[1] = std::uint8_t(v & 0xFF); }
void put_be64(std::uint8_t* p, std::uint64_t v) { for (int i = 7; i >= 0; --i) { p[i] = std::uint8_t(v & 0xFF); v >>= 8; } }
std::string cstr(const std::uint8_t* p, std::size_t n) {
    std::size_t i = 0;
    while (i < n && p[i] != 0) ++i;
    return std::string(reinterpret_cast<const char*>(p), i);
}
}  // namespace

// --- 1. cipher -------------------------------------------------------------
void esa_xor_inplace(std::uint8_t* data, std::size_t len) {
    std::uint8_t k = 0x74;
    for (std::size_t i = 0; i < len; ++i) {
        k = (std::uint8_t)(k * 13 + 0x5f);
        data[i] ^= k;
    }
}
Buffer esa_xor(const std::uint8_t* data, std::size_t len) {
    Buffer out(len);
    if (len) {
        esa_xor_inplace(out.data(), len);
        for (std::size_t i = 0; i < len; ++i) out[i] ^= data[i];
    }
    return out;
}

// --- 3/4. catalog + sysop ---------------------------------------------------
const std::unordered_map<std::uint8_t, PageSpec>& page_catalog() {
    static const std::unordered_map<std::uint8_t, PageSpec> k = {
        {0x01, {"ESAConfigurationInfo",              0x1c,  "get",  0, -1}},
        {0x02, {"ESACapacityInfo",                   0x24,  "get",  0, -1}},  // PT variant 0x48
        {0x03, {"ESASlotInfo",                       0,     "list", 5, -1}},  // rec size = struct calcSize
        {0x04, {"ESALUNInfo",                        0,     "list", 5, 0x13}},
        {0x05, {"ESASystemSettings",                 0x2a,  "get",  0, -1}},
        {0x06, {"ESAProtocolVersion",                0x6,   "get",  0, -1}},
        {0x07, {"ESALUNInfo2",                       0,     "list", 5, 0x13}},  // not in kext 1.9.1
        {0x08, {"ESAFirmwareInfo",                   0x13a, "get",  0, -1}},
        {0x09, {"ESAStatusInfo",                     0xc,   "get",  0, -1}},
        {0x0a, {"ESASetCHAP",                        0x20,  "set",  0, -1}},
        {0x0b, {"ESASetSingleInitiator",             0,     "set",  0, -1}},
        {0x0c, {"ESASetUsedCapacity",                0,     "set",  0, -1}},
        {0x0d, {"ESASetLUNName",                     0x87,  "set",  0, -1}},
        {0x10, {"ESASnapshotInfo",                   0,     "list", 4, 0x14}},
        {0x11, {"ESADiskPackInfo",                   0x2b1, "get",  0, -1}},
        {0x12, {"ESADeviceInquiry",                  0xc0,  "get",  0, -1}},  // VPD path
        {0x15, {"ESALUNMappingInfo",                 0x21,  "get",  0, -1}},
        {0x30, {"ESAOptions",                        0xd,   "get",  0, -1}},
        {0x31, {"ESAOptions2",                       0x200, "get",  0, -1}},
        {0x32, {"ESAModePageB1200NetworkInterfaces", 0x148, "get",  0, -1}},
        {0x33, {"ESASystemInfo",                     0x18,  "get",  0, -1}},
        {0x34, {"ESASystemPerformance",              0x20,  "get",  0, -1}},
        {0x35, {"ESASlotInfo2",                      0,     "list", 0xc, -1}},
        {0x36, {"ESAPowerSupply",                    0x2d,  "get",  0, -1}},
        {0x37, {"ESAFanInfo",                        0x2e,  "get",  0, -1}},
        {0x38, {"ESAControllerCard",                 0x55,  "get",  0, -1}},
        {0x39, {"ESAExpanderInfo",                   0x2d,  "get",  0, -1}},
        {0x3a, {"ESABatteryInfo",                    0x2d,  "get",  0, -1}},
        {0x80, {"ESAEventMessages|ESADeviceSerial",  0x1c,  "get",  0, -1}},
        {0x82, {"ESAGetKernelInterfaceInfo",         0,     "get",  0, -1}},
        // ESAiSCSIAdmin: sub_page = 0x12/0x14 (runtime flag this[0xad]), size 0x208
    };
    return k;
}

const std::unordered_map<std::uint8_t, const char*>& sysop_opcodes() {
    static const std::unordered_map<std::uint8_t, const char*> k = {
        {0x0d, "ESA_SYSOPID_STANDBY_ESA"},
        {0x17, "ESA_SYSOPID_POWER_OFF_ESA"},
        {0x20, "ESA_SYSOPID_GET_NEXT_UNIQUE_LUNID"},
        {0x22, "USER_EVENT_LOG"},
        {0x84, "LUN_INITIATOR_EXTRA_INFO"},
    };
    return k;
}
const char* sysop_name(std::uint8_t opcode) {
    auto& m = sysop_opcodes();
    auto it = m.find(opcode);
    return it == m.end() ? nullptr : it->second;
}

// --- 5. ESAiSCSIAdmin -------------------------------------------------------
Buffer admin_generate(const std::string& name_a, const std::string& name_b, std::uint8_t sub_page) {
    std::size_t total = 0x208;   // calculateModePageSize @ 0x1000a13c0
    Buffer buf(total, 0);
    buf[0] = PAGE_CODE;
    buf[1] = sub_page;
    put_be16(&buf[2], (std::uint16_t)total);
    buf[4] = 0x01;
    std::size_t a = name_a.size() < 0x51 ? name_a.size() : 0x51;
    std::size_t b = name_b.size() < 0x51 ? name_b.size() : 0x51;
    std::copy(name_a.begin(), name_a.begin() + a, buf.begin() + 5);
    std::copy(name_b.begin(), name_b.begin() + b, buf.begin() + 0x56);
    esa_xor_inplace(&buf[5], 0x51);
    esa_xor_inplace(&buf[0x56], 0x51);
    return buf;
}

std::pair<std::string, std::string> admin_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 0xa2) die("ESAiSCSIAdmin: min len 0xa2");
    auto a = esa_xor(page + 5, 0x51);
    auto b = esa_xor(page + 0x56, 0x51);
    return {cstr(a.data(), a.size()), cstr(b.data(), b.size())};
}

// --- 6. ESASetCHAP ----------------------------------------------------------
Buffer chap_generate(const std::string& secret, std::uint8_t flag) {
    std::size_t total = 0x20;    // calculateModePageSize @ 0x1000a16e2
    Buffer buf(total, 0);
    buf[0] = PAGE_CODE;
    buf[1] = 0x0a;
    put_be16(&buf[2], (std::uint16_t)total);
    buf[4] = 0x01;
    buf[5] = flag;
    std::size_t s = secret.size() < 0x11 ? secret.size() : 0x11;
    std::copy(secret.begin(), secret.begin() + s, buf.begin() + 6);
    esa_xor_inplace(&buf[6], 0x11);
    return buf;
}

Chap chap_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 0x12) die("ESASetCHAP: min len 0x12");
    auto s = esa_xor(page + 6, 0x11);
    Chap c;
    c.secret = cstr(s.data(), s.size());
    c.flag = page[5];
    return c;
}

// --- 7. ESALUNMappingInfo ---------------------------------------------------
Buffer lunmap_generate(int lunid, std::uint16_t index, const std::string& name) {
    std::size_t total = 0x21;    // calculateModePageSize @ 0x1000a156a
    Buffer buf(total, 0);
    buf[0] = PAGE_CODE;
    buf[1] = 0x15;
    put_be16(&buf[2], (std::uint16_t)total);
    buf[4] = 0x01;
    buf[5] = (std::uint8_t)lunid;
    put_be16(&buf[6], index);
    std::size_t n = name.size() < 0x19 ? name.size() : 0x19;
    std::copy(name.begin(), name.begin() + n, buf.begin() + 8);
    return buf;
}

LunMap lunmap_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 0x21) die("ESALUNMappingInfo: min len 0x21");
    if (page[0] != 0x7a || page[1] != 0x15) die("wrong page/sub page");
    LunMap m;
    m.lunid = page[5];
    m.index = be16(page + 6);
    m.name = cstr(page + 8, 0x19);
    return m;
}

// --- 8. ESALUNInfo ----------------------------------------------------------
Buffer lun_record(int lunid, std::uint64_t capacity, std::uint64_t extra) {
    Buffer rec(0x13, 0);
    rec[0] = 0x11; rec[1] = 0x00;              // (0x13 - 2) = 0x11
    rec[2] = (std::uint8_t)lunid;
    put_be64(&rec[3], capacity);
    put_be64(&rec[0xb], extra);
    return rec;
}

Buffer luninfo_generate(const std::vector<Buffer>& records, std::uint8_t sub_page) {
    std::size_t n = records.size();
    Buffer buf(n * 0x13 + 5, 0);
    buf[0] = 0x7a;
    buf[1] = sub_page;
    put_be16(&buf[2], (std::uint16_t)(n * 0x13 + 1));
    buf[4] = (std::uint8_t)n;
    std::size_t off = 5;
    for (auto& r : records) {
        std::copy(r.begin(), r.end(), buf.begin() + off);
        off += r.size();
    }
    return buf;
}

std::vector<LunRec> lut_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 5) die("ESALUNInfo: min len 5");
    std::size_t n = page[4];
    std::vector<LunRec> out;
    for (std::size_t i = 0; i < n; ++i) {
        std::size_t base = 5 + i * 0x13;
        if (base + 0x13 > len) die("ESALUNInfo: truncated record");
        const std::uint8_t* r = page + base;
        LunRec lr;
        lr.lunid = r[2];
        lr.capacity = be64(r + 3);
        lr.extra = be64(r + 0xb);
        out.push_back(lr);
    }
    return out;
}

// --- 9. CDB builders --------------------------------------------------------
Buffer mode_select_cdb(std::uint8_t sub_page, std::uint16_t length) {
    Buffer cdb(10, 0);
    cdb[0] = 0x55;
    cdb[1] = 0x01;                // PF=0, SP=1 (save-page)
    cdb[2] = 0x3a;                // management selector
    cdb[3] = sub_page;
    put_be16(&cdb[7], length);
    return cdb;
}

Buffer mode_sense_cdb(std::uint8_t sub_page, std::uint16_t alloc_len) {
    Buffer cdb(10, 0);
    cdb[0] = 0x5a;
    cdb[1] = 0x08;                // sub-page select
    cdb[2] = 0x3a;                // ESA selector
    cdb[3] = sub_page;
    put_be16(&cdb[7], alloc_len);
    return cdb;
}

Buffer esa_sysop_cdb(std::uint8_t opcode, std::uint8_t seq, std::uint16_t length, int req_type) {
    Buffer cdb(10, 0);
    cdb[0] = 0xea;
    cdb[1] = 0x10;
    cdb[2] = (req_type == 0) ? (1 << 7) : 0;
    cdb[3] = opcode;
    cdb[4] = seq;
    cdb[5] = 0;
    cdb[6] = (1 << 5) | (0 << 6) | 1;   // -> 0x21
    put_be16(&cdb[7], length);
    cdb[9] = 0;
    return cdb;
}

// --- 10. event log ----------------------------------------------------------
EventLog event_log_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 6) die("event log: min len 6");
    std::uint16_t L = be16(page + 2);
    std::uint16_t hdr2 = be16(page + 4);
    std::size_t bound = (std::size_t)L + 4;
    EventLog ev;
    ev.hdr2 = hdr2;
    if (len == 6 || !(6 < bound)) return ev;
    std::size_t off = 6;
    while (off < bound && off < len) {
        std::size_t rec_len = (std::size_t)page[off] + 1;
        if (off + rec_len > len) die("event log: truncated record");
        EventRec r;
        r.type = page[off + 1];
        r.data.assign(page + off + 2, page + off + rec_len);
        ev.recs.push_back(std::move(r));
        off += rec_len;
    }
    return ev;
}

// --- 11. snapshot list ------------------------------------------------------
std::vector<Buffer> snapshot_list_parse(const std::uint8_t* page, std::size_t len) {
    if (len < 4) die("snapshot list: min len 4");
    std::size_t n = be16(page + 2);
    if (n == 0 || len == 4) return {};
    std::size_t maxrec = (len - 4) / 0x14;
    std::size_t cnt = n < maxrec ? n : maxrec;
    std::vector<Buffer> out;
    for (std::size_t i = 0; i < cnt; ++i) {
        const std::uint8_t* r = page + 4 + i * 0x14;
        out.emplace_back(r, r + 0x14);
    }
    return out;
}

// --- hex --------------------------------------------------------------------
namespace {
const char* kHex = "0123456789abcdef";
}
std::string to_hex(const std::uint8_t* b, std::size_t n) {
    std::string s;
    s.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s.push_back(kHex[b[i] >> 4]);
        s.push_back(kHex[b[i] & 0xF]);
    }
    return s;
}
std::string to_hex(const Buffer& b) { return to_hex(b.data(), b.size()); }

}  // namespace drobo::esa
