// ---------------------------------------------------------------------------
// test_esa.cpp -- conformance tests for drobo::esa.
// Mirrors the self-tests in analysis/esacipher.py. These must pass
// byte-for-byte; they are the conformance contract for the C++ core.
// ---------------------------------------------------------------------------

#include "drobo/esa.hpp"

#include <cstdio>
#include <string>

using namespace drobo::esa;

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { std::printf("  ok  %s\n", msg); } \
    else      { std::printf("FAIL  %s\n", msg); ++g_fail; } \
} while (0)

#define CHECK_EQ(a, b, msg) do { \
    auto _a = (a); auto _b = (b); \
    if (_a == _b) { std::printf("  ok  %s\n", msg); } \
    else { std::printf("FAIL  %s  (%s != %s)\n", msg, #a, #b); ++g_fail; } \
} while (0)

int main() {
    std::printf("== drobo::esa conformance tests ==\n");

    // 1. cipher round-trip (symmetry)
    {
        const std::string plain = "iq.20100-001";
        Buffer enc = esa_xor(plain);
        Buffer dec = esa_xor(enc);
        CHECK(std::string(reinterpret_cast<const char*>(dec.data()), dec.size()) == plain,
              "cipher round-trip (symmetric)");
    }

    // 2. ESAiSCSIAdmin
    {
        Buffer a = admin_generate("iq2010", "initiatorA");
        CHECK_EQ(a[0], (int)0x7a, "admin: page code 0x7a");
        CHECK_EQ(a[1], (int)0x12, "admin: sub page 0x12");
        CHECK_EQ((a[2] << 8) | a[3], (int)0x208, "admin: length 0x208");
        auto [na, nb] = admin_parse(a.data(), a.size());
        CHECK(na == "iq2010" && nb == "initiatorA", "admin: name round-trip");
    }

    // 3. ESASetCHAP
    {
        Buffer c = chap_generate("secret123");
        auto p = chap_parse(c.data(), c.size());
        CHECK(p.secret == "secret123" && p.flag == 1, "chap: secret + flag round-trip");
        CHECK_EQ(c[1], (int)0x0a, "chap: sub page 0x0a");
    }

    // 4. ESALUNMappingInfo
    {
        Buffer m = lunmap_generate(5, 0x1234, "VolA");
        auto p = lunmap_parse(m.data(), m.size());
        CHECK(p.lunid == 5 && p.index == 0x1234 && p.name == "VolA", "lunmap: round-trip");
    }

    // 5. ESALUNInfo list
    {
        Buffer rec = lun_record(3, 0x123456789ABCull, 0xDEADBEEFull);
        Buffer li = luninfo_generate({rec});
        auto v = lut_parse(li.data(), li.size());
        CHECK(v.size() == 1 && v[0].lunid == 3 &&
              v[0].capacity == 0x123456789ABCull && v[0].extra == 0xDEADBEEFull,
              "luninfo: record round-trip");
    }

    // 6. CDB builders (exact hex, from the Python self-test output)
    {
        CHECK(to_hex(mode_select_cdb(0x12, 0x208)) == "55013a12000000020800", "MODE SELECT CDB");
        CHECK(to_hex(mode_sense_cdb(0x12, 0x200))  == "5a083a12000000020000", "MODE SENSE CDB");
        CHECK(to_hex(esa_sysop_cdb(0x0d, 1, 0))    == "ea10000d010021000000", "SYSOP CDB (0x0d)");
        CHECK(std::string(sysop_name(0x17)) == "ESA_SYSOPID_POWER_OFF_ESA", "sysop name 0x17");
    }

    // 7. event log
    {
        Buffer ev = {0, 0x80, 0x00, 12, 0x00, 7};
        ev.insert(ev.end(), {0x03, 0x01, 'a', 'b'});
        ev.insert(ev.end(), {0x01, 0x01});
        auto p = event_log_parse(ev.data(), ev.size());
        CHECK(p.recs.size() == 2 && p.recs[0].type == 1 &&
              std::string(p.recs[0].data.begin(), p.recs[0].data.end()) == "ab",
              "event log: two records parsed");
    }

    // 8. snapshot list
    {
        Buffer snap = {0x7a, 0x10, 0x00, 2};
        for (int i = 0; i < 0x14; ++i) snap.push_back(0x11);
        for (int i = 0; i < 0x14; ++i) snap.push_back(0x22);
        auto v = snapshot_list_parse(snap.data(), snap.size());
        CHECK(v.size() == 2 && v[0][0] == 0x11 && v[1][0] == 0x22, "snapshot: 2 records x 0x14");
    }

    // 9. catalog sanity
    {
        auto& cat = page_catalog();
        CHECK(cat.size() >= 30, "catalog: >= 30 sub-pages");
        CHECK(cat.at(0x07).record_stride == 0x13 && cat.at(0x07).header_len == 5,
              "catalog: 0x07 = ESALUNInfo2 list(5, 0x13)");
        CHECK(std::string(cat.at(0x35).cls) == "ESASlotInfo2", "catalog: 0x35 = ESASlotInfo2");
        CHECK(cat.at(0x12).size == 0xc0, "catalog: 0x12 size 0xc0");
    }

    std::printf("\n%s (%d failure%s)\n",
                g_fail ? "RESULT: FAIL" : "RESULT: ALL PASSED",
                g_fail, g_fail == 1 ? "" : "s");
    return g_fail ? 1 : 0;
}
