#pragma once
// ---------------------------------------------------------------------------
// drobo::esa -- Drobo "ESA" admin-plane protocol engine (byte-exact).
//
// C++ core of the Drobo local-management replacement. Every function here is a
// direct port of the byte-for-byte reference in analysis/esacipher.py, which
// is itself grounded in Ghidra decompilation of DDService64d (see the per-
// function provenance comments). Nothing is guessed: CDB layouts, sizes,
// field offsets, and the cipher are copied from the decompiled C.
//
// The test suite (core/test/test_esa.cpp) mirrors the Python self-tests and
// must pass byte-for-byte. That is the conformance contract.
// ---------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace drobo::esa {

using Buffer = std::vector<std::uint8_t>;

// ===========================================================================
// 1. CIPHER  --  simpleEncryptDecryptData @ 0x10004b3da
//     void simpleEncryptDecryptData(char *data, int len){
//         if (len>0){ byte k=0x74; do { k = k*13 + 0x5f; *data++ ^= k; } while(--len); } }
//     Symmetric XOR. Keystream LCG: k0=0x74, k(n+1)=(k(n)*13+0x5f) & 0xFF.
//     No secret key -> trivially (and intentionally) reversible.
// ===========================================================================
void esa_xor_inplace(std::uint8_t* data, std::size_t len);
Buffer esa_xor(const std::uint8_t* data, std::size_t len);
inline Buffer esa_xor(const Buffer& v)   { return esa_xor(v.data(), v.size()); }
inline Buffer esa_xor(const std::string& s) {
    return esa_xor(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}

// ===========================================================================
// 2. MODE-PAGE HEADER  --  confirmed by ESALUNMappingInfo::parse @ 0x1000a1468
//    (validates page code==0x7a and sub-page==0x15)
//      [0]=0x7a  [1]=sub_page  [2..3]=BE16 size  [4]=enabled(0x01)  [5:]=payload
// ===========================================================================
constexpr std::uint8_t PAGE_CODE = 0x7a;

// ===========================================================================
// 3. VERIFIED CATALOG  --  getSubPageType() + calculateModePageSize() + parse()
//    loop geometry, cross-checked with the kext 1.9.1 getESAModePage switch.
//    kind: "get" | "set" | "list";  size 0 = variable/list.
//    For lists: header_len = header bytes before records, stride -1 = variable.
// ===========================================================================
struct PageSpec {
    const char* cls;
    std::uint16_t size;
    const char*  kind;
    int          header_len;   // list pages only
    int          record_stride;// list pages only (-1 = variable)
};
const std::unordered_map<std::uint8_t, PageSpec>& page_catalog();

// ===========================================================================
// 4. SYSOP OPCODES  --  0xea vendor CDB, from DDService64d call sites.
// ===========================================================================
const std::unordered_map<std::uint8_t, const char*>& sysop_opcodes();
const char* sysop_name(std::uint8_t opcode);

// ===========================================================================
// 5. ESAiSCSIAdmin  (sub-page 0x12 / 0x14)  generate @ 0x1000a12d6
//    min len 0xa2. payload: [5..0x55] field A (0x51 B, XOR), [0x56..0xa6] field B.
//    sub-page = 0x12 normally, 0x14 when flag this[0xad] is set.
// ===========================================================================
Buffer admin_generate(const std::string& name_a, const std::string& name_b,
                      std::uint8_t sub_page = 0x12);
std::pair<std::string, std::string> admin_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// 6. ESASetCHAP  (sub-page 0x0a)  generate @ 0x1000a166a  parse @ 0x1000a1602
//    min len 0x12. [4]=0x01 [5]=flag [6..0x16]=0x11-byte secret (XOR).
// ===========================================================================
Buffer chap_generate(const std::string& secret, std::uint8_t flag = 1);
struct Chap { std::string secret; std::uint8_t flag = 0; };
Chap chap_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// 7. ESALUNMappingInfo (sub-page 0x15)  generate @ 0x1000a14fc  parse @ 0x1000a1468
//    min len 3. [4]=0x01 [5]=lunid [6..7]=BE16 index [8..0x20]=25-byte name.
// ===========================================================================
Buffer lunmap_generate(int lunid, std::uint16_t index, const std::string& name);
struct LunMap { int lunid = 0; std::uint16_t index = 0; std::string name; };
LunMap lunmap_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// 8. ESALUNInfo (0x04) / ESALUNInfo2 (0x07)  -- list of 0x13-byte records.
//    header: [4]=N, records from 5.  Record: [0..1]=BE16(rec-2) [2]=lunid
//    [3..10]=BE64 capacity [0xb..0x12]=BE64 extra.
// ===========================================================================
Buffer lun_record(int lunid, std::uint64_t capacity, std::uint64_t extra);
Buffer luninfo_generate(const std::vector<Buffer>& records, std::uint8_t sub_page = 0x04);
struct LunRec { int lunid = 0; std::uint64_t capacity = 0; std::uint64_t extra = 0; };
std::vector<LunRec> lut_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// 9. CDB BUILDERS
// ===========================================================================
// MODE SELECT(10) 0x55  (ModeSelectSCSIRequest ctor @ 0x1000c5500)
Buffer mode_select_cdb(std::uint8_t sub_page, std::uint16_t length);
// MODE SENSE(10) 0x5a   (getESAModePageObject @ 0x1000a312c)
Buffer mode_sense_cdb(std::uint8_t sub_page, std::uint16_t alloc_len);
// ESA system-operation 0xea (ctor @ 0x1000c56e4, sendSystemOperation @ 0x1000a33cc)
Buffer esa_sysop_cdb(std::uint8_t opcode, std::uint8_t seq, std::uint16_t length,
                     int req_type = 1);

// ===========================================================================
// 10. EVENT LOG (sub-page 0x80)  -- ESAEventMessages::parse @ 0x1000a0ea2
//     min len 6. L=BE16@+2 (page-size field; gate 6 < L+4; bound off < L+4, total).
//     hdr2=BE16@+4. records from 6: rec_len=b[off]+1, type=b[off+1]
//     (1 => ESAStateChange, 0x10-byte struct), data=b[off+2 : off+rec_len].
// ===========================================================================
struct EventRec { std::uint8_t type = 0; Buffer data; };
struct EventLog { std::uint16_t hdr2 = 0; std::vector<EventRec> recs; };
EventLog event_log_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// 11. SNAPSHOT LIST (sub-page 0x10)  -- ESASnapshotInfo::parse @ 0x1000a08f6
//     min len 4. [2..3]=BE16 count, records from 4, stride 0x14 (struct 0x18).
// ===========================================================================
std::vector<Buffer> snapshot_list_parse(const std::uint8_t* page, std::size_t len);

// ===========================================================================
// hex helpers (for tests / debugging / logs)
// ===========================================================================
std::string to_hex(const Buffer& b);
std::string to_hex(const std::uint8_t* b, std::size_t n);

}  // namespace drobo::esa
