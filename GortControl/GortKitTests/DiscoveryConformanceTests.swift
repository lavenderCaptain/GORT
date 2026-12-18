//
//  DiscoveryConformanceTests.swift
//  GortKitTests
//
//  Unit tests for the UDP 5002 DRINETTM discovery path:
//  - the 306-byte broadcast probe layout (NetBroadcastThread builder,
//    verified from the DDService64d decompilation), and
//  - the response parser, pinned to the documented 16-byte DRINETTM header
//    (analysis/tm_socket_protocol_ref.md §4) with a serial-extraction fallback.
//
//  Note: the probe layout is verified against the vendor binary; the *response*
//  layout is a best-effort reconstruction — DiscoveryHit.rawHex retains live
//  responder bytes so the first real scan can pin it byte-for-byte.
//

import Foundation
import Testing
@testable import GortKit

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

struct DiscoveryConformanceTests {

    @Test("306-byte DRINETTM probe: magic, local IP, flags, service ID, initiator, zero tail")
    func probeExactByteShape() {
        let probe = GortDiscovery.makeBroadcastProbe(localIPv4: 0xC0A80203) // 192.168.2.3 host-order
        let b = Array(probe)
        #expect(b.count == 0x132)
        #expect(hex(Data(b[0..<8])) == "4452494e4554544d") // "DRINETTM"
        #expect(hex(Data(b[8..<12])) == "c0a80203")        // local IPv4, BE32
        #expect(hex(Data(b[12..<14])) == "0001")           // BE16 flag = 1
        #expect(hex(Data(b[14..<18])) == "00000036")       // BE32 0x36
        #expect(String(decoding: b[0x12..<(0x12 + "GortControl-macOS".count)], as: UTF8.self) == "GortControl-macOS")
        let initiator = "iqn.2026-11.com.gortcontrol:discovery"
        #expect(String(decoding: b[0x32..<(0x32 + initiator.count)], as: UTF8.self) == initiator)
        #expect(b.suffix(0x132 - (0x32 + initiator.count)).allSatisfy { $0 == 0 }) // zero-filled tail
    }

    @Test("DRINETTM-framed discovery response: header parsed, serial extracted from payload")
    func framedResponseParsing() {
        var resp = [UInt8](repeating: 0, count: 16)
        resp.replaceSubrange(0..<8, with: Array("DRINETTM".utf8))
        resp[8] = 0x01
        resp[9] = 0x00
        let payload = Array("DRA184801C00172".utf8)
        Wire.putBE32(&resp, 12, UInt32(payload.count))
        resp.append(contentsOf: payload)

        let hit = GortDiscovery.parseDiscoveryResponse(Data(resp), sourceAddress: "192.168.2.3")
        #expect(hit.isDRINETTMFramed == true)
        #expect(hit.opcode == 0x01)
        #expect(hit.serialOrName == "DRA184801C00172")
        #expect(hit.sourceAddress == "192.168.2.3")
        #expect(!hit.rawHex.isEmpty)
    }

    @Test("DRINETTM-framed response with declared length larger than datagram: clamps, does not crash")
    func overlongLengthFieldClamps() {
        var resp = [UInt8](repeating: 0, count: 16)
        resp.replaceSubrange(0..<8, with: Array("DRINETTM".utf8))
        resp[8] = 0x01
        Wire.putBE32(&resp, 12, 0xFFFF_FFFF) // absurd declared length
        let hit = GortDiscovery.parseDiscoveryResponse(Data(resp), sourceAddress: "10.0.0.7")
        #expect(hit.isDRINETTMFramed == true)
        #expect(hit.serialOrName == "") // nothing in the (empty) payload
    }

    @Test("Non-DRINETTM response falls back to raw payload serial scan")
    func rawFallbackParsing() {
        let raw = Data("hello DRA184801C00172 tail".utf8)
        let hit = GortDiscovery.parseDiscoveryResponse(raw, sourceAddress: "10.0.0.9")
        #expect(hit.isDRINETTMFramed == false)
        #expect(hit.serialOrName == "DRA184801C00172")
    }

    @Test("Serial extractor matches live B810i and simulator serial shapes, rejects garbage")
    func serialExtraction() {
        #expect(GortDiscovery.extractSerial(from: Data("x DRA184801C00172 y".utf8)) == "DRA184801C00172")
        #expect(GortDiscovery.extractSerial(from: Data("DRB162801A00429".utf8)) == "DRB162801A00429")
        #expect(GortDiscovery.extractSerial(from: Data("no serial here".utf8)) == "")
    }

    @Test("IPv4 dotted-quad <-> host-order conversion round-trips")
    func ipConversion() {
        #expect(GortDiscovery.ipStringToUInt32("192.168.2.3") == 0xC0A80203)
        #expect(GortDiscovery.ipStringToUInt32("255.255.255.255") == 0xFFFFFFFF)
        #expect(GortDiscovery.ipStringToUInt32("not-an-ip") == nil)
        #expect(GortDiscovery.ipStringToUInt32("1.2.3") == nil)
        #expect(GortDiscovery.ipStringToUInt32("1.2.3.999") == nil)
    }

    @Test("GORTMGMT 310-byte TCP callback parser extracts serial and portal IP")
    func gortCallbackParsing() {
        var pkt = [UInt8](repeating: 0, count: 310)
        pkt.replaceSubrange(0..<8, with: Array("GORTMGMT".utf8))
        let ser = Array("drb810e01c00001".utf8)
        pkt.replaceSubrange(0x0d..<(0x0d + ser.count), with: ser)
        pkt.replaceSubrange(0x11a..<0x11e, with: [192, 168, 2, 105])
        let hit = GortDiscovery.parseGortCallback(Data(pkt), fallbackAddress: "127.0.0.1")
        #expect(hit != nil)
        #expect(hit?.serialOrName == "DRB810E01C00001")
        #expect(hit?.sourceAddress == "192.168.2.105")
        #expect(GortDiscovery.isSimulatorSerial("DRB810E01C00001") == true)
        #expect(GortDiscovery.isSimulatorSerial("DRA184801C00172") == false)
    }

    @Test("consolidateHits merges dual-NIC portals and drops 127.0.0.1 alias in favor of LAN IP")
    func consolidateDualNicAndLoopback() {
        let nic2 = GortDiscovery.DiscoveryHit(
            sourceAddress: "192.168.2.4",
            serialOrName: "DRA184801C00172",
            deviceName: "Whitehorse",
            isDRINETTMFramed: false,
            opcode: 0x01,
            rawHex: ""
        )
        let nic1 = GortDiscovery.DiscoveryHit(
            sourceAddress: "192.168.2.3",
            serialOrName: "DRA184801C00172",
            deviceName: "",
            isDRINETTMFramed: false,
            opcode: 0x01,
            rawHex: ""
        )
        let consolidated = GortDiscovery.consolidateHits([nic2, nic1], preferredHost: "192.168.2.3")
        #expect(consolidated.count == 1)
        #expect(consolidated[0].sourceAddress == "192.168.2.3")
        #expect(consolidated[0].deviceName == "Whitehorse")
        #expect(consolidated[0].alternateAddresses == ["192.168.2.4"])
    }

    @Test("tcpPortOpen returns false quickly on unreachable localhost port")
    func tcpPortOpenClosedPort() {
        #expect(GortDiscovery.tcpPortOpen(host: "127.0.0.1", port: 59998, timeoutMs: 100) == false)
    }
}
