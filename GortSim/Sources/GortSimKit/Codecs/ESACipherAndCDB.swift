//
//  ESACipherAndCDB.swift
//  GortKit (GortSim mirror)
//
//  Byte-exact port of DDService64d's ESA cipher, CDB builders, and GORTMGMT
//  47-byte TCP framing (reverse-engineered from DDService64d x86_64 via Ghidra).
//
//  NOTE(GortSim): this file is a verbatim mirror of
//  GortControl/GortKit/ESACipherAndCDB.swift so the simulator package builds
//  standalone. Keep the two in lockstep if either changes.
//

import Foundation

public enum ESAError: Error, Equatable, Sendable, LocalizedError {
    case truncatedData(expected: Int, actual: Int, context: String)
    case invalidHeader(pageCode: UInt8, subPage: UInt8, expectedSubPage: UInt8)
    case invalidGortMagic([UInt8])
    case gortLoginFailed(opcode: UInt8, status: UInt8)
    case gortStatusError(status: UInt8, sense: [UInt8])
    case writeBlockedInReadOnlyMode(operation: String)
    case invalidArgument(String)
    case networkError(String)

    public var errorDescription: String? {
        switch self {
        case let .truncatedData(expected, actual, context):
            return "\(context): expected at least \(expected) bytes, got \(actual)"
        case let .invalidHeader(pageCode, subPage, expectedSubPage):
            return String(format: "Invalid mode page header: got 0x%02x/0x%02x, expected 0x7a/0x%02x",
                          pageCode, subPage, expectedSubPage)
        case .invalidGortMagic:
            return "Invalid GORTMGMT frame signature"
        case let .gortLoginFailed(opcode, status):
            return String(format: "GORTMGMT login failed (opcode=0x%02x, status=0x%02x)", opcode, status)
        case let .gortStatusError(status, _):
            return String(format: "GORT command failed with status 0x%02x", status)
        case let .writeBlockedInReadOnlyMode(operation):
            return "Blocked '\(operation)': session is locked in Read-Only Safe Mode"
        case let .invalidArgument(message):
            return message
        case let .networkError(message):
            return "Network error: \(message)"
        }
    }
}

// MARK: - Big-Endian Wire Readers / Writers

@usableFromInline
enum Wire {
    @inlinable
    static func be16(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    @inlinable
    static func be16Signed(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> Int16 {
        Int16(bitPattern: be16(bytes, offset))
    }

    @inlinable
    static func be32(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    @inlinable
    static func be64(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for idx in 0..<8 {
            value = (value << 8) | UInt64(bytes[offset + idx])
        }
        return value
    }

    @inlinable
    static func putBE16(_ out: inout [UInt8], _ offset: Int, _ value: UInt16) {
        out[offset] = UInt8((value >> 8) & 0xFF)
        out[offset + 1] = UInt8(value & 0xFF)
    }

    @inlinable
    static func putBE32(_ out: inout [UInt8], _ offset: Int, _ value: UInt32) {
        out[offset] = UInt8((value >> 24) & 0xFF)
        out[offset + 1] = UInt8((value >> 16) & 0xFF)
        out[offset + 2] = UInt8((value >> 8) & 0xFF)
        out[offset + 3] = UInt8(value & 0xFF)
    }

    @inlinable
    static func putBE64(_ out: inout [UInt8], _ offset: Int, _ value: UInt64) {
        var v = value
        for idx in stride(from: 7, through: 0, by: -1) {
            out[offset + idx] = UInt8(v & 0xFF)
            v >>= 8
        }
    }

    // Append forms (grow the buffer) — used by page builders that assemble
    // byte-by-byte. putBE..(offset:) requires the buffer to be pre-sized.
    @inlinable
    static func appendBE16(_ out: inout [UInt8], _ value: UInt16) {
        out.append(UInt8((value >> 8) & 0xFF))
        out.append(UInt8(value & 0xFF))
    }

    @inlinable
    static func appendBE32(_ out: inout [UInt8], _ value: UInt32) {
        out.append(UInt8((value >> 24) & 0xFF))
        out.append(UInt8((value >> 16) & 0xFF))
        out.append(UInt8((value >> 8) & 0xFF))
        out.append(UInt8(value & 0xFF))
    }

    @inlinable
    static func appendBE64(_ out: inout [UInt8], _ value: UInt64) {
        for idx in stride(from: 7, through: 0, by: -1) {
            out.append(UInt8((value >> (UInt64(idx) * 8)) & 0xFF))
        }
    }

    @inlinable
    static func cString(_ bytes: UnsafeBufferPointer<UInt8>, _ offset: Int, maxLength: Int) -> String {
        let end = min(bytes.count, offset + maxLength)
        guard offset < end else { return "" }
        var len = 0
        while (offset + len) < end && bytes[offset + len] != 0 {
            len += 1
        }
        let slice = Array(bytes[offset..<(offset + len)])
        return String(decoding: slice, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    @inlinable
    static func ipv4String(_ hostOrderU32: UInt32) -> String {
        let a = (hostOrderU32 >> 24) & 0xFF
        let b = (hostOrderU32 >> 16) & 0xFF
        let c = (hostOrderU32 >> 8) & 0xFF
        let d = hostOrderU32 & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }
}

// MARK: - 1. Symmetric LCG XOR Cipher (simpleEncryptDecryptData @ 0x10004b3da)

public enum ESACipher {
    /// Symmetric XOR obfuscation used on iSCSI admin strings and CHAP secrets.
    /// Seed k0 = 0x74; k(n+1) = (k(n) * 13 + 0x5f) & 0xFF.
    public static func xor(_ data: Data) -> Data {
        var bytes = Array(data)
        xorInPlace(&bytes)
        return Data(bytes)
    }

    public static func xor(_ bytes: [UInt8]) -> [UInt8] {
        var copy = bytes
        xorInPlace(&copy)
        return copy
    }

    public static func xorInPlace(_ bytes: inout [UInt8], range: Range<Int>? = nil) {
        let targetRange = range ?? (0..<bytes.count)
        var k: UInt8 = 0x74
        for idx in targetRange {
            k = k &* 13 &+ 0x5f
            bytes[idx] ^= k
        }
    }
}

// MARK: - 2. Vendor SCSI CDB Builders (10-byte / 6-byte)

public enum ESACDB {
    public static let modePageCode: UInt8 = 0x7a
    public static let selectorCode: UInt8 = 0x3a

    /// MODE SENSE(10) — ModeSenseSCSIRequest @ 0x1000c5420 + getESAModePageObject @ 0x1000a312c
    /// [0]=0x5a [1]=0x08 [2]=0x3a [3]=subPage [4..6]=0 [7..8]=BE16(allocLen) [9]=0
    public static func modeSense10(subPage: UInt8, allocationLength: UInt16) -> [UInt8] {
        var cdb = [UInt8](repeating: 0, count: 10)
        cdb[0] = 0x5a
        cdb[1] = 0x08
        cdb[2] = selectorCode
        cdb[3] = subPage
        Wire.putBE16(&cdb, 7, allocationLength)
        return cdb
    }

    /// MODE SELECT(10) — ModeSelectSCSIRequest @ 0x1000c5500 + setESAModePageObject @ 0x1000a3266
    /// [0]=0x55 [1]=0x01(SP) [2]=0x3a [3]=subPage [4..6]=0 [7..8]=BE16(length) [9]=0
    public static func modeSelect10(subPage: UInt8, payloadLength: UInt16) -> [UInt8] {
        var cdb = [UInt8](repeating: 0, count: 10)
        cdb[0] = 0x55
        cdb[1] = 0x01
        cdb[2] = selectorCode
        cdb[3] = subPage
        Wire.putBE16(&cdb, 7, payloadLength)
        return cdb
    }

    /// Vendor System Operation (0xea) — ESASystemOperationRequest @ 0x1000c56e4
    /// [0]=0xea [1]=0x10 [2]=(isDataIn ? 0x80 : 0x00) [3]=opcode [4]=sequence
    /// [5]=0x00 [6]=0x21 [7..8]=BE16(length) [9]=subParam
    public static func systemOperation(
        opcode: UInt8,
        sequence: UInt8,
        length: UInt16,
        isDataIn: Bool = false,
        flags: UInt8 = 0x21,
        controlByte: UInt8 = 0
    ) -> [UInt8] {
        var cdb = [UInt8](repeating: 0, count: 10)
        cdb[0] = 0xea
        cdb[1] = 0x10
        cdb[2] = isDataIn ? 0x80 : 0x00
        cdb[3] = opcode
        cdb[4] = sequence
        cdb[5] = 0x00
        cdb[6] = flags
        Wire.putBE16(&cdb, 7, length)
        cdb[9] = controlByte
        return cdb
    }

    /// Standard / VPD INQUIRY (6-byte) — InquirySCSIRequest / VPDInquirySCSIRequest
    public static func inquiry6(vpdPage: UInt8? = nil, allocationLength: UInt16 = 0x60) -> [UInt8] {
        var cdb = [UInt8](repeating: 0, count: 6)
        cdb[0] = 0x12
        if let vpdPage {
            cdb[1] = 0x01 // EVPD
            cdb[2] = vpdPage
        }
        Wire.putBE16(&cdb, 3, allocationLength)
        return cdb
    }
}

// MARK: - 3. GORTMGMT 47-Byte TCP Framing (B810i / B1200i EMP Port 5001)

/// Verified from ESAMgmtServer::Login @ 0x100080832, NETSCSISession::DataIn @ 0x1000b52ba,
/// and NETSCSISession::DataOut @ 0x1000b55ca.
public enum GortProtocol {
    public static let magic: [UInt8] = Array("GORTMGMT".utf8)
    public static let headerSize = 47 // 0x2f bytes
    public static let managementPort: UInt16 = 5001 // 0x1389
    public static let discoveryPort: UInt16 = 5002 // 0x138a

    public enum Direction: UInt8, Sendable {
        case login = 0x00
        case dataOut = 0x01
        case dataIn = 0x02
    }

    public struct ResponseHeader: Equatable, Sendable {
        public let opcode: UInt8
        public let version: UInt8
        public let status: UInt8
        public let totalTransferLength: UInt32
        public let senseLength: UInt32

        public var dataLength: Int {
            max(0, Int(totalTransferLength) - Int(senseLength))
        }
    }

    /// Builds the client login packet sent immediately on connecting to TCP 5001.
    /// Format verified from ESAMgmtServer::Login @ 0x100080832:
    ///   47-byte header + NUL-terminated clientID string (total = clientID.utf8.count + 0x30).
    ///   [0..7]="GORTMGMT" [8]=0x00 [9]=0x01 [15..18]=BE32(strLen+1) [19..22]=BE32(strLen+1)
    ///   [47..]=clientID + 0x00
    public static func makeLoginRequest(clientID: String) -> Data {
        let idBytes = Array(clientID.utf8)
        let strLenWithNul = UInt32(idBytes.count + 1)
        var buf = [UInt8](repeating: 0, count: headerSize + idBytes.count + 1)
        buf.replaceSubrange(0..<8, with: magic)
        buf[8] = 0x00
        buf[9] = 0x01
        Wire.putBE32(&buf, 0x0f, strLenWithNul)
        Wire.putBE32(&buf, 0x13, strLenWithNul)
        buf.replaceSubrange(headerSize..<(headerSize + idBytes.count), with: idBytes)
        buf[headerSize + idBytes.count] = 0x00
        return Data(buf)
    }

    /// Generates a client ID matching ESAMgmtServer::GetClientID @ 0x100080652 ("%s%d.%010lu").
    public static func makeClientID(
        hostName: String = ProcessInfo.processInfo.hostName,
        sessionNumber: Int = 1,
        randomSeed: UInt32 = UInt32.random(in: 1...999_999_999)
    ) -> String {
        let cleanHost = hostName.isEmpty ? "inserthostnamehere" : hostName
        return String(format: "%@%d.%010lu", cleanHost, sessionNumber, UInt(randomSeed))
    }

    /// Validates the 47-byte login response header (expects magic "GORTMGMT", opcode 0x80, status 0x00).
    public static func parseLoginResponse(_ header: Data) throws -> ResponseHeader {
        let parsed = try parseResponseHeader(header)
        guard parsed.opcode == 0x80, parsed.status == 0x00 else {
            throw ESAError.gortLoginFailed(opcode: parsed.opcode, status: parsed.status)
        }
        return parsed
    }

    /// Builds a 47-byte Data-In request frame (NETSCSISession::DataIn @ 0x1000b52ba).
    public static func makeDataInRequest(
        cdb: [UInt8],
        expectedDataLength: UInt32,
        maxSenseLength: UInt32 = 0x20
    ) -> Data {
        var buf = [UInt8](repeating: 0, count: headerSize)
        buf.replaceSubrange(0..<8, with: magic)
        buf[8] = 0x03
        buf[9] = 0x01
        buf[12] = Direction.dataIn.rawValue
        Wire.putBE32(&buf, 0x13, expectedDataLength)
        Wire.putBE32(&buf, 0x1b, maxSenseLength)
        let copyLen = min(16, cdb.count)
        for i in 0..<copyLen {
            buf[0x1f + i] = cdb[i]
        }
        return Data(buf)
    }

    /// Builds a 47-byte + payload Data-Out request frame (NETSCSISession::DataOut @ 0x1000b55ca).
    public static func makeDataOutRequest(cdb: [UInt8], payload: Data) -> Data {
        var buf = [UInt8](repeating: 0, count: headerSize + payload.count)
        buf.replaceSubrange(0..<8, with: magic)
        buf[8] = 0x03
        buf[9] = 0x01
        buf[12] = Direction.dataOut.rawValue
        Wire.putBE32(&buf, 0x0f, UInt32(payload.count))
        let copyLen = min(16, cdb.count)
        for i in 0..<copyLen {
            buf[0x1f + i] = cdb[i]
        }
        if !payload.isEmpty {
            buf.replaceSubrange(headerSize..<(headerSize + payload.count), with: payload)
        }
        return Data(buf)
    }

    /// Parses any 47-byte GORTMGMT response header (pshufb BE32 swap on [0x0f..0x1e]).
    public static func parseResponseHeader(_ raw: Data) throws -> ResponseHeader {
        guard raw.count >= headerSize else {
            throw ESAError.truncatedData(expected: headerSize, actual: raw.count, context: "GORTMGMT header")
        }
        return try raw.withUnsafeBytes { rawBuf in
            let b = rawBuf.bindMemory(to: UInt8.self)
            let sig = Array(b[0..<8])
            guard sig == magic else {
                throw ESAError.invalidGortMagic(sig)
            }
            return ResponseHeader(
                opcode: b[8],
                version: b[9],
                status: b[8] == 0x83 ? b[11] : b[10],
                totalTransferLength: Wire.be32(b, 0x0f),
                senseLength: Wire.be32(b, 0x1b)
            )
        }
    }
}
