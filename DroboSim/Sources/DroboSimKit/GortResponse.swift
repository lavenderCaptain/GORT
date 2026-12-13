//
//  GortResponse.swift
//  DroboSimKit
//
//  Byte-exact GORTMGMT (TCP 5001) response framing — the *server* side.
//
//  Derived from the iscsiTgt decompiles in device_behavior_spec.md §2:
//
//    * Login response      — `EMPDConnection::SendResponse` @ 0x9a6f0:
//                            47-byte header, opcode 0x80, version 0x01, status.
//    * CDB data response   — `EMPDConnection::DoHandleSCSIResp` @ 0x9a9fc:
//                            47-byte header, opcode 0x83, version 0x01, status,
//                            totalTransferLength @ 0x0f, residual @ 0x17,
//                            senseLength @ 0x1b, then sense bytes then data bytes.
//
//  The client parser is `GortProtocol.parseResponseHeader` (copied codec), which
//  reads total @ 0x0f and sense @ 0x1b — these builders are byte-compatible with
//  it. A naive impl that reuses the login opcode 0x80 for CDB data responses is
//  byte-WRONG; the device uses 0x83.
//

import Foundation

public enum GortResponse {

    /// GORTMGMT response opcodes (byte 8 of the 47-byte header).
    public enum Opcode: UInt8 {
        case heartbeat = 0x08 // TCP 5003 periodic heartbeat
        case login = 0x80     // login + no-data / error responses
        case dataIn = 0x83    // CDB data-in responses (MODE SENSE, INQUIRY, …)
    }

    /// Builds the 47-byte login response header.
    /// `status`: 0x00 ok, 0x04 invalid request, 0x0a add-connection failed.
    public static func login(status: UInt8 = 0) -> Data {
        var buf = [UInt8](repeating: 0, count: GortProtocol.headerSize)
        buf.replaceSubrange(0..<8, with: GortProtocol.magic)
        buf[8] = Opcode.login.rawValue
        buf[9] = 0x01
        buf[10] = status
        return Data(buf)
    }

    /// Builds the 47-byte heartbeat frame (`HBConnection::SendResponse(8, 0, ...)`).
    public static func heartbeat() -> Data {
        var buf = [UInt8](repeating: 0, count: GortProtocol.headerSize)
        buf.replaceSubrange(0..<8, with: GortProtocol.magic)
        buf[8] = Opcode.heartbeat.rawValue
        buf[9] = 0x01
        return Data(buf)
    }

    /// Builds a 47-byte CDB data-in response header + trailing bytes.
    ///
    /// - Parameter data:       the response payload (e.g. a mode page). May be empty.
    /// - Parameter expectedLen: the expected data length the client requested
    ///                          (CDB/`0x13`); used to compute the residual field.
    /// - Parameter sense:      fixed-format sense bytes (14 — the firmware's exact
    ///                         layout, see CdbDispatcher.sense), empty for GOOD.
    /// - Parameter status:     0 for GOOD; 2 when a sense key is set.
    ///
    /// Wire order (matches `DoHandleSCSIResp`): 47-byte header, then sense bytes
    /// (if any), then data bytes.
    public static func cdb(
        data: [UInt8],
        expectedLen: UInt32,
        sense: [UInt8] = [],
        status: UInt8? = nil
    ) -> Data {
        let st = status ?? (sense.isEmpty ? 0 : 2)
        let total = UInt32(data.count + sense.count)
        let residual = expectedLen > UInt32(data.count) ? expectedLen - UInt32(data.count) : 0

        var buf = [UInt8](repeating: 0, count: GortProtocol.headerSize)
        buf.replaceSubrange(0..<8, with: GortProtocol.magic)
        buf[8] = Opcode.dataIn.rawValue        // 0x83
        buf[9] = 0x01                          // version
        buf[10] = 0                            // reserved
        buf[11] = st                           // status
        Wire.putBE32(&buf, 0x0f, total)        // totalTransferLength
        Wire.putBE32(&buf, 0x17, residual)     // residual (expected - returned)
        Wire.putBE32(&buf, 0x1b, UInt32(sense.count)) // senseLength
        if !sense.isEmpty { buf.append(contentsOf: sense) }
        if !data.isEmpty { buf.append(contentsOf: data) }
        return Data(buf)
    }

    /// Convenience: a GOOD, no-data response (e.g. TEST UNIT READY, MODE SELECT).
    public static func good(expectedLen: UInt32 = 0) -> Data {
        cdb(data: [], expectedLen: expectedLen)
    }
}
