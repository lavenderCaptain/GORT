//
//  SimEngine.swift
//  DroboSimKit
//
//  The simulator's brain: owns the device state and turns GORTMGMT request
//  frames into byte-exact response frames. The TCP server (main.swift) and the
//  byte-tests both drive this, so the protocol logic is testable without sockets.
//

import Foundation

public final class SimEngine {
    public var state: SimDeviceState
    public private(set) var currentClient: String?

    public init(state: SimDeviceState = SimDeviceState()) {
        self.state = state
    }

    private static let header = GortProtocol.headerSize

    // MARK: Login (first frame on the socket)

    /// `frame` = 47-byte header + NUL-terminated clientID.
    /// Returns the 47-byte login response.
    public func handleLogin(_ frame: Data) -> Data {
        let hdr = Array(frame.prefix(Self.header))
        guard hdr.count >= Self.header,
              Array(hdr[0..<8]) == GortProtocol.magic,
              hdr[8] == 0x00
        else {
            return GortResponse.login(status: 0x04)
        }
        // NOTE: read inside `withUnsafeBufferPointer`. The alternative
        // `let buf = UnsafeBufferPointer(start: hdr, ...)` pins the array only
        // for the duration of the initializer call (compiler warning
        // #TemporaryPointers); holding the pointer and reading it later is UB
        // that silently returns garbage under -O (release builds) — it flakily
        // corrupted the clientID length and rejected valid logins.
        let idLen = hdr.withUnsafeBufferPointer { Int(Wire.be32($0, 0x0f)) }
        guard idLen <= 0xff else { return GortResponse.login(status: 0x04) }
        let idBytes = Array(frame.dropFirst(Self.header).prefix(idLen))
        let id = String(decoding: idBytes.filter { $0 != 0 }, as: UTF8.self)
        guard id.contains(".") else { return GortResponse.login(status: 0x04) }
        currentClient = id
        return GortResponse.login(status: 0x00)
    }

    // MARK: CDB command (subsequent frames)

    /// `header` = 47-byte command header; `payload` = dataOut payload (may be empty).
    /// Returns the CDB response (47-byte header [+ sense][+ data]).
    public func handleCdb(header: Data, payload: Data) -> Data {
        let hdr = Array(header.prefix(Self.header))
        guard hdr.count >= Self.header,
              Array(hdr[0..<8]) == GortProtocol.magic
        else {
            return GortResponse.login(status: 0x04)
        }
        guard hdr[8] == 0x03 else { return GortResponse.login(status: 0x04) }

        let direction = hdr[12]
        let cdb = Array(hdr[0x1f..<0x2f]) // 16 bytes at [0x1f]

        var st = state
        let result = CdbDispatcher.dispatch(cdb: cdb, payload: Array(payload), state: &st)
        state = st

        // Same dangling-pointer note as handleLogin: read inside the closure.
        let expected: UInt32 = (direction == 2)
            ? hdr.withUnsafeBufferPointer { Wire.be32($0, 0x13) }
            : 0
        return GortResponse.cdb(data: result.data, expectedLen: expected, sense: result.sense)
    }
}
