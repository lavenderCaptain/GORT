//
//  SimEngine.swift
//  GortSimKit
//
//  The simulator's brain: owns the device state, virtual disk backing store,
//  and optional JSON persistence. Turns GORTMGMT (5001) and iSCSI (3260) requests
//  into byte-exact responses. Thread-safe across management, discovery,
//  heartbeat, iSCSI, and control servers.
//

import Foundation

public final class SimEngine: @unchecked Sendable {
    private let lock = NSLock()
    public var state: SimDeviceState
    public let diskStore: VirtualDiskStore
    public let stateFileURL: URL?
    public private(set) var currentClient: String?

    public init(
        state: SimDeviceState = SimDeviceState(),
        diskStore: VirtualDiskStore = VirtualDiskStore(),
        stateFileURL: URL? = nil
    ) {
        self.state = state
        self.diskStore = diskStore
        self.stateFileURL = stateFileURL
    }

    private static let header = GortProtocol.headerSize

    /// Runs a synchronized read/modify block against `state`, persisting if `stateFileURL` is set.
    @discardableResult
    public func withState<T>(_ body: (inout SimDeviceState) -> T) -> T {
        lock.lock()
        let before = state
        let out = body(&state)
        let changed = state != before
        let snapshot = state
        lock.unlock()
        if changed, let url = stateFileURL {
            try? snapshot.save(to: url)
        }
        return out
    }

    public func snapshotState() -> SimDeviceState {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    public var rebootGeneration: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return state.rebootCount
    }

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
        let idLen = hdr.withUnsafeBufferPointer { Int(Wire.be32($0, 0x0f)) }
        guard idLen <= 0xff else { return GortResponse.login(status: 0x04) }
        let idBytes = Array(frame.dropFirst(Self.header).prefix(idLen))
        let id = String(decoding: idBytes.filter { $0 != 0 }, as: UTF8.self)
        guard id.contains(".") else { return GortResponse.login(status: 0x04) }
        lock.lock()
        currentClient = id
        lock.unlock()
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

        let result = withState { st in
            CdbDispatcher.dispatch(cdb: cdb, payload: Array(payload), state: &st, diskStore: diskStore)
        }

        let expected: UInt32 = (direction == 2)
            ? hdr.withUnsafeBufferPointer { Wire.be32($0, 0x13) }
            : 0
        return GortResponse.cdb(data: result.data, expectedLen: expected, sense: result.sense)
    }

    /// Executes a SCSI CDB on behalf of an iSCSI (port 3260) target session for a specific LUN.
    public func handleISCSICdb(cdb: [UInt8], payload: [UInt8], lun: UInt16) -> CdbResult {
        withState { st in
            CdbDispatcher.dispatch(cdb: cdb, payload: payload, state: &st, diskStore: diskStore, lunOverride: lun)
        }
    }

    // MARK: iSCSI initiator tracking (surfaces in 0x83 getLUNsInfoEx2)

    public func registerInitiator(lunID: UInt8, iqn: String, ip: String) {
        withState { st in
            var list = st.activeInitiators[lunID] ?? []
            let entry = SimInitiatorSession(iqn: iqn, ip: ip)
            if !list.contains(entry) {
                list.append(entry)
                st.activeInitiators[lunID] = list
                st.recordEvent(type: 0x20, state: lunID)
            }
        }
    }

    public func unregisterInitiator(lunID: UInt8, iqn: String, ip: String) {
        withState { st in
            guard var list = st.activeInitiators[lunID] else { return }
            let before = list.count
            list.removeAll { $0.iqn == iqn && $0.ip == ip }
            if list.isEmpty {
                st.activeInitiators.removeValue(forKey: lunID)
            } else {
                st.activeInitiators[lunID] = list
            }
            if list.count != before {
                st.recordEvent(type: 0x21, state: lunID)
            }
        }
    }
}
