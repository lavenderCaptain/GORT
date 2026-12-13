//
//  SimControlHandler.swift
//  DroboSimKit
//
//  Lightweight HTTP/JSON control plane for fault injection and lifecycle testing
//  against a running drobosim instance (bay pull/insert/fail/rebuild, status
//  flags, capacity alerts, event log).
//

import Foundation

/// Handles HTTP/1.1 JSON control plane requests (TCP 5080) for fault injection
/// and live state inspection against a running `drobosim` process.
///
/// Endpoints:
/// - `GET  /state`                  → pretty-printed JSON dump of `SimDeviceState`
/// - `POST /bay/<1..8>/<action>`    → `fail`, `pull`, `insert`, `ssd`, `rebuild`, `healthy`
/// - `POST /status/<preset>`        → `healthy`, `rebuild`, `lowspace`
public enum SimControlHandler {

    /// Parses a single HTTP/1.1 request buffer, mutates `SimEngine` if matched, and
    /// returns a complete HTTP/1.1 JSON response with `Content-Length` and `Connection: close`.
    public static func handleHTTP(requestData: Data, engine: SimEngine) -> Data {
        let raw = String(decoding: requestData, as: UTF8.self)
        let lines = raw.components(separatedBy: "\r\n")
        let firstLine = lines.first ?? ""
        let parts = firstLine.split(separator: " ").map(String.init)
        guard parts.count >= 2 else {
            return httpResponse(status: "400 Bad Request", json: #"{"error":"malformed request"}"#)
        }
        let method = parts[0]
        let path = parts[1].split(separator: "?").first.map(String.init) ?? parts[1]

        if method == "GET" && path == "/state" {
            let st = engine.snapshotState()
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            if let data = try? encoder.encode(st), let str = String(data: data, encoding: .utf8) {
                return httpResponse(status: "200 OK", json: str)
            }
            return httpResponse(status: "500 Internal Server Error", json: #"{"error":"encode failed"}"#)
        }

        if method == "POST" {
            let comps = path.split(separator: "/").map(String.init)
            // /bay/<1..8>/<fail|pull|insert|rebuild|healthy|ssd>
            if comps.count == 3 && comps[0] == "bay", let bay1Based = Int(comps[1]), (1...8).contains(bay1Based) {
                let idx = bay1Based - 1
                let action = comps[2]
                let applied: Bool = engine.withState { st in
                    switch action {
                    case "fail":
                        st.bays[idx].present = true
                        st.bays[idx].statusByte = 0x06
                        st.bays[idx].errorCount &+= 5
                        st.recordEvent(type: 0x30, state: UInt8(idx))
                        return true
                    case "pull":
                        st.bays[idx].present = false
                        st.bays[idx].statusByte = 0x07
                        st.bays[idx].capacityBytes = 0
                        st.bays[idx].model = ""
                        st.bays[idx].serial = ""
                        st.bays[idx].temperatureC = 0
                        st.recordEvent(type: 0x31, state: UInt8(idx))
                        return true
                    case "insert":
                        st.bays[idx].present = true
                        st.bays[idx].statusByte = 0x03
                        st.bays[idx].model = "SIMDISK-4TB"
                        st.bays[idx].serial = "SIM\(String(format: "%06d", idx))"
                        st.bays[idx].firmwareRevision = "SIM1"
                        st.bays[idx].capacityBytes = 4_000_000_000_000
                        st.bays[idx].temperatureC = 32
                        st.bays[idx].errorCount = 0
                        st.recordEvent(type: 0x32, state: UInt8(idx))
                        return true
                    case "ssd":
                        st.bays[idx].present = true
                        st.bays[idx].isSSD = true
                        st.bays[idx].statusByte = 0x03
                        st.bays[idx].model = "SIMSSD-1TB"
                        st.bays[idx].serial = "SIMSSD\(String(format: "%03d", idx))"
                        st.bays[idx].firmwareRevision = "SSD1"
                        st.bays[idx].capacityBytes = 1_000_000_000_000
                        st.bays[idx].temperatureC = 30
                        st.bays[idx].lifeRemainingPercent = 98
                        st.recordEvent(type: 0x32, state: UInt8(idx))
                        return true
                    case "rebuild":
                        st.bays[idx].present = true
                        st.bays[idx].statusByte = 0x04
                        st.relayoutCount = max(st.relayoutCount, 1200)
                        st.recordEvent(type: 0x33, state: UInt8(idx))
                        return true
                    case "healthy":
                        st.bays[idx].present = true
                        st.bays[idx].statusByte = 0x03
                        st.bays[idx].errorCount = 0
                        if st.bays[idx].capacityBytes == 0 {
                            st.bays[idx].capacityBytes = 4_000_000_000_000
                            st.bays[idx].model = "SIMDISK-4TB"
                        }
                        if !st.bays.contains(where: { $0.statusByte == 0x04 }) {
                            st.relayoutCount = 0
                        }
                        st.recordEvent(type: 0x34, state: UInt8(idx))
                        return true
                    default:
                        return false
                    }
                }
                if applied {
                    return httpResponse(status: "200 OK", json: #"{"ok":true}"#)
                }
            }

            if path == "/status/healthy" {
                engine.withState { st in
                    st.statusFlags = 0
                    st.relayoutCount = 0
                    st.inStandby = false
                    for idx in st.bays.indices where st.bays[idx].present {
                        st.bays[idx].statusByte = 0x03
                        st.bays[idx].errorCount = 0
                    }
                    st.recordEvent(type: 0x35, state: 0x00)
                }
                return httpResponse(status: "200 OK", json: #"{"ok":true}"#)
            }

            if path == "/status/rebuild" {
                engine.withState { st in
                    st.relayoutCount = 1500
                    if let firstPop = st.bays.firstIndex(where: { $0.present }) {
                        st.bays[firstPop].statusByte = 0x04
                    }
                    st.recordEvent(type: 0x33, state: 0x01)
                }
                return httpResponse(status: "200 OK", json: #"{"ok":true}"#)
            }

            if path == "/status/lowspace" {
                engine.withState { st in
                    st.statusFlags |= 0x0000_0004 // yellowCapacityExceeded (bit 2)
                    st.recordEvent(type: 0x36, state: 0x01)
                }
                return httpResponse(status: "200 OK", json: #"{"ok":true}"#)
            }
        }

        return httpResponse(status: "404 Not Found", json: #"{"error":"unknown endpoint"}"#)
    }

    private static func httpResponse(status: String, json: String) -> Data {
        let body = Data(json.utf8)
        let header = "HTTP/1.1 \(status)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }
}
