//
//  VirtualDiskStore.swift
//  DroboSimKit
//
//  Sparse 512-byte-block backing store for simulated LUNs.
//  Supports either in-memory sparse 4 KiB pages (default / unit tests) or
//  POSIX sparse files in a storage directory (for persistent macOS iSCSI mounts
//  where APFS allocates 0 bytes for unwritten extents).
//

import Foundation
import Darwin

/// Thread-safe, zero-allocation sparse virtual disk store backing each simulated LUN (`lun_N.img` or 4 KiB memory pages).
///
/// Supports:
/// - **In-memory sparse mode** (`storageDirectory == nil`): allocates 4 KiB pages on first non-zero write and reclaims zeroed pages automatically on `UNMAP` or zero-overwrite.
/// - **POSIX sparse-file mode** (`storageDirectory != nil`): creates `ftruncate`-sized sparse files on APFS (zero physical blocks until written) and punches holes with `F_PUNCHHOLE` on `UNMAP`.
public final class VirtualDiskStore: @unchecked Sendable {
    public static let blockSize = 512
    private static let pageBlocks: UInt64 = 8 // 4 KiB pages for in-memory mode
    private static let pageBytes = Int(pageBlocks) * blockSize

    private let lock = NSLock()
    private let storageDirectory: URL?
    private var memoryPages: [UInt8: [UInt64: [UInt8]]] = [:]
    private var fileDescriptors: [UInt8: Int32] = [:]

    public init(storageDirectory: URL? = nil) {
        self.storageDirectory = storageDirectory
        if let dir = storageDirectory {
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }

    deinit {
        for fd in fileDescriptors.values {
            close(fd)
        }
    }

    public func read(lun: UInt8, lba: UInt64, blocks: Int, capacityBytes: UInt64) -> [UInt8] {
        guard blocks > 0 else { return [] }
        let byteCount = blocks * Self.blockSize
        lock.lock()
        defer { lock.unlock() }

        if let fd = fileDescriptor(for: lun, capacityBytes: capacityBytes) {
            var out = [UInt8](repeating: 0, count: byteCount)
            let offset = off_t(lba) * off_t(Self.blockSize)
            var done = 0
            out.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return }
                while done < byteCount {
                    let n = pread(fd, base.advanced(by: done), byteCount - done, offset + off_t(done))
                    if n <= 0 { break }
                    done += n
                }
            }
            return out
        }

        // In-memory sparse 4 KiB pages
        var out = [UInt8](repeating: 0, count: byteCount)
        guard let pages = memoryPages[lun], !pages.isEmpty else { return out }
        for b in 0..<blocks {
            let curLBA = lba + UInt64(b)
            let pageIdx = curLBA / Self.pageBlocks
            if let page = pages[pageIdx] {
                let inPageOff = Int(curLBA % Self.pageBlocks) * Self.blockSize
                let outOff = b * Self.blockSize
                out.replaceSubrange(outOff..<(outOff + Self.blockSize),
                                    with: page[inPageOff..<(inPageOff + Self.blockSize)])
            }
        }
        return out
    }

    public func write(lun: UInt8, lba: UInt64, data: [UInt8], capacityBytes: UInt64) {
        guard !data.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }

        if let fd = fileDescriptor(for: lun, capacityBytes: capacityBytes) {
            let offset = off_t(lba) * off_t(Self.blockSize)
            var done = 0
            data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                while done < data.count {
                    let n = pwrite(fd, base.advanced(by: done), data.count - done, offset + off_t(done))
                    if n <= 0 {
                        if n < 0 && errno == EINTR { continue }
                        break
                    }
                    done += n
                }
            }
            return
        }

        let blocks = data.count / Self.blockSize
        var pages = memoryPages[lun] ?? [:]
        for b in 0..<blocks {
            let curLBA = lba + UInt64(b)
            let pageIdx = curLBA / Self.pageBlocks
            let inPageOff = Int(curLBA % Self.pageBlocks) * Self.blockSize
            let srcOff = b * Self.blockSize
            let slice = data[srcOff..<(srcOff + Self.blockSize)]
            if pages[pageIdx] == nil && slice.allSatisfy({ $0 == 0 }) {
                continue // keep sparse
            }
            var page = pages[pageIdx] ?? [UInt8](repeating: 0, count: Self.pageBytes)
            page.replaceSubrange(inPageOff..<(inPageOff + Self.blockSize), with: slice)
            if page.allSatisfy({ $0 == 0 }) {
                pages.removeValue(forKey: pageIdx)
            } else {
                pages[pageIdx] = page
            }
        }
        memoryPages[lun] = pages
    }

    public func unmap(lun: UInt8, lba: UInt64, blocks: UInt64, capacityBytes: UInt64) {
        guard blocks > 0 else { return }
        lock.lock()
        defer { lock.unlock() }

        if let fd = fileDescriptor(for: lun, capacityBytes: capacityBytes) {
            // Punch a sparse hole if supported, or zero-fill up to 16 MiB chunks.
            let byteLen = off_t(blocks) * off_t(Self.blockSize)
            let offset = off_t(lba) * off_t(Self.blockSize)
            var punch = fpunchhole_t(fp_flags: 0, reserved: 0, fp_offset: offset, fp_length: byteLen)
            if fcntl(fd, F_PUNCHHOLE, &punch) != 0 {
                // Fallback: zero small ranges
                let cap = min(Int(byteLen), 4 * 1024 * 1024)
                let zeros = [UInt8](repeating: 0, count: cap)
                _ = zeros.withUnsafeBytes { pwrite(fd, $0.baseAddress, cap, offset) }
            }
            return
        }

        guard var pages = memoryPages[lun] else { return }
        let startPage = lba / Self.pageBlocks
        let endLBA = lba &+ blocks
        let endPage = endLBA / Self.pageBlocks
        for p in startPage...endPage {
            guard var page = pages[p] else { continue }
            let pStart = p * Self.pageBlocks
            let pEnd = pStart + Self.pageBlocks
            if lba <= pStart && endLBA >= pEnd {
                pages.removeValue(forKey: p)
            } else {
                let lo = Int(max(lba, pStart) - pStart) * Self.blockSize
                let hi = Int(min(endLBA, pEnd) - pStart) * Self.blockSize
                if lo < hi {
                    for idx in lo..<hi { page[idx] = 0 }
                    if page.allSatisfy({ $0 == 0 }) {
                        pages.removeValue(forKey: p)
                    } else {
                        pages[p] = page
                    }
                }
            }
        }
        memoryPages[lun] = pages
    }

    public func wipe(lun: UInt8) {
        lock.lock()
        defer { lock.unlock() }
        memoryPages.removeValue(forKey: lun)
        if let fd = fileDescriptors.removeValue(forKey: lun) {
            close(fd)
        }
        if let dir = storageDirectory {
            let url = dir.appendingPathComponent("lun_\(lun).img")
            try? FileManager.default.removeItem(at: url)
        }
    }

    public func allocatedBytes(lun: UInt8) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        if let fd = fileDescriptors[lun] {
            var st = stat()
            if fstat(fd, &st) == 0 {
                return UInt64(st.st_blocks) * 512
            }
        }
        let pageCount = memoryPages[lun]?.count ?? 0
        return UInt64(pageCount * Self.pageBytes)
    }

    private func fileDescriptor(for lun: UInt8, capacityBytes: UInt64) -> Int32? {
        guard let dir = storageDirectory else { return nil }
        if let existing = fileDescriptors[lun] {
            return existing
        }
        let path = dir.appendingPathComponent("lun_\(lun).img").path
        let fd = Darwin.open(path, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR | S_IRGRP)
        guard fd >= 0 else { return nil }
        var st = stat()
        if fstat(fd, &st) == 0, UInt64(st.st_size) < capacityBytes {
            _ = ftruncate(fd, off_t(capacityBytes))
        }
        fileDescriptors[lun] = fd
        return fd
    }
}
