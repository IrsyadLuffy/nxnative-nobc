import Foundation

/// Read-only parser for an already-readable PackagedContentMeta (CNMT) payload.
/// This type does not locate, decrypt, or extract CNMT data from an NCA.
enum NXCNMTInspector {
    struct ContentRecord {
        let hashHex: String
        let contentIDHex: String
        /// The final eight bytes are preserved verbatim because the size/attribute
        /// layout differs across platform generations.
        let trailingMetadataHex: String
    }

    struct Report {
        let titleID: UInt64
        let version: UInt32
        let contentMetaType: UInt8
        let platform: UInt8
        let extendedHeaderSize: UInt16
        let contentCount: UInt16
        let contentMetaCount: UInt16
        let contentMetaAttributes: UInt8
        let requiredDownloadSystemVersion: UInt32
        let contents: [ContentRecord]
        let contentMetaRecords: [Data]
        let extendedData: Data
    }

    enum ParseError: LocalizedError {
        case truncated
        case unreasonableCount
        case invalidLayout

        var errorDescription: String? {
            switch self {
            case .truncated: return "CNMT payload is truncated."
            case .unreasonableCount: return "CNMT record counts exceed safe parser limits."
            case .invalidLayout: return "CNMT record layout exceeds the supplied payload."
            }
        }
    }

    private static let headerSize = 0x20
    private static let contentRecordSize = 0x38
    private static let contentMetaRecordSize = 0x10

    static func inspect(data: Data) throws -> Report {
        guard data.count >= headerSize else { throw ParseError.truncated }

        let titleID = u64(data, 0x00)
        let version = u32(data, 0x08)
        let metaType = data[0x0C]
        let platform = data[0x0D]
        let extendedHeaderSize = Int(u16(data, 0x0E))
        let contentCount = Int(u16(data, 0x10))
        let contentMetaCount = Int(u16(data, 0x12))
        let attributes = data[0x14]
        let requiredSystemVersion = u32(data, 0x18)

        guard contentCount <= 100_000, contentMetaCount <= 100_000 else {
            throw ParseError.unreasonableCount
        }

        let (contentBytes, contentOverflow) = contentCount.multipliedReportingOverflow(by: contentRecordSize)
        let (metaBytes, metaOverflow) = contentMetaCount.multipliedReportingOverflow(by: contentMetaRecordSize)
        guard !contentOverflow, !metaOverflow else { throw ParseError.unreasonableCount }

        let (contentStart, contentStartOverflow) = headerSize.addingReportingOverflow(extendedHeaderSize)
        let (metaStart, metaStartOverflow) = contentStart.addingReportingOverflow(contentBytes)
        let (extendedDataStart, extendedDataOverflow) = metaStart.addingReportingOverflow(metaBytes)
        guard !contentStartOverflow, !metaStartOverflow, !extendedDataOverflow,
              contentStart <= data.count, metaStart <= data.count,
              extendedDataStart <= data.count else { throw ParseError.invalidLayout }

        var records: [ContentRecord] = []
        records.reserveCapacity(contentCount)
        for index in 0..<contentCount {
            let start = contentStart + index * contentRecordSize
            let record = data.subdata(in: start..<(start + contentRecordSize))
            records.append(ContentRecord(
                hashHex: hex(record.subdata(in: 0x00..<0x20)),
                contentIDHex: hex(record.subdata(in: 0x20..<0x30)),
                trailingMetadataHex: hex(record.subdata(in: 0x30..<0x38))
            ))
        }

        var metaRecords: [Data] = []
        metaRecords.reserveCapacity(contentMetaCount)
        for index in 0..<contentMetaCount {
            let start = metaStart + index * contentMetaRecordSize
            metaRecords.append(data.subdata(in: start..<(start + contentMetaRecordSize)))
        }

        return Report(
            titleID: titleID,
            version: version,
            contentMetaType: metaType,
            platform: platform,
            extendedHeaderSize: UInt16(extendedHeaderSize),
            contentCount: UInt16(contentCount),
            contentMetaCount: UInt16(contentMetaCount),
            contentMetaAttributes: attributes,
            requiredDownloadSystemVersion: requiredSystemVersion,
            contents: records,
            contentMetaRecords: metaRecords,
            extendedData: data.subdata(in: extendedDataStart..<data.count)
        )
    }

    private static func u16(_ data: Data, _ offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func u32(_ data: Data, _ offset: Int) -> UInt32 {
        var value: UInt32 = 0
        for index in 0..<4 { value |= UInt32(data[offset + index]) << (8 * index) }
        return value
    }

    private static func u64(_ data: Data, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 { value |= UInt64(data[offset + index]) << (8 * index) }
        return value
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
