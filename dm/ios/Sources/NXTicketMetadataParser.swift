import Foundation

/// Reads only the ticket fields required to identify a local title-key source.
/// It deliberately does not extract, decrypt, or return title-key bytes.
enum NXTicketMetadataParser {
    enum TicketKind: Equatable {
        case common
        case personalized
    }

    struct Metadata: Equatable {
        let rightsID: Data
        let kind: TicketKind
    }

    enum ParseError: LocalizedError {
        case truncated
        case invalidRightsID

        var errorDescription: String? {
            switch self {
            case .truncated:
                return "The ticket is too small to contain the required metadata."
            case .invalidRightsID:
                return "The ticket rights ID is invalid."
            }
        }
    }

    static let minimumTicketSize = 0x2C0
    private static let ticketTypeOffset = 0x281
    private static let rightsIDRange = 0x2A0..<0x2B0

    static func parse(_ data: Data) throws -> Metadata {
        guard data.count >= minimumTicketSize else { throw ParseError.truncated }
        let rightsID = data.subdata(in: rightsIDRange)
        guard rightsID.count == 16 else { throw ParseError.invalidRightsID }
        let kind: TicketKind = data[ticketTypeOffset] == 0 ? .common : .personalized
        return Metadata(rightsID: rightsID, kind: kind)
    }
}
