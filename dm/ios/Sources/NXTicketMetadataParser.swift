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
        /// First 16 bytes of the common ticket's encrypted title-key block.
        let encryptedCommonTitleKey: Data?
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
    private static let titleKeyBlockOffset = 0x180
    private static let ticketTypeOffset = 0x281
    private static let rightsIDRange = 0x2A0..<0x2B0

    static func parse(_ data: Data) throws -> Metadata {
        guard data.count >= minimumTicketSize else { throw ParseError.truncated }
        let rightsID = data.subdata(in: rightsIDRange)
        guard rightsID.count == 16 else { throw ParseError.invalidRightsID }
        let kind: TicketKind = data[ticketTypeOffset] == 0 ? .common : .personalized
        let encryptedKey = kind == .common
            ? data.subdata(in: titleKeyBlockOffset..<(titleKeyBlockOffset + 16))
            : nil
        return Metadata(rightsID: rightsID, kind: kind, encryptedCommonTitleKey: encryptedKey)
    }
}


/// Resolves package-local common tickets into Rights ID -> title-key mappings.
/// Personalized tickets fail closed until the local e-ticket RSA path is implemented.
final class NXTicketTitleKeyResolver {
    enum ResolverError: LocalizedError {
        case unsupportedPersonalizedTicket
        case duplicateRightsID
        case missingRightsID

        var errorDescription: String? {
            switch self {
            case .unsupportedPersonalizedTicket:
                return "Personalized tickets require the not-yet-supported local e-ticket RSA key path."
            case .duplicateRightsID:
                return "The package contains duplicate tickets for the same Rights ID."
            case .missingRightsID:
                return "No supported local ticket matches the requested Rights ID."
            }
        }
    }

    private let titleKeys: [Data: Data]

    init(tickets: [Data], keySet: NXNCAKeySet, revision: Int) throws {
        var resolved: [Data: Data] = [:]
        for ticketData in tickets {
            let metadata = try NXTicketMetadataParser.parse(ticketData)
            guard metadata.kind == .common,
                  let encrypted = metadata.encryptedCommonTitleKey else {
                throw ResolverError.unsupportedPersonalizedTicket
            }
            guard resolved[metadata.rightsID] == nil else {
                throw ResolverError.duplicateRightsID
            }
            resolved[metadata.rightsID] = try keySet.unwrapCommonTitleKey(
                encryptedTitleKey: encrypted, revision: revision
            )
        }
        titleKeys = resolved
    }

    func titleKey(for rightsID: Data) throws -> Data {
        guard rightsID.count == 16, let key = titleKeys[rightsID] else {
            throw ResolverError.missingRightsID
        }
        return key
    }
}
