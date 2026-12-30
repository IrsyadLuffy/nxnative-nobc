import Foundation

/// Maps a validated NSO memory image into a guest address space with segment permissions.
/// This is a bounded mapping stage only: it does not apply relocations, resolve imports,
/// establish TLS, or claim that the resulting process is runnable.
enum NXNSOLoader {
    struct Limits {
        var maximumImageBytes: UInt64 = 512 * 1024 * 1024
    }

    struct Result {
        var loadBase: UInt64
        var entryPoint: UInt64
        var buildID: String
        var mappings: [NXHorizonGuestMemory.MappingInfo]
        var isRunnable: Bool { false }
    }

    enum LoadError: LocalizedError {
        case invalidImageSize
        case imageTooLarge
        case addressOverflow
        case invalidSegmentLayout
        case invalidImageFile

        var errorDescription: String? {
            switch self {
            case .invalidImageSize: return "NSO image size is invalid."
            case .imageTooLarge: return "NSO image exceeds the configured guest-loading limit."
            case .addressOverflow: return "NSO guest load address range overflows."
            case .invalidSegmentLayout: return "NSO segments cannot be mapped as disjoint page-aligned regions."
            case .invalidImageFile: return "NSO memory image file is missing or has an unexpected size."
            }
        }
    }

    /// Maps text as RX, rodata as R, and data plus BSS as RW.
    /// Mapping is transactional: if any segment fails, earlier mappings are removed.
    static func load(
        header: NXNSOHeaderParser.Header,
        imageURL: URL,
        at loadBase: UInt64,
        into memory: NXHorizonGuestMemory,
        limits: Limits = Limits()
    ) throws -> Result {
        guard loadBase % NXHorizonGuestMemory.pageSize == 0 else {
            throw NXHorizonGuestMemory.MemoryError.invalidAlignment
        }
        let segments: [(NXNSOHeaderParser.Segment, NXHorizonGuestMemory.Permissions)] = [
            (header.text, [.read, .execute]),
            (header.roData, [.read]),
            (header.data, [.read, .write])
        ]
        var previousEnd: UInt64 = 0
        var previousMappedEnd: UInt64 = 0
        for (index, item) in segments.enumerated() {
            let end = item.0.memoryOffset.addingReportingOverflow(item.0.storedSize)
            guard !end.overflow,
                  (index == 0 ? item.0.memoryOffset == 0 : item.0.memoryOffset >= previousEnd) else {
                throw LoadError.invalidSegmentLayout
            }
            let rounded = end.partialValue.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
            guard !rounded.overflow else { throw LoadError.addressOverflow }
            let mappedEnd = (rounded.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
            guard index == 0 || item.0.memoryOffset >= previousMappedEnd else {
                throw LoadError.invalidSegmentLayout
            }
            let absoluteEnd = loadBase.addingReportingOverflow(mappedEnd)
            guard !absoluteEnd.overflow else { throw LoadError.addressOverflow }
            previousEnd = end.partialValue
            previousMappedEnd = mappedEnd
        }
        let dataEnd = header.data.memoryOffset.addingReportingOverflow(header.data.storedSize)
        guard !dataEnd.overflow else { throw LoadError.addressOverflow }
        let imageEnd = dataEnd.partialValue.addingReportingOverflow(header.bssSize)
        guard !imageEnd.overflow, imageEnd.partialValue > 0 else { throw LoadError.invalidImageSize }
        let imageSize = imageEnd.partialValue
        guard imageSize <= limits.maximumImageBytes, imageSize <= UInt64(Int.max) else {
            throw LoadError.imageTooLarge
        }
        let fileValues = try imageURL.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard let fileSize = fileValues.fileSize, fileSize >= 0,
              fileValues.isRegularFile == true, UInt64(fileSize) == imageSize else {
            throw LoadError.invalidImageFile
        }
        let image = try Data(contentsOf: imageURL, options: .mappedIfSafe)
        guard UInt64(image.count) == imageSize else { throw LoadError.invalidImageFile }

        var mappings: [NXHorizonGuestMemory.MappingInfo] = []
        do {
            for (index, (segment, permissions)) in segments.enumerated() {
                let rawSize: UInt64
                if index == 2 {
                    let withBSS = segment.storedSize.addingReportingOverflow(header.bssSize)
                    guard !withBSS.overflow else { throw LoadError.addressOverflow }
                    rawSize = withBSS.partialValue
                } else {
                    rawSize = segment.storedSize
                }
                let rounded = rawSize.addingReportingOverflow(NXHorizonGuestMemory.pageSize - 1)
                guard !rounded.overflow else { throw LoadError.addressOverflow }
                let mappedSize = (rounded.partialValue / NXHorizonGuestMemory.pageSize) * NXHorizonGuestMemory.pageSize
                let address = loadBase.addingReportingOverflow(segment.memoryOffset)
                guard !address.overflow else { throw LoadError.addressOverflow }
                let fileEnd = segment.memoryOffset.addingReportingOverflow(segment.storedSize)
                guard !fileEnd.overflow, fileEnd.partialValue <= UInt64(image.count),
                      segment.memoryOffset <= UInt64(Int.max), segment.storedSize <= UInt64(Int.max) else {
                    throw LoadError.invalidImageFile
                }
                let bytes = Data(image[Int(segment.memoryOffset)..<Int(fileEnd.partialValue)])
                let mapping = try memory.map(
                    at: address.partialValue, size: mappedSize,
                    permissions: permissions, initialData: bytes
                )
                mappings.append(mapping)
            }
        } catch {
            for mapping in mappings.reversed() { try? memory.unmap(at: mapping.baseAddress) }
            throw error
        }

        let entry = loadBase.addingReportingOverflow(header.text.memoryOffset)
        guard !entry.overflow else {
            for mapping in mappings.reversed() { try? memory.unmap(at: mapping.baseAddress) }
            throw LoadError.addressOverflow
        }
        return Result(loadBase: loadBase, entryPoint: entry.partialValue,
                      buildID: header.buildID, mappings: mappings)
    }
}
