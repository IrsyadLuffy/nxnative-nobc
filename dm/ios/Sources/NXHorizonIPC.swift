import Foundation

/// Bounded host-side model of Horizon-style named ports and request/reply sessions.
/// It provides IPC bookkeeping and message routing only; it is not a complete Horizon service implementation.
final class NXHorizonIPC {
    typealias Handle = UInt64

    struct Request: Equatable {
        let session: Handle
        let requestID: UInt64
        let commandID: UInt32
        let payload: Data
    }

    struct Command: Equatable {
        let commandID: UInt32
        let payload: Data
    }

    struct Response: Equatable {
        let resultCode: Int32
        let payload: Data
    }

    enum IPCError: Error, Equatable {
        case invalidHandle
        case invalidConfiguration
        case portClosed
        case sessionLimitReached
        case queueFull
        case identifierExhausted
        case requestNotFound
        case sessionClosed
        case duplicateServiceName
        case serviceNotFound
        case malformedMessage
        case invalidCommand
    }

    private struct Port {
        let name: String
        let maximumSessions: Int
        var sessions: Set<Handle> = []
        var requests: [Request] = []
        var closed = false
    }

    private struct Session {
        let port: Handle
        var replies: [UInt64: Data] = [:]
        var pendingRequests: Set<UInt64> = []
        var closed = false
    }

    private let lock = NSLock()
    private var ports: [Handle: Port] = [:]
    private var sessions: [Handle: Session] = [:]
    private var services: [String: Handle] = [:]
    private var nextHandle: Handle = 1
    private var nextRequestID: UInt64 = 1
    private let maximumQueuedRequests: Int

    init(maximumQueuedRequests: Int = 128) {
        self.maximumQueuedRequests = max(1, maximumQueuedRequests)
    }

    func createPort(name: String, maximumSessions: Int) throws -> Handle {
        guard !name.isEmpty, maximumSessions > 0 else { throw IPCError.invalidConfiguration }
        lock.lock()
        defer { lock.unlock() }
        guard !services.keys.contains(name) else { throw IPCError.duplicateServiceName }
        let handle = try allocateHandle()
        ports[handle] = Port(name: name, maximumSessions: maximumSessions)
        services[name] = handle
        return handle
    }

    /// Encodes a compact service command envelope: little-endian command ID and payload length.
    static func encode(_ command: Command) throws -> Data {
        guard command.payload.count <= Int(UInt32.max) else { throw IPCError.invalidConfiguration }
        var data = Data()
        var id = command.commandID.littleEndian
        var length = UInt32(command.payload.count).littleEndian
        withUnsafeBytes(of: &id) { data.append(contentsOf: $0) }
        withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
        data.append(command.payload)
        return data
    }

    /// Decodes a service command envelope and rejects truncated or length-mismatched input.
    static func decodeCommand(_ data: Data) throws -> Command {
        guard data.count >= 8 else { throw IPCError.malformedMessage }
        let commandID = data.prefix(4).enumerated().reduce(UInt32(0)) {
            $0 | (UInt32($1.element) << UInt32($1.offset * 8))
        }
        let payloadLength = data.dropFirst(4).prefix(4).enumerated().reduce(UInt32(0)) {
            $0 | (UInt32($1.element) << UInt32($1.offset * 8))
        }
        guard UInt64(payloadLength) == UInt64(data.count - 8) else {
            throw IPCError.malformedMessage
        }
        return Command(commandID: commandID, payload: Data(data.dropFirst(8)))
    }

    /// Encodes a service response envelope: little-endian result code and payload length.
    static func encode(_ response: Response) throws -> Data {
        guard response.payload.count <= Int(UInt32.max) else { throw IPCError.invalidConfiguration }
        var data = Data()
        var result = response.resultCode.littleEndian
        var length = UInt32(response.payload.count).littleEndian
        withUnsafeBytes(of: &result) { data.append(contentsOf: $0) }
        withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
        data.append(response.payload)
        return data
    }

    /// Decodes a service response envelope and rejects malformed lengths.
    static func decodeResponse(_ data: Data) throws -> Response {
        guard data.count >= 8 else { throw IPCError.malformedMessage }
        let rawResult = data.prefix(4).enumerated().reduce(UInt32(0)) {
            $0 | (UInt32($1.element) << UInt32($1.offset * 8))
        }
        let payloadLength = data.dropFirst(4).prefix(4).enumerated().reduce(UInt32(0)) {
            $0 | (UInt32($1.element) << UInt32($1.offset * 8))
        }
        guard UInt64(payloadLength) == UInt64(data.count - 8) else {
            throw IPCError.malformedMessage
        }
        return Response(resultCode: Int32(bitPattern: rawResult), payload: Data(data.dropFirst(8)))
    }

    /// Resolves a registered service name to its port handle.
    func servicePort(named name: String) throws -> Handle {
        lock.lock()
        defer { lock.unlock() }
        guard let handle = services[name], let port = ports[handle], !port.closed else {
            throw IPCError.serviceNotFound
        }
        return handle
    }

    /// Connects to a service by its registered name.
    func connect(toServiceNamed name: String) throws -> Handle {
        let port = try servicePort(named: name)
        return try connect(to: port)
    }

    func connect(to portHandle: Handle) throws -> Handle {
        lock.lock()
        defer { lock.unlock() }
        guard var port = ports[portHandle] else { throw IPCError.invalidHandle }
        guard !port.closed else { throw IPCError.portClosed }
        guard port.sessions.count < port.maximumSessions else { throw IPCError.sessionLimitReached }
        let sessionHandle = try allocateHandle()
        port.sessions.insert(sessionHandle)
        sessions[sessionHandle] = Session(port: portHandle)
        ports[portHandle] = port
        return sessionHandle
    }

    @discardableResult
    func send(_ payload: Data, over sessionHandle: Handle) throws -> UInt64 {
        try send(commandID: 0, payload: payload, over: sessionHandle)
    }

    /// Sends a command-tagged request so a service can dispatch it by command identifier.
    func send(commandID: UInt32, payload: Data, over sessionHandle: Handle) throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions[sessionHandle] else { throw IPCError.invalidHandle }
        guard !session.closed else { throw IPCError.sessionClosed }
        guard var port = ports[session.port], !port.closed else { throw IPCError.portClosed }
        guard port.requests.count < maximumQueuedRequests else { throw IPCError.queueFull }
        guard nextRequestID < UInt64.max else { throw IPCError.identifierExhausted }
        let requestID = nextRequestID
        nextRequestID += 1
        port.requests.append(Request(session: sessionHandle, requestID: requestID,
                                     commandID: commandID, payload: payload))
        ports[session.port] = port
        var updatedSession = session
        updatedSession.pendingRequests.insert(requestID)
        sessions[sessionHandle] = updatedSession
        return requestID
    }

    func receive(on portHandle: Handle) throws -> Request? {
        lock.lock()
        defer { lock.unlock() }
        guard var port = ports[portHandle] else { throw IPCError.invalidHandle }
        guard !port.closed else { throw IPCError.portClosed }
        guard !port.requests.isEmpty else { return nil }
        let request = port.requests.removeFirst()
        ports[portHandle] = port
        return request
    }

    func reply(to request: Request, payload: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var session = sessions[request.session] else { throw IPCError.invalidHandle }
        guard !session.closed else { throw IPCError.sessionClosed }
        guard session.pendingRequests.remove(request.requestID) != nil else {
            throw IPCError.requestNotFound
        }
        session.replies[request.requestID] = payload
        sessions[request.session] = session
    }

    func receiveReply(for requestID: UInt64, on sessionHandle: Handle) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard var session = sessions[sessionHandle] else { throw IPCError.invalidHandle }
        guard !session.closed else { throw IPCError.sessionClosed }
        guard let reply = session.replies.removeValue(forKey: requestID) else { return nil }
        sessions[sessionHandle] = session
        return reply
    }

    func closeSession(_ sessionHandle: Handle) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions.removeValue(forKey: sessionHandle) else {
            throw IPCError.invalidHandle
        }
        if var port = ports[session.port] {
            port.sessions.remove(sessionHandle)
            port.requests.removeAll { $0.session == sessionHandle }
            ports[session.port] = port
        }
    }

    func closePort(_ portHandle: Handle) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var port = ports[portHandle] else { throw IPCError.invalidHandle }
        port.closed = true
        for sessionHandle in port.sessions { sessions.removeValue(forKey: sessionHandle) }
        port.sessions.removeAll()
        port.requests.removeAll()
        services.removeValue(forKey: port.name)
        ports[portHandle] = port
    }

    func hasPendingRequest(_ requestID: UInt64, on sessionHandle: Handle) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions[sessionHandle], !session.closed else {
            throw IPCError.invalidHandle
        }
        return session.pendingRequests.contains(requestID) || session.replies[requestID] != nil
    }

    func port(for sessionHandle: Handle) throws -> Handle {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions[sessionHandle], !session.closed else {
            throw IPCError.invalidHandle
        }
        return session.port
    }

    func queuedRequestCount(on portHandle: Handle) throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard let port = ports[portHandle] else { throw IPCError.invalidHandle }
        return port.requests.count
    }

    private func allocateHandle() throws -> Handle {
        guard nextHandle < UInt64.max else { throw IPCError.identifierExhausted }
        let handle = nextHandle
        nextHandle += 1
        return handle
    }
}
