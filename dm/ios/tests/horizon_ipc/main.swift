import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\\n", stderr); exit(1) }
}

let ipc = NXHorizonIPC(maximumQueuedRequests: 2)
do {
    let command = NXHorizonIPC.Command(commandID: 0x1234, payload: Data([0xAA, 0xBB]))
    let encodedCommand = try NXHorizonIPC.encode(command)
    expect(try NXHorizonIPC.decodeCommand(encodedCommand) == command,
           "service command envelope round-trips command ID and payload")
    do {
        _ = try NXHorizonIPC.decodeCommand(Data([1, 2, 3]))
        expect(false, "truncated service command envelope is rejected")
    } catch NXHorizonIPC.IPCError.malformedMessage {}
    let response = NXHorizonIPC.Response(resultCode: -7, payload: Data([0xCC]))
    let encodedResponse = try NXHorizonIPC.encode(response)
    expect(try NXHorizonIPC.decodeResponse(encodedResponse) == response,
           "service response envelope round-trips result code and payload")
    do {
        _ = try NXHorizonIPC.decodeResponse(Data([0, 0, 0, 0, 2, 0, 0, 0, 1]))
        expect(false, "response payload length mismatch is rejected")
    } catch NXHorizonIPC.IPCError.malformedMessage {}
    let port = try ipc.createPort(name: "sm:test", maximumSessions: 2)
    expect(try ipc.servicePort(named: "sm:test") == port,
           "service registry resolves a registered port by name")
    do {
        _ = try ipc.createPort(name: "sm:test", maximumSessions: 1)
        expect(false, "duplicate service names are rejected")
    } catch NXHorizonIPC.IPCError.duplicateServiceName {}
    let namedPort = try ipc.createPort(name: "fsp-srv", maximumSessions: 1)
    let namedClient = try ipc.connect(toServiceNamed: "fsp-srv")
    expect(try ipc.port(for: namedClient) == namedPort,
           "clients connect to a service by its registered name")
    try ipc.closeSession(namedClient)
    try ipc.closePort(namedPort)
    do {
        _ = try ipc.servicePort(named: "fsp-srv")
        expect(false, "closed services are removed from name discovery")
    } catch NXHorizonIPC.IPCError.serviceNotFound {}

    let clientA = try ipc.connect(to: port)
    let clientB = try ipc.connect(to: port)

    do {
        _ = try ipc.connect(to: port)
        expect(false, "port enforces maximum session count")
    } catch NXHorizonIPC.IPCError.sessionLimitReached {}

    let firstID = try ipc.send(commandID: 0x10, payload: Data([1, 2, 3]), over: clientA)
    let secondID = try ipc.send(commandID: 0x20, payload: Data([4, 5]), over: clientB)
    do {
        _ = try ipc.send(Data([6]), over: clientA)
        expect(false, "port request queue is bounded")
    } catch NXHorizonIPC.IPCError.queueFull {}
    expect(try ipc.queuedRequestCount(on: port) == 2, "queued request count respects capacity")

    guard let first = try ipc.receive(on: port) else {
        expect(false, "server receives first request")
        throw NXHorizonIPC.IPCError.requestNotFound
    }
    guard let second = try ipc.receive(on: port) else {
        expect(false, "server receives second request")
        throw NXHorizonIPC.IPCError.requestNotFound
    }
    expect(first.requestID == firstID && first.session == clientA && first.commandID == 0x10 && first.payload == Data([1, 2, 3]),
           "first request preserves session, identifier and payload")
    expect(second.requestID == secondID && second.session == clientB && second.commandID == 0x20 && second.payload == Data([4, 5]),
           "second request preserves FIFO order and payload")

    try ipc.reply(to: second, payload: Data([9, 8]))
    expect(try ipc.receiveReply(for: secondID, on: clientB) == Data([9, 8]),
           "client receives reply addressed to its request")
    do {
        try ipc.reply(to: second, payload: Data([0]))
        expect(false, "duplicate reply is rejected")
    } catch NXHorizonIPC.IPCError.requestNotFound {}

    try ipc.reply(to: first, payload: Data([7]))
    expect(try ipc.receiveReply(for: firstID, on: clientA) == Data([7]),
           "first client receives its own reply")

    let abandonedID = try ipc.send(Data([10]), over: clientA)
    expect(try ipc.queuedRequestCount(on: port) == 1, "new request is queued")
    try ipc.closeSession(clientA)
    expect(try ipc.queuedRequestCount(on: port) == 0, "closing session removes its queued requests")
    do {
        _ = try ipc.send(Data([11]), over: clientA)
        expect(false, "closed session cannot send")
    } catch NXHorizonIPC.IPCError.invalidHandle {}
    _ = abandonedID

    try ipc.closePort(port)
    do {
        _ = try ipc.connect(to: port)
        expect(false, "closed port rejects new sessions")
    } catch NXHorizonIPC.IPCError.portClosed {}
    do {
        _ = try ipc.send(Data([12]), over: clientB)
        expect(false, "closing port invalidates attached sessions")
    } catch NXHorizonIPC.IPCError.invalidHandle {}
    print("Horizon IPC tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\\n", stderr)
    exit(1)
}
