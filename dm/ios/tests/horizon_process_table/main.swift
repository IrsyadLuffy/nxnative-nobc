import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let table = NXHorizonProcessTable(firstProcessID: 0x200, maximumProcesses: 2, maximumThreadsPerProcess: 2)
let process = try table.createProcess(name: "  synthetic-game  ")
expect(process.processID == 0x200 && process.name == "synthetic-game", "process identity and name normalization")
let memory = try table.guestMemory(for: process.processID)
try memory.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute], initialData: Data([0x00, 0x00, 0x00, 0x00]))
try memory.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
let thread = try table.createThread(
    in: process.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 24
)
expect(thread.threadID == 1 && thread.state == .ready, "thread starts ready")
let started = try table.startThread(processID: process.processID, threadID: thread.threadID)
expect(started.state == .running, "thread transitions to running metadata")
expect(try table.process(process.processID).state == .running, "process transitions to running")
expect(try table.thread(processID: process.processID, threadID: thread.threadID) == started,
       "thread metadata can be queried")

do {
    _ = try table.createThread(in: process.processID, entryPoint: 0x3000, stackTop: 0x4000, priority: 24)
    fatalError("accepted a non-executable entry point")
} catch NXHorizonProcessTable.ProcessError.invalidEntryPoint {}
do {
    _ = try table.createThread(in: process.processID, entryPoint: 0x1000, stackTop: 0x2000, priority: 24)
    fatalError("accepted a non-writable stack")
} catch NXHorizonProcessTable.ProcessError.invalidStack {}
do {
    _ = try table.createThread(in: process.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 99)
    fatalError("accepted invalid priority")
} catch NXHorizonProcessTable.ProcessError.invalidPriority {}
let secondThread = try table.createThread(in: process.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 24)
expect(secondThread.threadID == 2, "second thread receives a distinct identifier")
do {
    _ = try table.createThread(in: process.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 24)
    fatalError("accepted more than configured thread limit")
} catch NXHorizonProcessTable.ProcessError.identifierExhausted {}

try table.exitProcess(process.processID, code: 0)
expect(try table.process(process.processID).state == .exited(0), "process exit code recorded")
expect(try table.thread(processID: process.processID, threadID: thread.threadID).state == .terminated,
       "process exit terminates all thread records")
do {
    _ = try table.createThread(in: process.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 24)
    fatalError("accepted thread creation after process exit")
} catch NXHorizonProcessTable.ProcessError.processAlreadyExited {}
do {
    _ = try table.createProcess(name: "second")
    _ = try table.createProcess(name: "third")
    fatalError("accepted process count beyond configured limit")
} catch NXHorizonProcessTable.ProcessError.identifierExhausted {}

print("Horizon process table tests passed.")
