import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let table = NXHorizonProcessTable(firstProcessID: 0x500, maximumThreadsPerProcess: 4)
let runtime = NXHorizonRuntime(processTable: table, scheduler: NXHorizonScheduler(priorityRange: 0...10))
do {
    let p1 = try runtime.createProcess(name: "runtime-a")
    let p2 = try runtime.createProcess(name: "runtime-b")
    let m1 = try runtime.guestMemory(for: p1.processID)
    let m2 = try runtime.guestMemory(for: p2.processID)
    try m1.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute])
    try m1.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])
    try m2.map(at: 0x1000, size: 0x1000, permissions: [.read, .execute])
    try m2.map(at: 0x3000, size: 0x1000, permissions: [.read, .write])

    let low = try runtime.createThread(in: p1.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 7)
    let high = try runtime.createThread(in: p2.processID, entryPoint: 0x1000, stackTop: 0x4000, priority: 2)
    let lowKey = NXHorizonRuntime.ThreadKey(processID: p1.processID, threadID: low.threadID)
    let highKey = NXHorizonRuntime.ThreadKey(processID: p2.processID, threadID: high.threadID)

    expect(try runtime.scheduleNext()?.key == highKey, "runtime dispatches highest-priority thread")
    expect(try runtime.thread(highKey).state == .running, "process table reflects selected running thread")
    expect(try runtime.thread(lowKey).state == .ready, "unselected thread remains ready")
    expect(try runtime.block(highKey)?.key == lowKey, "blocking current thread dispatches next")
    expect(try runtime.thread(highKey).state == .blocked, "blocked state synchronized to process table")
    expect(try runtime.wake(highKey)?.key == lowKey, "lower-priority current thread remains running")
    expect(try runtime.yield(lowKey)?.key == highKey, "yield dispatches higher-priority awakened thread")
    expect(try runtime.thread(lowKey).state == .ready, "yield state synchronized to process table")
    _ = try runtime.terminate(highKey)
    expect(try runtime.thread(highKey).state == .terminated, "termination synchronized to process table")
    try runtime.exitProcess(p1.processID, code: 0)
    expect(try table.process(p1.processID).state == .exited(0), "process exit recorded")
    print("Horizon runtime integration tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\n", stderr)
    exit(1)
}
