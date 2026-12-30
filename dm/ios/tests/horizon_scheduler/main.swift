import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let scheduler = NXHorizonScheduler(priorityRange: 0...10)
let a = NXHorizonScheduler.ThreadKey(processID: 1, threadID: 1)
let b = NXHorizonScheduler.ThreadKey(processID: 1, threadID: 2)
let c = NXHorizonScheduler.ThreadKey(processID: 2, threadID: 1)

do {
    try scheduler.register(a, priority: 5)
    try scheduler.register(b, priority: 2)
    try scheduler.register(c, priority: 2)
    expect(scheduler.readyCount() == 3, "all registered threads ready")
    expect(scheduler.scheduleNext()?.key == b, "highest priority selected first")
    expect(scheduler.scheduleNext()?.key == b, "running thread remains current")
    try scheduler.yield(b)
    expect(scheduler.scheduleNext()?.key == c, "equal priority uses FIFO order")
    try scheduler.block(c)
    expect(scheduler.scheduleNext()?.key == b, "other higher-priority ready thread selected")
    try scheduler.wake(c)
    expect(scheduler.readyCount() == 2, "wake returns thread to ready queue")
    try scheduler.yield(b)
    expect(scheduler.scheduleNext()?.key == c, "higher priority awakened thread selected")
    try scheduler.terminate(c)
    expect(scheduler.scheduleNext()?.key == b, "next highest-priority thread selected")
    try scheduler.terminate(b)
    expect(scheduler.scheduleNext()?.key == a, "terminated threads never selected")
    expect(try scheduler.thread(c).state == .terminated, "terminated state retained")

    do {
        try scheduler.wake(a)
        expect(false, "waking non-blocked thread must fail")
    } catch NXHorizonScheduler.SchedulerError.invalidState {}
    do {
        try scheduler.register(a, priority: 1)
        expect(false, "duplicate registration must fail")
    } catch NXHorizonScheduler.SchedulerError.duplicateThread {}
    do {
        try scheduler.register(NXHorizonScheduler.ThreadKey(processID: 9, threadID: 9), priority: 99)
        expect(false, "invalid priority must fail")
    } catch NXHorizonScheduler.SchedulerError.invalidPriority {}
    print("Horizon scheduler tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\n", stderr)
    exit(1)
}
