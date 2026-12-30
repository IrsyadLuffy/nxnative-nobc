import Foundation

func expect(_ value: Bool, _ message: String) {
    if !value { fputs("FAIL: \(message)\n", stderr); exit(1) }
}

let sync = NXHorizonSynchronization()
do {
    let manual = try sync.createEvent(manualReset: true)
    expect(try sync.waitForEvent(manual, timeout: 0.001) == false, "unsignaled manual event times out")
    try sync.signalEvent(manual)
    expect(try sync.waitForEvent(manual, timeout: 0.01), "manual event wakes")
    expect(try sync.waitForEvent(manual, timeout: 0.01), "manual event remains signaled")
    try sync.resetEvent(manual)
    expect(try sync.waitForEvent(manual, timeout: 0.001) == false, "manual reset clears event")

    let automatic = try sync.createEvent(manualReset: false, initiallySignaled: true)
    expect(try sync.waitForEvent(automatic, timeout: 0.01), "auto event consumes signal")
    expect(try sync.waitForEvent(automatic, timeout: 0.001) == false, "auto event resets after wait")

    let semaphore = try sync.createSemaphore(initialCount: 1, maximumCount: 2)
    expect(try sync.waitForSemaphore(semaphore, timeout: 0.01), "semaphore consumes initial token")
    expect(try sync.waitForSemaphore(semaphore, timeout: 0.001) == false, "empty semaphore times out")
    try sync.releaseSemaphore(semaphore, count: 2)
    do {
        try sync.releaseSemaphore(semaphore)
        expect(false, "semaphore must reject overflow")
    } catch NXHorizonSynchronization.SyncError.semaphoreLimitExceeded {}
    expect(try sync.waitForSemaphore(semaphore, timeout: 0.01), "released semaphore token available")
    expect(try sync.waitForSemaphore(semaphore, timeout: 0.01), "second released token available")

    do {
        try sync.signalEvent(999)
        expect(false, "invalid handle must fail")
    } catch NXHorizonSynchronization.SyncError.invalidHandle {}
    do {
        _ = try sync.createSemaphore(initialCount: 2, maximumCount: 1)
        expect(false, "invalid semaphore bounds must fail")
    } catch NXHorizonSynchronization.SyncError.invalidSemaphoreConfiguration {}
    print("Horizon synchronization tests passed")
} catch {
    fputs("FAIL: unexpected error: \(error)\n", stderr)
    exit(1)
}
