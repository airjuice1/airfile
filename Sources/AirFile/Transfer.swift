import CryptoKit
import Foundation
import UserNotifications

enum ConflictChoice { case replace, skip, keepBoth }

private struct PendingRename {
    enum Content {
        case file(bytes: UInt64, digest: SHA256.Digest)
        case link(target: Data)
    }

    let source: String
    let destination: String
    let content: Content
}

struct TransferServer: Equatable, Sendable {
    let host: String
    let port: UInt16
    let user: String
    let fingerprint: String

    init(profile: Profile, remote: RemoteFileService) {
        host = profile.host.lowercased()
        port = UInt16(profile.port) ?? 22
        user = profile.user
        fingerprint = remote.session.fingerprint
    }
}

private struct TemporaryFile {
    enum Kind { case regular, link }
    let id = UUID()
    let path: String
    let kind: Kind
    // Local paths can be cleaned independently of the remote connection.
    let server: TransferServer?
    let local: LocalFileService?
}

@MainActor final class TransferCheckpoint {
    // Use exact path bytes so distinct SFTP names with equivalent Unicode forms stay separate.
    private var completed: Set<Data> = []
    private var directories: [Data: String] = [:]
    // An attempt ends on the first failed rename, so only one result can be unknown.
    fileprivate var pendingRename: PendingRename?
    private(set) var committedBytes: UInt64 = 0

    func contains(_ source: String) -> Bool {
        completed.contains(Data(source.utf8))
    }

    func finish(_ source: String, bytes: UInt64 = 0) {
        if completed.insert(Data(source.utf8)).inserted { committedBytes += bytes }
    }

    func directory(for source: String) -> String? { directories[Data(source.utf8)] }

    func rememberDirectory(_ source: String, destination: String) {
        directories[Data(source.utf8)] = destination
    }
}

@MainActor
struct Transfer {
    let id = UUID()
    let name: String
    let source: any FileSystemProvider
    let destination: any FileSystemProvider
    let from: String
    let to: String
    var openRemote: (@Sendable () async throws -> RemoteFileService)?
    var upload = false
    var server: TransferServer?
    var bytes: UInt64 = 0
    var total: UInt64 = 0
    var rate: Double = 0
    var state = "Ожидание"
    var finished = false
    var retryable = false
    var checkpoint = TransferCheckpoint()
}

@MainActor @Observable final class TransferQueue {
    var rows: [Transfer] = []
    @ObservationIgnored private var running: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored private var connectionGeneration = 0
    @ObservationIgnored private var cleanupFiles: [TemporaryFile] = []
    @ObservationIgnored private var cleanupConnection: (TransferServer, RemoteFileService)?
    @ObservationIgnored private var cleanupTask: Task<Void, Never>?
    @ObservationIgnored private var cleanupRequested = false
    private(set) var waitingForConnection = false
    var limit = 2 { didSet { start() } }
    var onFinish: (() -> Void)?
    var onConnectionLost: (() -> Void)?
    var conflict: ((String) -> (ConflictChoice, Bool))?
    private var remembered: ConflictChoice?
    var active: Bool { rows.contains { !$0.finished } }

    func enqueue(_ jobs: [Transfer]) {
        if !active {
            remembered = nil
            rows.removeAll { $0.finished && !$0.retryable }
        }
        rows.append(contentsOf: jobs)
        start()
    }
    func cancel(_ id: UUID) {
        guard let index = rows.firstIndex(where: { $0.id == id && !$0.finished }) else { return }
        if let task = running[id] { task.cancel() }
        else {
            rows[index].state = "Отменено"
            rows[index].finished = true
            rows[index].retryable = true
        }
    }
    func cancelAll() {
        for row in rows where !row.finished { cancel(row.id) }
    }
    func discardAll() {
        cancelAll()
        rows.removeAll()
        remembered = nil
        waitingForConnection = false
        connectionGeneration += 1
        cleanupConnection = nil
    }
    func pauseForConnection() {
        guard !waitingForConnection else { return }
        waitingForConnection = true
        connectionGeneration += 1
        cleanupConnection = nil
        for index in rows.indices where !rows[index].finished && running[rows[index].id] == nil {
            rows[index].state = "Ожидание соединения"
        }
    }
    func registerCleanupConnection(_ remote: RemoteFileService, server: TransferServer) {
        cleanupConnection = (server, remote)
        scheduleCleanup()
    }

    private func scheduleCleanup() {
        if cleanupTask != nil {
            cleanupRequested = true
            return
        }
        guard cleanupFiles.contains(where: {
            $0.local != nil || ($0.server != nil && $0.server == cleanupConnection?.0)
        }) else { return }
        cleanupTask = Task { [weak self] in await self?.cleanAbandonedFiles() }
    }

    private func cleanAbandonedFiles() async {
        repeat {
            cleanupRequested = false
            for file in cleanupFiles {
                let provider: any FileSystemProvider
                if let local = file.local {
                    provider = local
                } else if let (server, remote) = cleanupConnection, file.server == server {
                    provider = remote
                } else {
                    continue
                }
                do {
                    try await Self.removeTemporary(file, on: provider)
                    cleanupFiles.removeAll { $0.id == file.id }
                } catch {
                    // Retain the path for the next connection or cleanup request.
                    if error is SSHTransportError { break }
                }
            }
        } while cleanupRequested
        cleanupTask = nil
    }

    private static func removeTemporary(_ file: TemporaryFile, on destination: any FileSystemProvider) async throws {
        guard let item = try await destination.stat(file.path) else { return }
        guard (file.kind == .regular && item.regular) || (file.kind == .link && item.link) else { return }
        try await destination.command(.unlink, file.path)
    }

    private func abandon(_ file: TemporaryFile, on destination: any FileSystemProvider, after failure: any Error) async {
        if !(failure is SSHTransportError && file.server != nil) {
            do {
                try await Self.removeTemporary(file, on: destination)
                return
            } catch {
                // If immediate removal fails, use the next authenticated session.
            }
        }
        cleanupFiles.append(file)
        scheduleCleanup()
    }
    func resumeAfterConnection() {
        waitingForConnection = false
        for index in rows.indices where !rows[index].finished && running[rows[index].id] == nil {
            rows[index].state = "Ожидание"
        }
        start()
    }
    func retry(_ id: UUID) {
        guard let index = rows.firstIndex(where: { $0.id == id && $0.retryable }) else { return }
        if !active { remembered = nil }
        rows[index].finished = false
        rows[index].retryable = false
        rows[index].bytes = rows[index].checkpoint.committedBytes
        rows[index].total = 0
        rows[index].rate = 0
        rows[index].state = waitingForConnection ? "Ожидание соединения" : "Ожидание"
        start()
    }
    private func start() {
        guard !waitingForConnection else { return }
        while running.count < max(1, limit),
              let index = rows.firstIndex(where: { !$0.finished && running[$0.id] == nil }) {
            let job = rows[index]
            let generation = connectionGeneration
            rows[index].state = "Передача"
            running[job.id] = Task { await execute(job, generation: generation) }
        }
    }
    private func execute(_ queued: Transfer, generation: Int) async {
        var job = queued
        let checkpoint = queued.checkpoint
        var startingBytes = checkpoint.committedBytes
        let startTime = ContinuousClock.now
        var lastUpdate = startTime
        var pending: UInt64 = 0
        var state = "Готово"
        var retryable = false
        do {
            try Task.checkCancellation()
            if let open = job.openRemote {
                let remote = try await open()
                job = Transfer(name: queued.name,
                               source: queued.upload ? queued.source : remote,
                               destination: queued.upload ? remote : queued.destination,
                               from: queued.from, to: queued.to, server: queued.server)
            }
            try await reconcileRename(on: job.destination, checkpoint: checkpoint)
            startingBytes = checkpoint.committedBytes
            if let index = rows.firstIndex(where: { $0.id == queued.id }) { rows[index].bytes = startingBytes }
            let remaining = try await Self.measure(job.source, job.from, checkpoint: checkpoint)
            let total = startingBytes + remaining
            if let index = rows.firstIndex(where: { $0.id == queued.id }) { rows[index].total = total }
            try await copy(job, from: job.from, to: job.to, checkpoint: checkpoint) { bytes in
                pending += bytes
                if lastUpdate.duration(to: .now) >= .milliseconds(150) {
                    self.update(queued.id, bytes: pending, startingBytes: startingBytes, startTime: startTime)
                    lastUpdate = .now
                    pending = 0
                }
            }
        } catch {
            if error is SSHTransportError, !Task.isCancelled,
               let index = rows.firstIndex(where: { $0.id == queued.id }) {
                if generation == connectionGeneration { onConnectionLost?() }
                rows[index].bytes = checkpoint.committedBytes
                rows[index].rate = 0
                rows[index].state = waitingForConnection ? "Ожидание соединения" : "Ожидание"
                running[queued.id] = nil
                start()
                return
            }
            state = Task.isCancelled || error is CancellationError ? "Отменено" : error.localizedDescription
            retryable = true
        }
        update(queued.id, bytes: pending, startingBytes: startingBytes, startTime: startTime)
        if let index = rows.firstIndex(where: { $0.id == queued.id }) {
            rows[index].state = state
            rows[index].finished = true
            rows[index].retryable = retryable
            rows[index].checkpoint = retryable ? checkpoint : TransferCheckpoint()
        }
        if rows.contains(where: { $0.id == queued.id }), state != "Отменено",
           UserDefaults.standard.bool(forKey: "notifications") {
            let content = UNMutableNotificationContent()
            content.title = retryable ? "Ошибка передачи" : "Передача завершена"
            content.body = job.name
            let request = UNNotificationRequest(identifier: queued.id.uuidString, content: content, trigger: nil)
            try? await UNUserNotificationCenter.current().add(request)
        }
        running[queued.id] = nil
        onFinish?()
        start()
    }

    private func reconcileRename(on destination: any FileSystemProvider, checkpoint: TransferCheckpoint) async throws {
        guard let rename = checkpoint.pendingRename else { return }
        let item = try await destination.stat(rename.destination)
        switch rename.content {
        case let .file(bytes, digest):
            if item?.regular == true, item?.size == bytes,
               try await Self.matchesFile(on: destination, path: rename.destination, bytes: bytes, digest: digest) {
                checkpoint.finish(rename.source, bytes: bytes)
            }
        case let .link(target):
            if item?.link == true, try await destination.linkTarget(rename.destination) == target {
                checkpoint.finish(rename.source)
            }
        }
        checkpoint.pendingRename = nil
    }

    @concurrent private static func matchesFile(on destination: any FileSystemProvider, path: String,
                                                bytes: UInt64, digest: SHA256.Digest) async throws -> Bool {
        try Task.checkCancellation()
        let reader = try await destination.open(path, writing: false)
        do {
            var hasher = SHA256()
            var remaining = bytes
            var sizeMatches = true
            while true {
                try Task.checkCancellation()
                let chunk = try await reader.read()
                if chunk.isEmpty { break }
                let count = UInt64(chunk.count)
                if count > remaining {
                    sizeMatches = false
                    break
                }
                remaining -= count
                hasher.update(data: chunk)
            }
            try await reader.close()
            return sizeMatches && remaining == 0 && hasher.finalize() == digest
        } catch {
            try? await reader.close()
            throw error
        }
    }

    private func publish(_ rename: PendingRename, temporary: String, on destination: any FileSystemProvider, replacing: Bool,
                         checkpoint: TransferCheckpoint) async throws {
        try Task.checkCancellation()
        do {
            try await destination.command(.rename(rename.destination, replacing), temporary)
        } catch {
            if error is SSHTransportError { checkpoint.pendingRename = rename }
            throw error
        }
        switch rename.content {
        case let .file(bytes, _): checkpoint.finish(rename.source, bytes: bytes)
        case .link: checkpoint.finish(rename.source)
        }
    }

    private func update(_ id: UUID, bytes: UInt64, startingBytes: UInt64, startTime: ContinuousClock.Instant) {
        guard let index = rows.firstIndex(where: { $0.id == id }) else { return }
        rows[index].bytes += bytes
        let duration = startTime.duration(to: .now).components
        let seconds = Double(duration.seconds) + Double(duration.attoseconds) / 1e18
        rows[index].rate = Double(rows[index].bytes - startingBytes) / max(0.001, seconds)
    }
    private static func measure(_ fs: any FileSystemProvider, _ path: String,
                                checkpoint: TransferCheckpoint) async throws -> UInt64 {
        try Task.checkCancellation()
        if checkpoint.contains(path) { return 0 }
        guard let item = try await fs.stat(path) else { throw AirError("Объект исчез: \(path)") }
        if item.link { return 0 }
        if item.regular { return item.size }
        guard item.directory else { throw AirError("Передача специальных файлов недоступна: \(path)") }
        var total: UInt64 = 0
        for entry in try await fs.list(path) {
            total += try await measure(fs, child(path, entry.name), checkpoint: checkpoint)
        }
        return total
    }
    private func copy(_ job: Transfer, from: String, to initial: String,
                      checkpoint: TransferCheckpoint, progress: (UInt64) -> Void) async throws {
        try Task.checkCancellation()
        if checkpoint.contains(from) { return }
        guard let item = try await job.source.stat(from), item.directory || item.regular || item.link else {
            throw AirError("Источник изменился: \(from)")
        }
        let previous = checkpoint.directory(for: from)
        var to = previous ?? initial
        var existing = try await job.destination.stat(to)
        if let previous {
            guard item.directory, existing?.directory == true else {
                throw AirError("Каталог передачи изменился: \(previous)")
            }
        } else if let found = existing {
            let answer = remembered.map { ($0, false) } ?? conflict?(to) ?? (.skip, false)
            if answer.1 { remembered = answer.0 }
            switch answer.0 {
            case .skip: checkpoint.finish(from); return
            case .replace:
                let compatible = item.directory ? found.directory : (found.regular || found.link)
                guard compatible else {
                    throw AirError("Типы источника и назначения различаются: \(to)")
                }
            case .keepBoth:
                var suffix = 2
                repeat {
                    to = initial + " (\(suffix))"
                    existing = try await job.destination.stat(to)
                    suffix += 1
                } while existing != nil
            }
        }
        if item.directory {
            if existing == nil { try await job.destination.command(.mkdir, to) }
            checkpoint.rememberDirectory(from, destination: to)
            for entry in try await job.source.list(from) {
                try await copy(job, from: child(from, entry.name), to: child(to, entry.name),
                               checkpoint: checkpoint, progress: progress)
            }
            try? await job.destination.command(.modified(item.modified), to)
            checkpoint.finish(from)
            return
        }
        let parent = (to as NSString).deletingLastPathComponent
        // FTP servers may reject hidden files or require the destination extension.
        let temporaryName = job.destination is FTPService
            ? FTPService.temporaryName(for: to)
            : ".airfile-\(UUID().uuidString).partial"
        let path = child(parent.isEmpty ? "." : parent, temporaryName)
        let local = job.destination as? LocalFileService
        let temporary = TemporaryFile(path: path, kind: item.link ? .link : .regular,
                                      server: local == nil ? job.server : nil, local: local)
        if item.link {
            let target = try await job.source.linkTarget(from)
            try Task.checkCancellation()
            var created = false
            do {
                try await job.destination.createLink(path, target: target)
                created = true
                let rename = PendingRename(source: from, destination: to, content: .link(target: target))
                try await publish(rename, temporary: path, on: job.destination, replacing: existing != nil, checkpoint: checkpoint)
            } catch {
                if created || error is SSHTransportError { await abandon(temporary, on: job.destination, after: error) }
                throw error
            }
            return
        }
        let reader = try await job.source.open(from, writing: false)
        var writer: (any FileStream)?
        var fileBytes: UInt64 = 0
        var hasher = SHA256()
        do {
            let output = try await job.destination.open(path, writing: true)
            writer = output
            while true {
                try Task.checkCancellation()
                let data = try await reader.read()
                if data.isEmpty { break }
                try await output.write(data)
                hasher.update(data: data)
                let count = UInt64(data.count)
                fileBytes += count
                progress(count)
            }
            try await output.close()
            try await reader.close()
            do {
                try await job.destination.command(.modified(item.modified), path)
            } catch let error as SSHTransportError {
                throw error
            } catch {
                // Some servers do not preserve modification times.
            }
            let content = PendingRename.Content.file(bytes: fileBytes, digest: hasher.finalize())
            let rename = PendingRename(source: from, destination: to, content: content)
            try await publish(rename, temporary: path, on: job.destination, replacing: existing != nil, checkpoint: checkpoint)
        } catch {
            try? await reader.close()
            try? await writer?.close()
            if writer != nil || (error is SSHTransportError && local == nil) {
                await abandon(temporary, on: job.destination, after: error)
            }
            throw error
        }
    }

}

func removeTree(_ fs: any FileSystemProvider, _ path: String) async throws {
    if let local = fs as? LocalFileService {
        try await local.removeTree(path)
        return
    }
    guard let item = try await fs.stat(path) else { return }
    if item.directory {
        for entry in try await fs.list(path) {
            try await removeTree(fs, child(path, entry.name))
        }
        try await fs.command(.rmdir, path)
    } else {
        try await fs.command(.unlink, path)
    }
}
