import AppKit
import SwiftUI
import CAir
import OSLog

@MainActor func confirm(_ title: String, _ detail: String, _ button: String) -> Bool {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = detail
    alert.addButton(withTitle: button)
    alert.addButton(withTitle: "Отмена")
    return alert.runModal() == .alertFirstButtonReturn
}

@MainActor func ask(_ title: String, _ value: String = "") -> String? {
    let alert = NSAlert()
    alert.messageText = title
    let field = NSTextField(string: value)
    field.frame = NSRect(x: 0, y: 0, width: 320, height: 24)
    alert.accessoryView = field
    alert.window.initialFirstResponder = field
    alert.addButton(withTitle: "OK")
    alert.addButton(withTitle: "Отмена")
    guard alert.runModal() == .alertFirstButtonReturn else { return nil }
    return field.stringValue
}

@MainActor private func askForVerifiedFingerprint(host: String, old: String, received: String) -> String? {
    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = "Ключ SSH-сервера изменился"
    alert.informativeText = "\(host)\nПолучите SHA-256 отпечаток через консоль провайдера или у администратора. Введите полученный таким способом отпечаток."
    let savedLabel = NSTextField(labelWithString: "Сохранённый: \(old)")
    let receivedLabel = NSTextField(labelWithString: "Полученный: \(received)")
    for label in [savedLabel, receivedLabel] {
        label.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        label.isSelectable = true
    }
    let field = NSTextField()
    field.placeholderString = "Проверенный отпечаток SHA256:…"
    field.setAccessibilityLabel("Проверенный SHA-256 отпечаток сервера")
    let stack = NSStackView(views: [savedLabel, receivedLabel, field])
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 8
    field.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    stack.frame = NSRect(x: 0, y: 0, width: 480, height: 78)
    alert.accessoryView = stack
    alert.window.initialFirstResponder = field
    let replace = alert.addButton(withTitle: "Заменить ключ")
    replace.keyEquivalent = ""
    let cancel = alert.addButton(withTitle: "Отмена")
    cancel.keyEquivalent = "\u{1b}"
    guard alert.runModal() == .alertFirstButtonReturn else { return nil }
    return field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
}

@MainActor @Observable final class FilePanelViewModel {
    var provider: (any FileSystemProvider)?
    var path: String
    var input: String
    var entries: [FileItem] = []
    var filtered: [FileItem] = []
    var selected: Set<String> = []
    var hidden = false { didSet { filter() } }
    var column = "name"
    var ascending = true
    private let sorting = Worker("airfile.sort")
    var past: [String] = []
    var future: [String] = []
    var loading = false
    var error: String?
    var onConnectionLost: (() -> Void)?
    private var generation = 0
    let remote: Bool

    init(path: String, remote: Bool = false) {
        self.path = path
        self.input = path
        self.remote = remote
        if !remote { provider = LocalFileService() }
    }
    var selection: [FileItem] { filtered.filter { selected.contains($0.name) } }
    func filter() {
        filtered = Self.sorted(entries, hidden: hidden, column: column, ascending: ascending)
        selected.formIntersection(filtered.lazy.map(\.name))
    }
    nonisolated private static func sorted(_ entries: [FileItem], hidden: Bool,
                                            column: String, ascending: Bool) -> [FileItem] {
        entries.filter { hidden || !$0.name.hasPrefix(".") }.sorted { a, b in
            if a.directory != b.directory { return a.directory }
            let comparison: ComparisonResult
            switch column {
            case "size": comparison = a.size == b.size ? .orderedSame : a.size < b.size ? .orderedAscending : .orderedDescending
            case "date": comparison = a.modified.compare(b.modified)
            case "type": comparison = a.type.compare(b.type)
            case "mode": comparison = a.permissions.compare(b.permissions)
            default: comparison = .orderedSame
            }
            let order = comparison == .orderedSame ? a.name.localizedStandardCompare(b.name) : comparison
            return ascending ? order == .orderedAscending : order == .orderedDescending
        }
    }
    func reset(_ fs: (any FileSystemProvider)?, path: String) {
        generation += 1
        loading = false
        provider = fs
        self.path = path
        input = path
        past = []
        future = []
        selected = []
        entries = []
        filtered = []
        error = nil
    }
    func detachForReconnect() {
        generation += 1
        provider = nil
        loading = false
        input = path
    }
    @discardableResult func navigate(_ requested: String, record: Bool = true) async -> Bool {
        guard let provider, !requested.isEmpty, !requested.contains("\0") else { return false }
        let destination = provider is FTPService ? FTPService.normalizedPath(requested) : requested
        generation += 1
        let request = generation
        loading = true
        defer { if generation == request { loading = false } }
        do {
            let items = try await provider.list(destination)
            guard generation == request else { return false }
            let showHidden = hidden
            let sortColumn = column
            let sortAscending = ascending
            let sorted = try await sorting.run {
                Self.sorted(items, hidden: showHidden, column: sortColumn, ascending: sortAscending)
            }
            guard generation == request else { return false }
            if path != destination {
                if record { past.append(path); future.removeAll() }
                selected = []
            }
            path = destination
            input = destination
            entries = items
            if showHidden == hidden && sortColumn == column && sortAscending == ascending {
                filtered = sorted
                selected.formIntersection(filtered.lazy.map(\.name))
            } else {
                filter()
            }
            error = nil
            return true
        } catch {
            guard generation == request else { return false }
            self.error = error.localizedDescription
            if error is SSHTransportError { onConnectionLost?() }
            return false
        }
    }
    func back() async {
        guard let target = past.last else { return }
        let origin = path
        if await navigate(target, record: false), past.last == target { past.removeLast(); future.append(origin) }
    }
    func forward() async {
        guard let target = future.last else { return }
        let origin = path
        if await navigate(target, record: false), future.last == target { future.removeLast(); past.append(origin) }
    }
    func up() async {
        if remote && !path.hasPrefix("/") {
            await navigate(child(path, ".."))
        } else {
            await navigate((path as NSString).deletingLastPathComponent.isEmpty ? "/" : (path as NSString).deletingLastPathComponent)
        }
    }
    func open() async {
        guard selection.count == 1, let entry = selection.first, entry.directory || entry.link else { return }
        await navigate(child(path, entry.name))
    }
    func operate(_ action: String) async {
        guard let provider else { return }
        let items = selection
        let directory = path
        do {
            switch action {
            case "folder", "file":
                guard let name = ask(action == "folder" ? "Имя папки" : "Имя файла") else { return }
                try validate(name)
                try await provider.command(action == "folder" ? .mkdir : .create, child(directory, name))
            case "rename":
                guard items.count == 1, let item = items.first, let name = ask("Новое имя", item.name),
                      name != item.name else { return }
                try validate(name)
                try await provider.command(.rename(child(directory, name), false), child(directory, item.name))
            case "delete", "permanent":
                guard !items.isEmpty else { return }
                if remote || action == "permanent" {
                    guard confirm("Удалить безвозвратно?", "Объектов: \(items.count)", "Удалить") else { return }
                }
                for item in items {
                    let target = child(directory, item.name)
                    if remote || action == "permanent" { try await removeTree(provider, target) }
                    else { try await provider.command(.trash, target) }
                }
            case "chmod":
                guard remote, !items.isEmpty, items.allSatisfy({ !$0.link }),
                      let value = ask("Права доступа (восьмеричные)", items[0].permissions) else { return }
                guard let mode = UInt(value, radix: 8), mode <= 0o7777 else { throw AirError("Введите права от 0000 до 7777") }
                for item in items { try await provider.command(.chmod(mode), child(directory, item.name)) }
            case "path":
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(items.map { child(directory, $0.name) }.joined(separator: "\n"), forType: .string)
                return
            default: return
            }
            if path == directory { await navigate(directory) }
        } catch {
            if let failed = provider as? RemoteFileService, error is SSHTransportError {
                if let current = self.provider as? RemoteFileService, current.session === failed.session {
                    self.error = error.localizedDescription
                    onConnectionLost?()
                }
                return
            }
            if path == directory { await navigate(directory) }
            self.error = error.localizedDescription
        }
    }
    private func validate(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
            throw AirError("Недопустимое имя файла")
        }
    }
}

@MainActor @Observable final class ConnectionManager {
    let local = FilePanelViewModel(path: NSHomeDirectory())
    let remote = FilePanelViewModel(path: ".", remote: true)
    let transfers = TransferQueue()
    @ObservationIgnored private let keychain = Worker("airfile.keychain")
    @ObservationIgnored private let log = Logger(subsystem: "com.airfile.sftp", category: "connection")
    @ObservationIgnored private var monitor: Task<Void, Never>?
    @ObservationIgnored private var recoveryTask: Task<Void, Never>?
    private var attempt = UUID()
    private var hostKeyRevision = 0
    var connected: Profile?
    private(set) var interrupted: Profile?
    var profiles: [Profile] = (try? JSONDecoder().decode([Profile].self, from: UserDefaults.standard.data(forKey: "profiles") ?? Data())) ?? []
    var connecting = false
    var error: String?
    var manager = false
    var right = false
    var panel: FilePanelViewModel { right ? remote : local }
    init() {
        remote.onConnectionLost = { [weak self] in self?.connectionLost() }
        transfers.onConnectionLost = { [weak self] in self?.connectionLost() }
        transfers.onFinish = { [weak self] in
            guard let self else { return }
            Task {
                async let a = local.loading ? false : local.navigate(local.path)
                async let b = remote.loading ? false : remote.navigate(remote.path)
                _ = await (a, b)
            }
        }
        transfers.conflict = { path in
            let alert = NSAlert()
            alert.messageText = "Объект уже существует"
            alert.informativeText = path
            alert.addButton(withTitle: "Заменить")
            alert.addButton(withTitle: "Пропустить")
            alert.addButton(withTitle: "Сохранить оба")
            alert.showsSuppressionButton = true
            alert.suppressionButton?.title = "Для всех конфликтов"
            let response = alert.runModal()
            let choice: ConflictChoice = response == .alertFirstButtonReturn ? .replace :
                response == .alertThirdButtonReturn ? .keepBoth : .skip
            return (choice, alert.suppressionButton?.state == .on)
        }
    }
    func secrets(_ profile: Profile) async throws -> Secrets {
        try await keychain.run { try KeychainService.read(profile.id) }
    }
    func save(_ profile: Profile, secrets: Secrets) async throws {
        try await keychain.run { try KeychainService.save(secrets, for: profile.id) }
        if let i = profiles.firstIndex(where: { $0.id == profile.id }) { profiles[i] = profile }
        else { profiles.append(profile) }
        UserDefaults.standard.set(try JSONEncoder().encode(profiles), forKey: "profiles")
    }
    func delete(_ profile: Profile) async throws {
        try await keychain.run { try KeychainService.remove(profile.id) }
        profiles.removeAll { $0.id == profile.id }
        UserDefaults.standard.set(try JSONEncoder().encode(profiles), forKey: "profiles")
    }
    func disconnect() {
        attempt = UUID()
        monitor?.cancel()
        monitor = nil
        recoveryTask?.cancel()
        recoveryTask = nil
        transfers.discardAll()
        connected = nil
        interrupted = nil
        connecting = false
        error = nil
        remote.reset(nil, path: ".")
    }
    func connect(_ profile: Profile) async {
        if interrupted?.id == profile.id {
            retryConnection(reviewChangedKey: true)
            return
        }
        disconnect()
        let token = attempt
        connecting = true
        defer { if token == attempt { connecting = false } }
        do {
            let provider = try await open(profile, token: token, allowNewHost: true, reviewChangedKey: true)
            guard token == attempt else { return }
            let path = profile.remote.isEmpty ? "." : profile.remote
            remote.reset(provider, path: path)
            connected = profile
            transfers.registerCleanupConnection(provider, server: TransferServer(profile: profile, remote: provider))
            manager = false
            watch(provider, token: token)
            async let localFolder = local.navigate(profile.local.isEmpty ? NSHomeDirectory() : profile.local)
            async let remoteFolder = remote.navigate(path)
            _ = await (localFolder, remoteFolder)
        } catch is CancellationError {
            return
        } catch {
            if token == attempt { self.error = error.localizedDescription }
        }
    }

    private func hostKeyEndpoint(_ profile: Profile) -> String {
        "hostkey.\(profile.host.lowercased()):\(UInt16(profile.port) ?? 22)"
    }

    func canForgetHostKey(_ profile: Profile) -> Bool {
        _ = hostKeyRevision
        guard profile.ftp != true, !connecting, !profile.host.isEmpty, let port = UInt16(profile.port), port > 0 else { return false }
        let endpoint = hostKeyEndpoint(profile)
        return connected.map(hostKeyEndpoint) != endpoint
            && UserDefaults.standard.string(forKey: endpoint) != nil
    }

    @discardableResult func forgetHostKey(_ profile: Profile) -> Bool {
        guard canForgetHostKey(profile) else { return false }
        let endpoint = hostKeyEndpoint(profile)
        let saved = UserDefaults.standard.string(forKey: endpoint)
        let address = "\(profile.host):\(UInt16(profile.port) ?? 22)"
        guard confirm("Забыть ключ сервера?", "\(address)\nПри следующем подключении сверьте отпечаток с администратором, прежде чем доверять ключу.", "Забыть ключ сервера"),
              canForgetHostKey(profile), UserDefaults.standard.string(forKey: endpoint) == saved else { return false }
        UserDefaults.standard.removeObject(forKey: endpoint)
        hostKeyRevision += 1
        error = nil
        return true
    }

    private func open(_ profile: Profile, token: UUID, allowNewHost: Bool,
                      reviewChangedKey: Bool) async throws -> RemoteFileService {
        let timeout = max(1, min(120, UserDefaults.standard.object(forKey: "timeout") as? Int ?? 20))
        if profile.ftp == true {
            let ftp = try FTPService(profile, try await secrets(profile), timeout)
            try await ftp.verifyConnection()
            try checkAttempt(token)
            return ftp
        }
        let session = try await SSHSession.connect(profile, timeout: timeout)
        try checkAttempt(token)
        let endpoint = hostKeyEndpoint(profile)
        if let known = UserDefaults.standard.string(forKey: endpoint) {
            if known != session.fingerprint {
                guard reviewChangedKey else {
                    throw AirError("Ключ сервера изменился. Запустите переподключение вручную, чтобы сверить отпечатки.")
                }
                let address = "\(profile.host):\(UInt16(profile.port) ?? 22)"
                let verified = askForVerifiedFingerprint(host: address, old: known, received: session.fingerprint)
                try checkAttempt(token)
                guard let verified else { throw AirError("Ключ сервера не подтверждён. Подключение заблокировано.") }
                guard verified == session.fingerprint else {
                    throw AirError("Введённый SHA-256 отпечаток не совпадает с ключом сервера. Подключение заблокировано.")
                }
                guard UserDefaults.standard.string(forKey: endpoint) == known else {
                    throw AirError("Сохранённый отпечаток изменился. Начните подключение заново.")
                }
                UserDefaults.standard.set(session.fingerprint, forKey: endpoint)
            }
        } else {
            guard allowNewHost else { throw AirError("Отпечаток сервера отсутствует. Переподключение заблокировано.") }
            guard confirm("Подтвердить ключ сервера?", "\(profile.host)\n\(session.fingerprint)\nСверьте отпечаток с администратором сервера.", "Доверять") else {
                throw CancellationError()
            }
            try checkAttempt(token)
            UserDefaults.standard.set(session.fingerprint, forKey: endpoint)
        }
        let secret = try await secrets(profile)
        try checkAttempt(token)
        try await session.authenticate(profile.user, secret)
        try checkAttempt(token)
        return SFTPService(ssh: session)
    }

    private func checkAttempt(_ token: UUID) throws {
        try Task.checkCancellation()
        guard token == attempt else { throw CancellationError() }
    }

    private func watch(_ provider: RemoteFileService, token: UUID) {
        monitor?.cancel()
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(15))
                    try await provider.session.verifyConnection()
                } catch {
                    guard !Task.isCancelled, let self, token == attempt else { return }
                    connectionLost()
                    return
                }
            }
        }
    }

    private func connectionLost() {
        guard let profile = connected else { return }
        log.notice("Remote connection interrupted")
        attempt = UUID()
        monitor?.cancel()
        monitor = nil
        connected = nil
        interrupted = profile
        remote.detachForReconnect()
        transfers.pauseForConnection()
        retryConnection()
    }

    func retryConnection(reviewChangedKey: Bool = false) {
        guard let profile = interrupted, recoveryTask == nil else { return }
        let token = attempt
        connecting = true
        error = nil
        recoveryTask = Task { [weak self] in
            await self?.recover(profile, token: token, reviewChangedKey: reviewChangedKey)
        }
    }

    private func recover(_ profile: Profile, token: UUID, reviewChangedKey: Bool) async {
        var delay = 1
        while !Task.isCancelled, token == attempt {
            do {
                let provider = try await open(profile, token: token, allowNewHost: reviewChangedKey, reviewChangedKey: reviewChangedKey)
                try await provider.session.verifyConnection()
                try checkAttempt(token)
                recoveryTask = nil
                connecting = false
                error = nil
                interrupted = nil
                connected = profile
                remote.provider = provider
                manager = false
                watch(provider, token: token)
                transfers.registerCleanupConnection(provider, server: TransferServer(profile: profile, remote: provider))
                transfers.resumeAfterConnection()
                log.info("Remote connection restored")
                await remote.navigate(remote.path, record: false)
                return
            } catch is CancellationError {
                if token == attempt {
                    recoveryTask = nil
                    connecting = false
                }
                return
            } catch {
                guard !Task.isCancelled, token == attempt else { return }
                self.error = error.localizedDescription
                guard error is SSHTransportError else {
                    recoveryTask = nil
                    connecting = false
                    return
                }
                do { try await Task.sleep(for: .seconds(delay)) }
                catch { return }
                delay = min(delay * 2, 30)
            }
        }
    }

    func transfer(from source: FilePanelViewModel) {
        let destination = source.remote ? local : remote
        guard let a = source.provider, let b = destination.provider, let profile = connected,
              let browserRemote = remote.provider as? RemoteFileService else { return }
        let endpoint = hostKeyEndpoint(profile)
        let server = TransferServer(profile: profile, remote: browserRemote)
        let timeout = max(1, min(120, UserDefaults.standard.object(forKey: "timeout") as? Int ?? 20))
        let vault = keychain
        let openRemote: @Sendable () async throws -> RemoteFileService = {
            if profile.ftp == true {
                return try FTPService(profile, try await vault.run { try KeychainService.read(profile.id) }, timeout)
            }
            let session = try await SSHSession.connect(profile, timeout: timeout)
            guard session.fingerprint == UserDefaults.standard.string(forKey: endpoint) else {
                throw AirError("Ключ сервера изменился. Передача заблокирована.")
            }
            let secret = try await vault.run { try KeychainService.read(profile.id) }
            try Task.checkCancellation()
            try await session.authenticate(profile.user, secret)
            return SFTPService(ssh: session)
        }
        transfers.enqueue(source.selection.map {
            Transfer(name: $0.name, source: a, destination: b,
                     from: child(source.path, $0.name), to: child(destination.path, $0.name),
                     openRemote: openRemote, upload: !source.remote, server: server)
        })
    }
}
