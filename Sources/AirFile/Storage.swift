import Foundation
import Darwin
import CAir
import Security

struct AirError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct SSHTransportError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct Profile: Codable, Identifiable, Sendable {
    var id = UUID()
    var name = ""
    var host = ""
    var port = "22"
    var user = ""
    var local = NSHomeDirectory()
    var remote = "."
}

struct Secrets: Codable, Sendable {
    var password = ""
    var key = ""
    var phrase = ""

}

enum KeychainService {
    static func query(_ id: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.airfile.sftp",
         kSecAttrAccount as String: id.uuidString]
    }
    static func read(_ id: UUID) throws -> Secrets {
        var request = query(id)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return Secrets() }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AirError("Ошибка Связки ключей (\(status))")
        }
        return try JSONDecoder().decode(Secrets.self, from: data)
    }
    static func save(_ secrets: Secrets, for id: UUID) throws {
        let payload = try JSONEncoder().encode(secrets)
        let request = query(id)
        let update = [kSecValueData as String: payload]
        var status = SecItemUpdate(request as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var item = request
            item[kSecValueData as String] = payload
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw AirError("Ошибка Связки ключей (\(status))") }
    }
    static func remove(_ id: UUID) throws {
        let status = SecItemDelete(query(id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AirError("Ошибка Связки ключей (\(status))")
        }
    }
}

struct FileItem: Sendable, Identifiable {
    var name: String
    var size: UInt64
    var mode: UInt
    var modified: Date
    var id: String { name }
    var directory: Bool { mode & 0o170000 == 0o040000 }
    var link: Bool { mode & 0o170000 == 0o120000 }
    var regular: Bool { mode & 0o170000 == 0o100000 }
    var type: String { directory ? "Папка" : link ? "Ссылка" : "Файл" }
    var permissions: String { String(mode & 0o7777, radix: 8) }
}

func child(_ path: String, _ name: String) -> String {
    path.hasSuffix("/") ? path + name : path + "/" + name
}

enum FileCommand: Sendable {
    case mkdir, create, unlink, rmdir, trash
    case rename(String, Bool), chmod(UInt), modified(Date)
}
protocol FileStream: Sendable {
    func read() async throws -> Data
    func write(_ data: Data) async throws
    func close() async throws
}
protocol FileSystemProvider: Sendable {
    func list(_ path: String) async throws -> [FileItem]
    func stat(_ path: String) async throws -> FileItem?
    func command(_ action: FileCommand, _ path: String) async throws
    func linkTarget(_ path: String) async throws -> Data
    func createLink(_ path: String, target: Data) async throws
    func open(_ path: String, writing: Bool) async throws -> any FileStream
}

final class Worker: Sendable {
    let queue: DispatchQueue
    init(_ name: String) { queue = DispatchQueue(label: name, qos: .userInitiated) }
    func run<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { continuation.resume(with: Result(catching: body)) }
        }
    }
}

struct LocalFileService: FileSystemProvider {
    private let worker = Worker("airfile.disk")
    private static func info(_ path: String, name: String) throws -> FileItem? {
        var status = Darwin.stat()
        if lstat(path, &status) != 0 {
            if errno == ENOENT { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        return FileItem(name: name, size: UInt64(max(0, status.st_size)), mode: UInt(status.st_mode),
                        modified: Date(timeIntervalSince1970: Double(status.st_mtimespec.tv_sec)))
    }
    func list(_ path: String) async throws -> [FileItem] {
        try await worker.run {
            try FileManager.default.contentsOfDirectory(atPath: path).compactMap {
                try Self.info(child(path, $0), name: $0)
            }
        }
    }
    func stat(_ path: String) async throws -> FileItem? {
        try await worker.run { try Self.info(path, name: URL(fileURLWithPath: path).lastPathComponent) }
    }
    func command(_ action: FileCommand, _ path: String) async throws {
        try await worker.run {
            let fm = FileManager.default
            let status: Int32
            switch action {
            case .mkdir: try fm.createDirectory(atPath: path, withIntermediateDirectories: false); return
            case .trash: try fm.trashItem(at: URL(fileURLWithPath: path), resultingItemURL: nil); return
            case .create: try LocalStream(path, writing: true).handle.close(); return
            case .unlink: status = unlink(path)
            case .rmdir: status = rmdir(path)
            case let .rename(dest, replace): status = renamex_np(path, dest, replace ? 0 : UInt32(RENAME_EXCL))
            case let .chmod(mode): status = chmod(path, mode_t(mode))
            case let .modified(date):
                try fm.setAttributes([.modificationDate: date], ofItemAtPath: path)
                return
            }
            guard status == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
    }
    func removeTree(_ path: String) async throws {
        try await worker.run {
            let status = air_remove_tree(path)
            if status != 0 { throw POSIXError(POSIXErrorCode(rawValue: status) ?? .EIO) }
        }
    }
    func linkTarget(_ path: String) async throws -> Data {
        try await worker.run {
            var bytes = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
            let capacity = bytes.count
            let count = Darwin.readlink(path, &bytes, capacity)
            guard count >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            guard count < capacity else { throw AirError("Цель ссылки слишком длинная") }
            return Data(bytes: bytes, count: count)
        }
    }
    func createLink(_ path: String, target: Data) async throws {
        try await worker.run {
            guard !target.isEmpty, !target.contains(0) else { throw AirError("Недопустимая цель ссылки") }
            var bytes = target.map { CChar(bitPattern: $0) }
            bytes.append(0)
            guard Darwin.symlink(bytes, path) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        }
    }
    func open(_ path: String, writing: Bool) async throws -> any FileStream {
        try await worker.run { try LocalStream(path, writing: writing) }
    }
}

private final class LocalStream: @unchecked Sendable, FileStream {
    fileprivate let handle: FileHandle
    private let worker = Worker("airfile.stream")
    init(_ path: String, writing: Bool) throws {
        let fd = Darwin.open(path, O_NOFOLLOW | O_NONBLOCK | (writing ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY), 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var status = Darwin.stat()
        guard fstat(fd, &status) == 0, status.st_mode & 0o170000 == 0o100000 else {
            throw AirError("Ожидался обычный файл")
        }
    }
    func read() async throws -> Data {
        try await worker.run { try self.handle.read(upToCount: 256 * 1024) ?? Data() }
    }
    func write(_ data: Data) async throws {
        try await worker.run { try self.handle.write(contentsOf: data) }
    }
    func close() async throws { try await worker.run { try self.handle.close() } }
}

final class SSHSession: @unchecked Sendable {
    // The immutable pointer is exclusively operated on by worker after initialization.
    let worker = Worker("airfile.ssh")
    let pointer: OpaquePointer
    let fingerprint: String
    private init(pointer: OpaquePointer, fingerprint: String) {
        self.pointer = pointer
        self.fingerprint = fingerprint
    }
    static func connect(_ profile: Profile, timeout: Int) async throws -> SSHSession {
        guard let port = UInt16(profile.port), port > 0, !profile.host.isEmpty, !profile.user.isEmpty else {
            throw AirError("Укажите хост, пользователя и порт от 1 до 65535")
        }
        return try await Worker("airfile.connect").run {
            var digest = [UInt8](repeating: 0, count: 32)
            guard let pointer = air_connect(profile.host, UInt32(port), Int32(timeout * 1000), &digest) else {
                throw SSHTransportError("Не удалось установить SSH-соединение")
            }
            let value = Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
            return SSHSession(pointer: pointer, fingerprint: "SHA256:" + value)
        }
    }
    func authenticate(_ user: String, _ secret: Secrets) async throws {
        try await worker.run {
            let status = air_auth(self.pointer, user, secret.password, secret.key, secret.phrase)
            switch Int(status) {
            case Int(AIR_PPK_INVALID): throw AirError("Не удалось прочитать ключ PuTTY. Поддерживаются PPK версий 2 и 3.")
            case Int(AIR_PPK_PASSPHRASE): throw AirError("Проверьте парольную фразу ключа PuTTY.")
            case Int(AIR_PPK_ALGORITHM): throw AirError("Для ключей PuTTY поддерживаются RSA с SHA-2, ECDSA и Ed25519.")
            default: try Self.check(status)
            }
        }
    }
    static func check(_ code: Int32, message: String = "Ошибка SSH/SFTP") throws {
        guard code != 0 else { return }
        let detail = "\(message) (\(code))"
        if air_transport_error(code) != 0 { throw SSHTransportError(detail) }
        throw AirError(detail)
    }
    func verifyConnection() async throws {
        try await worker.run {
            try Self.check(air_op(self.pointer, 6, "", "", 0))
        }
    }
    fileprivate func openingError(_ path: String) throws -> Never {
        try Self.check(air_last_error(pointer), message: "Не удалось открыть \(path)")
        throw AirError("Не удалось открыть \(path)")
    }
    deinit { air_close(pointer) }
}

struct RemoteFileService: FileSystemProvider {
    let session: SSHSession
    private func item(_ name: String, _ attributes: AirStat) -> FileItem {
        FileItem(name: name, size: attributes.size, mode: attributes.mode,
                 modified: Date(timeIntervalSince1970: Double(attributes.modified)))
    }
    func list(_ path: String) async throws -> [FileItem] {
        try await session.worker.run {
            guard let handle = air_open(session.pointer, path, 0) else { try session.openingError(path) }
            defer { _ = air_end(session.pointer, handle) }
            var result: [FileItem] = []
            var buffer = [CChar](repeating: 0, count: 65536)
            var attributes = AirStat()
            while true {
                let count = air_next(session.pointer, handle, &buffer, buffer.count, &attributes)
                if count == 0 { return result }
                if count < 0 { try SSHSession.check(count) }
                guard let name = String(bytes: buffer.prefix(Int(count)).map({ UInt8(bitPattern: $0) }), encoding: .utf8),
                      !name.isEmpty, !name.contains("/"), !name.contains("\0") else {
                    throw AirError("Сервер вернул недопустимое имя файла")
                }
                if name != "." && name != ".." { result.append(item(name, attributes)) }
            }
        }
    }
    func stat(_ path: String) async throws -> FileItem? {
        try await session.worker.run {
            var attributes = AirStat()
            let code = air_stat(session.pointer, path, &attributes)
            if code == 1 { return nil }
            try SSHSession.check(code)
            return item((path as NSString).lastPathComponent, attributes)
        }
    }
    func command(_ action: FileCommand, _ path: String) async throws {
        if case .create = action {
            try await open(path, writing: true).close()
            return
        }
        try await session.worker.run {
            let operation: (Int32, String, UInt)
            switch action {
            case .mkdir: operation = (0, "", 0)
            case .unlink: operation = (1, "", 0)
            case .rmdir: operation = (2, "", 0)
            case let .rename(dest, replace): operation = (3, dest, replace ? 1 : 0)
            case let .chmod(mode): operation = (4, "", mode)
            case let .modified(date): operation = (5, "", UInt(max(0, date.timeIntervalSince1970)))
            default: throw AirError("Операция недоступна на сервере")
            }
            try SSHSession.check(air_op(session.pointer, operation.0, path, operation.1, operation.2))
        }
    }
    func linkTarget(_ path: String) async throws -> Data {
        try await session.worker.run {
            var bytes = [CChar](repeating: 0, count: 65536)
            let capacity = UInt32(bytes.count)
            let count = air_readlink(session.pointer, path, &bytes, capacity)
            if count < 0 { try SSHSession.check(count) }
            guard count > 0, count < capacity else { throw AirError("Недопустимая цель ссылки") }
            return Data(bytes: bytes, count: Int(count))
        }
    }
    func createLink(_ path: String, target: Data) async throws {
        try await session.worker.run {
            guard !target.isEmpty, !target.contains(0), let length = UInt32(exactly: target.count) else {
                throw AirError("Недопустимая цель ссылки")
            }
            try target.withUnsafeBytes {
                try SSHSession.check(air_symlink(session.pointer, path, $0.bindMemory(to: CChar.self).baseAddress, length))
            }
        }
    }
    func open(_ path: String, writing: Bool) async throws -> any FileStream {
        try await session.worker.run {
            guard let handle = air_open(session.pointer, path, writing ? 2 : 1) else {
                try session.openingError(path)
            }
            return RemoteStream(session: session, handle: handle)
        }
    }
}

private final class RemoteStream: @unchecked Sendable, FileStream {
    let session: SSHSession
    private var handle: UnsafeMutableRawPointer?
    init(session: SSHSession, handle: UnsafeMutableRawPointer) {
        self.session = session
        self.handle = handle
    }
    func read() async throws -> Data {
        try await session.worker.run {
            guard let handle = self.handle else { throw AirError("Файл закрыт") }
            var data = Data(count: 256 * 1024)
            let count = data.withUnsafeMutableBytes { air_io(self.session.pointer, handle, $0.baseAddress, $0.count, 0) }
            if count < 0 { try SSHSession.check(Int32(count), message: "Ошибка чтения SFTP") }
            data.count = count
            return data
        }
    }
    func write(_ data: Data) async throws {
        try await session.worker.run {
            guard let handle = self.handle else { throw AirError("Файл закрыт") }
            try data.withUnsafeBytes { bytes in
                guard let base = bytes.baseAddress else { return }
                var offset = 0
                while offset < bytes.count {
                    let count = air_io(self.session.pointer, handle, UnsafeMutableRawPointer(mutating: base + offset),
                                       bytes.count - offset, 1)
                    if count < 0 { try SSHSession.check(Int32(count), message: "Ошибка записи SFTP") }
                    guard count > 0 else { throw AirError("Не удалось записать данные по SFTP") }
                    offset += count
                }
            }
        }
    }
    func close() async throws {
        try await session.worker.run {
            guard let handle = self.handle else { return }
            self.handle = nil
            try SSHSession.check(air_end(self.session.pointer, handle))
        }
    }
}
