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
    var ftp: Bool? // Profiles saved before FTP support default to SFTP.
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

protocol RemoteSession: AnyObject, Sendable {
    var fingerprint: String { get }
    func verifyConnection() async throws
}

protocol RemoteFileService: FileSystemProvider {
    var session: any RemoteSession { get }
}

final class SSHSession: RemoteSession, @unchecked Sendable {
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

struct SFTPService: RemoteFileService {
    let ssh: SSHSession
    var session: any RemoteSession { ssh }
    private func item(_ name: String, _ attributes: AirStat) -> FileItem {
        FileItem(name: name, size: attributes.size, mode: attributes.mode,
                 modified: Date(timeIntervalSince1970: Double(attributes.modified)))
    }
    func list(_ path: String) async throws -> [FileItem] {
        try await ssh.worker.run {
            guard let handle = air_open(ssh.pointer, path, 0) else { try ssh.openingError(path) }
            defer { _ = air_end(ssh.pointer, handle) }
            var result: [FileItem] = []
            var buffer = [CChar](repeating: 0, count: 65536)
            var attributes = AirStat()
            while true {
                let count = air_next(ssh.pointer, handle, &buffer, buffer.count, &attributes)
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
        try await ssh.worker.run {
            var attributes = AirStat()
            let code = air_stat(ssh.pointer, path, &attributes)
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
        try await ssh.worker.run {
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
            try SSHSession.check(air_op(ssh.pointer, operation.0, path, operation.1, operation.2))
        }
    }
    func linkTarget(_ path: String) async throws -> Data {
        try await ssh.worker.run {
            var bytes = [CChar](repeating: 0, count: 65536)
            let capacity = UInt32(bytes.count)
            let count = air_readlink(ssh.pointer, path, &bytes, capacity)
            if count < 0 { try SSHSession.check(count) }
            guard count > 0, count < capacity else { throw AirError("Недопустимая цель ссылки") }
            return Data(bytes: bytes, count: Int(count))
        }
    }
    func createLink(_ path: String, target: Data) async throws {
        try await ssh.worker.run {
            guard !target.isEmpty, !target.contains(0), let length = UInt32(exactly: target.count) else {
                throw AirError("Недопустимая цель ссылки")
            }
            try target.withUnsafeBytes {
                try SSHSession.check(air_symlink(ssh.pointer, path, $0.bindMemory(to: CChar.self).baseAddress, length))
            }
        }
    }
    func open(_ path: String, writing: Bool) async throws -> any FileStream {
        try await ssh.worker.run {
            guard let handle = air_open(ssh.pointer, path, writing ? 2 : 1) else {
                try ssh.openingError(path)
            }
            return RemoteStream(session: ssh, handle: handle)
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

final class FTPService: RemoteFileService, RemoteSession {
    var session: any RemoteSession { self }
    let fingerprint = "FTP"
    private let root: String
    private let user: String
    private let password: String
    private let timeout: Int32
    private let worker = Worker("airfile.ftp.commands")

    init(_ profile: Profile, _ secret: Secrets, _ timeout: Int) throws {
        guard let port = UInt16(profile.port), port > 0, !profile.user.isEmpty,
              !profile.host.isEmpty, !profile.host.contains(where: { "/?#@%".contains($0) }),
              ![profile.host, profile.user, secret.password].contains(where: {
                  $0.utf8.contains { [0, 10, 13].contains($0) }
              }) else { throw AirError("Проверьте параметры FTP") }
        let host = profile.host.contains(":") && !profile.host.hasPrefix("[") ? "[\(profile.host)]" : profile.host
        root = "ftp://\(host):\(port)/"
        user = profile.user
        password = secret.password
        self.timeout = Int32(timeout)
    }

    // A fresh FTP connection starts in the login directory. Avoid sending CWD .
    // and collapse parent navigation before curl splits the path into CWD commands.
    static func normalizedPath(_ path: String) -> String {
        let absolute = path.hasPrefix("/")
        var parts: [Substring] = []
        for part in path.split(separator: "/") {
            if part == "." { continue }
            if part == ".." {
                if let last = parts.last, last != ".." {
                    parts.removeLast()
                    continue
                }
                if absolute { continue }
            }
            parts.append(part)
        }
        if absolute { return "/" + parts.joined(separator: "/") }
        return parts.isEmpty ? "." : parts.joined(separator: "/")
    }

    private func url(_ path: String) throws -> String {
        guard !path.utf8.contains(where: { [0, 10, 13].contains($0) }),
              let escaped = path.addingPercentEncoding(withAllowedCharacters:
                CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "/-._~"))) else {
            throw AirError("Недопустимый путь FTP")
        }
        return root + escaped
    }

    static func temporaryName(for destination: String) -> String {
        // Xbox FATX limits the entire filename to 42 characters.
        let token = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        let name = String(token.prefix(16))
        let ext = (destination as NSString).pathExtension
        return ext.isEmpty ? name : name + "." + ext
    }

    private func request(_ first: String, _ second: String? = nil) async throws {
        try await worker.run {
            try self.perform(self.root, first: first, second: second)
        }
    }

    private func perform(_ address: String, fd: Int32 = -1, writing: Bool = false,
                         first: String? = nil, second: String? = nil, mlsd: Bool = false,
                         path: String? = nil) throws {
        var reply = [CChar](repeating: 0, count: 512)
        let code = air_ftp(address, user, password, timeout, fd, writing ? 1 : 0,
                           first, second, mlsd ? 1 : 0, &reply, reply.count)
        guard code != 0 else { return }
        let response = String(decoding: reply.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let detail = response.isEmpty ? "" : ": " + response
        switch code {
        case 6, 7, 18, 28, 52, 55, 56: throw SSHTransportError("Соединение FTP прервано (\(code))")
        case 25:
            let folder = ((path ?? "") as NSString).deletingLastPathComponent
            let destination = folder.isEmpty ? "." : folder
            let message = "Сервер отклонил загрузку (FTP 25)" + detail
            throw AirError(message + "\nПапка FTP: \(destination)\nПроверьте права на запись и свободное место.")
        case 67: throw AirError("Сервер FTP отклонил вход")
        default: throw AirError("Ошибка FTP (\(code))" + detail)
        }
    }

    func verifyConnection() async throws { try await request("NOOP") }

    private func stream(_ path: String, writing: Bool, mlsd: Bool = false) throws -> FTPStream {
        let normalized = Self.normalizedPath(path)
        let target = normalized == "." ? "" : path.hasSuffix("/") ? child(normalized, "") : normalized
        let address = try url(target)
        return try FTPStream(writing: writing) { fd in
            try self.perform(address, fd: fd, writing: writing, mlsd: mlsd, path: normalized)
        }
    }

    func open(_ path: String, writing: Bool) async throws -> any FileStream {
        try stream(path, writing: writing)
    }

    func list(_ path: String) async throws -> [FileItem] {
        let directory = path == "." ? "" : child(path, "")
        do {
            let entries = try parseMLSD(await listing(directory, mlsd: true))
            if !entries.isEmpty { return entries }
        } catch let error as SSHTransportError {
            throw error
        } catch is AirError {
            // Some servers reject MLSD or return a nonstandard listing.
        }
        return try parseLIST(await listing(directory, mlsd: false))
    }

    private func listing(_ directory: String, mlsd: Bool) async throws -> String {
        let input = try stream(directory, writing: false, mlsd: mlsd)
        var bytes = Data()
        while true {
            let part = try await input.read()
            if part.isEmpty { break }
            bytes.append(part)
        }
        try await input.close()
        guard let text = String(data: bytes, encoding: .utf8) else {
            throw AirError("Ожидаются имена файлов FTP в UTF-8")
        }
        return text
    }

    private func parseMLSD(_ text: String) throws -> [FileItem] {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMddHHmmss"
        return try text.split(whereSeparator: { $0.isNewline }).compactMap { line in
            guard let space = line.firstIndex(of: " ") else { throw AirError("Ошибка списка MLSD") }
            let name = String(line[line.index(after: space)...])
            guard !name.isEmpty, !name.contains("/") else { throw AirError("Ошибка списка MLSD") }
            var facts: [String: String] = [:]
            for fact in line[..<space].split(separator: ";") {
                let pair = fact.split(separator: "=", maxSplits: 1)
                if pair.count == 2 { facts[pair[0].lowercased()] = String(pair[1]) }
            }
            guard facts["type"] != nil else { throw AirError("Ошибка списка MLSD") }
            if name == "." || name == ".." { return nil }
            let type: UInt
            switch facts["type"]?.lowercased() {
            case "cdir", "pdir": return nil
            case "dir": type = 0o040000
            case "file": type = 0o100000
            default: type = 0
            }
            let mode = UInt(facts["unix.mode"] ?? "", radix: 8) ?? 0
            let date = formatter.date(from: String((facts["modify"] ?? "").prefix(14)))
            return FileItem(name: name, size: UInt64(facts["size"] ?? "") ?? 0,
                            mode: type | (mode & 0o7777), modified: date ?? Date(timeIntervalSince1970: 0))
        }
    }

    private func parseLIST(_ text: String) throws -> [FileItem] {
        let unix = try NSRegularExpression(pattern: #"^([dlbcpso-][rwxstST-]{9})[+@.]?\s+\d+\s+\S+\s+(?:\S+\s+)?(\d+)\s+(\S+\s+\d+\s+[\d:]+)\s+(.+)$"#)
        let windows = try NSRegularExpression(pattern: #"^(\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\s+(\d{1,2}:\d{2}\s*(?:AM|PM)?)\s+(<DIR>|\d+)\s+(.+)$"#, options: .caseInsensitive)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        let now = Date()
        let calendar = Calendar(identifier: .gregorian)
        return try text.split(whereSeparator: { $0.isNewline }).compactMap { line in
            let value = String(line)
            if value.isEmpty || value.hasPrefix("total ") { return nil }
            let range = NSRange(value.startIndex..., in: value)
            let match: NSTextCheckingResult
            let isUnix: Bool
            if let result = unix.firstMatch(in: value, range: range) {
                match = result
                isUnix = true
            } else if let result = windows.firstMatch(in: value, range: range) {
                match = result
                isUnix = false
            } else {
                throw AirError("Не удалось разобрать список файлов FTP (LIST)")
            }
            func field(_ index: Int) -> String {
                (value as NSString).substring(with: match.range(at: index))
            }
            var name = field(4)
            var mode: UInt = 0
            let size: UInt64
            var date: Date?
            if isUnix {
                let permissions = field(1)
                switch permissions.first {
                case "d": mode = 0o040000
                case "-": mode = 0o100000
                case "l":
                    mode = 0o120000
                    if let arrow = name.range(of: " -> ") { name = String(name[..<arrow.lowerBound]) }
                default: break
                }
                for (index, flag) in permissions.dropFirst().enumerated() where "-ST".contains(flag) == false {
                    mode |= 1 << (8 - index)
                }
                size = UInt64(field(2)) ?? 0
                let stamp = field(3)
                if stamp.contains(":") {
                    formatter.dateFormat = "MMM d HH:mm yyyy"
                    date = formatter.date(from: stamp + " \(calendar.component(.year, from: now))")
                    if let parsed = date, parsed > now.addingTimeInterval(86400) {
                        date = calendar.date(byAdding: .year, value: -1, to: parsed)
                    }
                } else {
                    formatter.dateFormat = "MMM d yyyy"
                    date = formatter.date(from: stamp)
                }
            } else {
                mode = field(3).uppercased() == "<DIR>" ? 0o040000 : 0o100000
                size = UInt64(field(3)) ?? 0
                let day = field(1).replacingOccurrences(of: "/", with: "-")
                let clock = field(2).replacingOccurrences(of: " ", with: "")
                let year = day.split(separator: "-").last?.count == 4 ? "yyyy" : "yy"
                formatter.dateFormat = "M-d-" + year + (clock.last?.isLetter == true ? " h:mma" : " H:mm")
                date = formatter.date(from: day + " " + clock)
            }
            guard name != ".", name != "..", !name.isEmpty, !name.contains("/") else { return nil }
            return FileItem(name: name, size: size, mode: mode, modified: date ?? Date(timeIntervalSince1970: 0))
        }
    }

    func stat(_ path: String) async throws -> FileItem? {
        let parent = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent
        return try await list(parent.isEmpty ? "." : parent).first { $0.name.utf8.elementsEqual(name.utf8) }
    }

    func command(_ action: FileCommand, _ path: String) async throws {
        _ = try url(path)
        switch action {
        case .mkdir: try await request("MKD " + path)
        case .rmdir: try await request("RMD " + path)
        case .unlink: try await request("DELE " + path)
        case .create:
            guard try await stat(path) == nil else { throw AirError("Файл уже существует") }
            try await open(path, writing: true).close()
        case let .rename(dest, replace):
            _ = try url(dest)
            if !replace, try await stat(dest) != nil { throw AirError("Файл уже существует") }
            try await request("RNFR " + path, "RNTO " + dest)
        case let .chmod(mode): try await request("SITE CHMOD \(String(mode, radix: 8)) " + path)
        case let .modified(date):
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyyyMMddHHmmss"
            try await request("MFMT \(formatter.string(from: date)) " + path)
        case .trash: throw AirError("Корзина недоступна по FTP")
        }
    }

    func linkTarget(_ path: String) async throws -> Data { throw AirError("FTP не поддерживает ссылки") }
    func createLink(_ path: String, target: Data) async throws { throw AirError("FTP не поддерживает ссылки") }
}

private final class FTPStream: FileStream {
    private let worker = Worker("airfile.ftp.stream")
    private let handle: FileHandle
    private let transfer: Task<Void, Error>
    private let writing: Bool

    init(writing: Bool, perform: @escaping @Sendable (Int32) throws -> Void) throws {
        var sockets = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw AirError("Ошибка потока FTP") }
        // Bound memory use by letting the socket buffer apply backpressure to curl.
        for fd in sockets {
            var enabled: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        }
        self.writing = writing
        handle = FileHandle(fileDescriptor: sockets[0], closeOnDealloc: true)
        let fd = sockets[1]
        let network = Worker("airfile.ftp.network")
        transfer = Task.detached {
            try await network.run {
                defer { Darwin.close(fd) }
                try perform(fd)
            }
        }
    }

    func read() async throws -> Data {
        let data = try await worker.run { try self.handle.read(upToCount: 256 * 1024) ?? Data() }
        if data.isEmpty { try await transfer.value }
        return data
    }

    func write(_ data: Data) async throws {
        do { try await worker.run { try self.handle.write(contentsOf: data) } }
        catch {
            try await transfer.value
            throw error
        }
    }

    func close() async throws {
        try await worker.run { try self.handle.close() }
        if writing { try await transfer.value }
    }
}
