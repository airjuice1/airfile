import AppKit
import SwiftUI
import UserNotifications
import UniformTypeIdentifiers

// The property wrapper also builds with Command Line Tools without SwiftUIMacros.
private typealias StoredState<Value> = SwiftUI.State<Value>

@main struct AirFileApp: App {
    @StoredState private var model = ConnectionManager()
    var body: some Scene {
        Window("AirFile", id: "main") {
            BrowserView(model: model)
                .frame(minWidth: 830, minHeight: 470)
        }
        .defaultSize(width: 1120, height: 720)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Подключения") { model.manager = true }.keyboardShortcut("k")
                Button("Обновить") { Task { await model.panel.navigate(model.panel.path) } }.keyboardShortcut("r")
                Button("На уровень выше") { Task { await model.panel.up() } }.keyboardShortcut(.upArrow)
                Button("Скрытые файлы") {
                    let reveal = !model.panel.hidden
                    model.local.hidden = reveal
                    model.remote.hidden = reveal
                }.keyboardShortcut(".", modifiers: [.command, .shift])
            }
            CommandMenu("Файлы") {
                Button("Открыть папку") { Task { await model.panel.open() } }
                    .disabled(model.panel.selected.count != 1)
                Button("Передать") { model.transfer(from: model.panel) }
                    .disabled(model.connected == nil || model.panel.selected.isEmpty)
                Divider()
                Button("Создать пустой файл") { Task { await model.panel.operate("file") } }
                    .disabled(model.panel.provider == nil)
                Button("Создать папку") { Task { await model.panel.operate("folder") } }
                    .disabled(model.panel.provider == nil)
                Button("Переименовать") { Task { await model.panel.operate("rename") } }
                    .disabled(model.panel.selected.count != 1)
                Button("Скопировать путь") { Task { await model.panel.operate("path") } }
                    .keyboardShortcut("c", modifiers: [.command, .option])
                    .disabled(model.panel.selected.isEmpty)
                Button("Права доступа…") { Task { await model.panel.operate("chmod") } }
                    .disabled(!model.panel.remote || model.panel.selected.isEmpty)
                Button("Удалить…") { Task { await model.panel.operate("delete") } }
                    .disabled(model.panel.selected.isEmpty)
                Button("Удалить безвозвратно…") { Task { await model.panel.operate("permanent") } }
                    .disabled(model.panel.remote || model.panel.selected.isEmpty)
            }
        }
        Settings { PreferencesView() }
    }
}

struct PreferencesView: View {
    @AppStorage("timeout") private var timeout = 20
    @AppStorage("parallelism") private var parallelism = 2
    @AppStorage("notifications") private var notifications = false
    @AppStorage("hidden") private var hidden = false
    var body: some View {
        Form {
            Stepper("Таймаут сети: \(timeout) с", value: $timeout, in: 1...120)
            Stepper("Параллельные операции: \(parallelism)", value: $parallelism, in: 1...8)
            Toggle("Показывать скрытые файлы", isOn: $hidden)
            Toggle("Уведомления о передачах", isOn: $notifications)
                .onChange(of: notifications) { _, enabled in
                    if enabled {
                        Task {
                            notifications = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert])) ?? false
                        }
                    }
                }
        }
        .padding(24)
        .frame(width: 390)
    }
}

struct BrowserView: View {
    @Bindable var model: ConnectionManager
    @AppStorage("parallelism") private var parallelism = 2
    @AppStorage("hidden") private var hidden = false
    @StoredState private var focus = UUID()
    var body: some View {
        VStack(spacing: 0) {
            NativeSplit(
                left: AnyView(panel(model.local)),
                right: AnyView(panel(model.remote))
            )
            if !model.transfers.rows.isEmpty {
                Divider()
                queue
            }
            Divider()
            HStack(spacing: 8) {
                Image(systemName: model.connected == nil ? "circle" : "checkmark.circle.fill")
                    .foregroundStyle(model.connected == nil ? Color.secondary : Color.green)
                Text(model.interrupted != nil
                     ? (model.connecting ? "Восстановление соединения…" : "Соединение прервано")
                     : (model.connecting ? "Подключение…" : model.connected.map { "\($0.user)@\($0.host)" } ?? "Сервер не подключён"))
                Spacer()
                if let error = model.error ?? model.remote.error ?? model.panel.error {
                    Text(error).foregroundStyle(.red).textSelection(.enabled).lineLimit(2)
                } else {
                    Text("\(model.panel.filtered.count) объектов · \(model.panel.selected.count) выбрано")
                }
            }
            .font(.caption)
            .padding(.horizontal, 14)
            .frame(minHeight: 27)
        }
        .toolbar {
            ToolbarItemGroup {
                Button("Подключения", systemImage: "server.rack") { model.manager = true }
                if model.interrupted != nil, !model.connecting {
                    Button("Переподключить", systemImage: "arrow.clockwise") { model.retryConnection(reviewChangedKey: true) }
                }
                if model.connected != nil || model.connecting || model.interrupted != nil {
                    Button("Отключить", systemImage: "power") { model.disconnect() }
                }
                Button("Передать", systemImage: model.right ? "arrow.left" : "arrow.right") {
                    model.transfer(from: model.panel)
                }.disabled(model.connected == nil || model.panel.selected.isEmpty)
                Button("Новая папка", systemImage: "folder.badge.plus") { perform("folder", model.panel) }
                    .disabled(model.panel.provider == nil)
            }
        }
        .sheet(isPresented: $model.manager) { ProfilesView(model: model) }
        .task {
            model.transfers.limit = parallelism
            model.local.hidden = hidden
            model.remote.hidden = hidden
            await model.local.navigate(model.local.path)
        }
        .onChange(of: parallelism) { _, value in model.transfers.limit = value }
        .onChange(of: hidden) { _, value in model.local.hidden = value; model.remote.hidden = value }
    }
    private var queue: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Передачи").font(.headline)
                Spacer()
                let total = model.transfers.rows.reduce(UInt64(0)) { $0 + $1.total }
                let bytes = model.transfers.rows.reduce(UInt64(0)) { $0 + $1.bytes }
                if total > 0 {
                    ProgressView(value: min(Double(bytes) / Double(total), 1)).frame(width: 94)
                    Text(formatBytes(bytes))
                }
                Button("Отменить все") { model.transfers.cancelAll() }.disabled(!model.transfers.active)
                Button("Очистить") { model.transfers.rows.removeAll { $0.finished } }.disabled(model.transfers.rows.allSatisfy { !$0.finished })
            }
            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(model.transfers.rows, id: \.id) { row in
                        HStack {
                            Text(row.name).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
                            if row.total > 0 {
                                ProgressView(value: min(Double(row.bytes) / Double(row.total), 1)).frame(width: 80)
                            }
                            Text(formatBytes(row.bytes))
                            if row.rate > 0, !row.finished {
                                Text("\(formatBytes(UInt64(row.rate)))/с")
                                if row.total > row.bytes {
                                    let seconds = min(359999, Int((Double(row.total - row.bytes) / row.rate).rounded(.up)))
                                    Text(Duration.seconds(seconds).formatted(.time(pattern: .hourMinuteSecond)))
                                }
                            }
                            Text(row.state).lineLimit(1).help(row.state).textSelection(.enabled)
                            if !row.finished {
                                Button("Отменить") { model.transfers.cancel(row.id) }
                            } else if row.retryable {
                                Button("Повторить") { model.transfers.retry(row.id) }
                            }
                        }
                        .font(.caption)
                    }
                }
            }
            .frame(maxHeight: 125)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .frame(height: 145)
    }
    private func panel(_ vm: FilePanelViewModel) -> some View {
        @Bindable var vm = vm
        let active = vm.remote == model.right
        return VStack(spacing: 0) {
            HStack(spacing: 7) {
                Image(systemName: vm.remote ? "externaldrive.connected.to.line.below" : "internaldrive")
                    .foregroundStyle(active ? Color.accentColor : Color.secondary)
                Text(vm.remote ? "Сервер" : "Локально").font(.caption.weight(.semibold))
                Spacer()
                icon("Назад", "chevron.left", vm.past.isEmpty) { await vm.back() }
                icon("Вперёд", "chevron.right", vm.future.isEmpty) { await vm.forward() }
                icon("На уровень выше", "arrow.up", vm.provider == nil) { await vm.up() }
                icon("Обновить", "arrow.clockwise", vm.provider == nil) { await vm.navigate(vm.path) }
            }
            .padding(.horizontal, 10).padding(.top, 6)
            HStack {
                TextField("Путь", text: $vm.input)
                    .font(.system(.callout, design: .monospaced))
                    .disabled(vm.provider == nil)
                    .onSubmit { Task { await vm.navigate(vm.input) } }
                if vm.loading { ProgressView().controlSize(.mini) }
            }.padding(8)
            Divider()
            if vm.provider == nil {
                ContentUnavailableView {
                    Label(model.interrupted == nil ? "Сервер не подключён" : "Соединение прервано",
                          systemImage: "server.rack")
                } actions: {
                    Button("Подключения") { model.manager = true }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                FileTable(vm: vm, focus: active ? focus : nil, activate: { model.right = vm.remote },
                          action: { perform($0, vm) }, canTransfer: model.connected != nil)
            }
        }.frame(minWidth: 255, maxHeight: .infinity)
    }
    private func icon(_ title: String, _ image: String, _ disabled: Bool,
                      _ action: @escaping @MainActor () async -> Void) -> some View {
        Button { Task { await action() } } label: { Image(systemName: image) }
            .buttonStyle(.borderless).help(title).accessibilityLabel(title).disabled(disabled)
    }
    private func perform(_ action: String, _ vm: FilePanelViewModel) {
        switch action {
        case "tab":
            if model.remote.provider != nil { model.right.toggle(); focus = UUID() }
        case "transfer": model.transfer(from: vm)
        case "cancel":
            if let last = model.transfers.rows.last(where: { !$0.finished }) { model.transfers.cancel(last.id) }
            else { vm.selected = [] }
        case "open": Task { await vm.open() }
        default: Task { await vm.operate(action) }
        }
    }
}

func formatBytes(_ value: UInt64) -> String {
    Int64(clamping: value).formatted(.byteCount(style: .file))
}

struct NativeSplit: NSViewControllerRepresentable {
    let left: AnyView
    let right: AnyView
    func makeNSViewController(context: Context) -> NSSplitViewController {
        let controller = NSSplitViewController()
        controller.splitView.isVertical = true
        controller.splitView.autosaveName = "AirFile.Panels"
        for view in [left, right] {
            let item = NSSplitViewItem(viewController: NSHostingController(rootView: view))
            item.minimumThickness = 255
            controller.addSplitViewItem(item)
        }
        return controller
    }
    func updateNSViewController(_ controller: NSSplitViewController, context: Context) {
        (controller.splitViewItems[0].viewController as? NSHostingController<AnyView>)?.rootView = left
        (controller.splitViewItems[1].viewController as? NSHostingController<AnyView>)?.rootView = right
    }
}

final class KeyboardTable: NSTableView {
    var keyAction: ((String) -> Void)?
    var activated: (() -> Void)?
    override func becomeFirstResponder() -> Bool {
        let result = super.becomeFirstResponder()
        if result { DispatchQueue.main.async { [weak self] in self?.activated?() } }
        return result
    }
    override func keyDown(with event: NSEvent) {
        let commands: [UInt16: String] = [120: "rename", 96: "transfer", 98: "folder", 100: "delete",
                                          48: "tab", 36: "open", 76: "open", 53: "cancel"]
        if let command = commands[event.keyCode] { keyAction?(command) }
        else { super.keyDown(with: event) }
    }
}

struct FileTable: NSViewRepresentable {
    @Bindable var vm: FilePanelViewModel
    let focus: UUID?
    let activate: () -> Void
    let action: (String) -> Void
    let canTransfer: Bool
    func makeCoordinator() -> Coordinator { Coordinator(self) }
    func makeNSView(context: Context) -> NSScrollView {
        let table = KeyboardTable()
        table.style = .inset
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = true
        table.allowsColumnResizing = true
        table.allowsColumnReordering = true
        table.rowHeight = 23
        table.delegate = context.coordinator
        table.dataSource = context.coordinator
        table.target = context.coordinator
        table.doubleAction = #selector(Coordinator.open)
        table.keyAction = action
        table.activated = activate
        for (id, label, width) in [("name", "Имя", 220), ("size", "Размер", 82),
                                    ("date", "Изменено", 137), ("type", "Тип", 65), ("mode", "Права", 54)] {
            let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
            column.title = String(localized: String.LocalizationValue(label))
            column.width = CGFloat(width)
            column.minWidth = 40
            column.sortDescriptorPrototype = NSSortDescriptor(key: id, ascending: true)
            table.addTableColumn(column)
        }
        table.autosaveName = vm.remote ? "AirFile.Remote" : "AirFile.Local"
        table.autosaveTableColumns = true
        table.columnAutoresizingStyle = .firstColumnOnlyAutoresizingStyle
        let menu = NSMenu()
        menu.delegate = context.coordinator
        table.menu = menu
        context.coordinator.table = table
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.documentView = table
        return scroll
    }
    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let table = scroll.documentView as? KeyboardTable else { return }
        let coordinator = context.coordinator
        coordinator.parent = self
        table.keyAction = action
        table.activated = activate
        coordinator.syncing = true
        if coordinator.version != vm.filtered.withUnsafeBufferPointer({ UInt(bitPattern: $0.baseAddress) }) ||
            coordinator.items.count != vm.filtered.count {
            coordinator.items = vm.filtered
            coordinator.version = coordinator.items.withUnsafeBufferPointer { UInt(bitPattern: $0.baseAddress) }
            table.reloadData()
        }
        let indexes = vm.selected.isEmpty ? IndexSet() : IndexSet(coordinator.items.indices.filter { vm.selected.contains(coordinator.items[$0].name) })
        if table.selectedRowIndexes != indexes { table.selectRowIndexes(indexes, byExtendingSelection: false) }
        coordinator.syncing = false
        if let focus, coordinator.focus != focus {
            coordinator.focus = focus
            DispatchQueue.main.async { [weak table] in
                if let table { table.window?.makeFirstResponder(table) }
            }
        }
    }

    @MainActor final class Coordinator: NSObject, NSTableViewDelegate, NSTableViewDataSource, NSMenuDelegate {
        var parent: FileTable
        weak var table: KeyboardTable?
        var items: [FileItem] = []
        var version: UInt = 0
        var syncing = false
        var focus: UUID?
        private let icons = NSCache<NSString, NSImage>()
        init(_ parent: FileTable) { self.parent = parent; icons.countLimit = 256 }
        func numberOfRows(in tableView: NSTableView) -> Int { items.count }
        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !syncing, let table else { return }
            parent.activate()
            parent.vm.selected = Set(table.selectedRowIndexes.compactMap { items.indices.contains($0) ? items[$0].name : nil })
        }
        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
            guard let descriptor = tableView.sortDescriptors.first, let key = descriptor.key else { return }
            parent.vm.column = key
            parent.vm.ascending = descriptor.ascending
            parent.vm.filter()
        }
        func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
            guard let column, items.indices.contains(row) else { return nil }
            let item = items[row]
            let key = column.identifier.rawValue
            let cell: NSTableCellView
            if let reused = tableView.makeView(withIdentifier: column.identifier, owner: nil) as? NSTableCellView {
                cell = reused
            } else {
                cell = NSTableCellView()
                cell.identifier = column.identifier
                let field = NSTextField(labelWithString: "")
                field.lineBreakMode = .byTruncatingTail
                let stack = NSStackView(views: [field])
                if key == "name" {
                    let image = NSImageView()
                    image.setContentHuggingPriority(.required, for: .horizontal)
                    image.widthAnchor.constraint(equalToConstant: 16).isActive = true
                    image.heightAnchor.constraint(equalToConstant: 16).isActive = true
                    stack.insertArrangedSubview(image, at: 0)
                    cell.imageView = image
                }
                stack.spacing = 6
                stack.translatesAutoresizingMaskIntoConstraints = false
                cell.addSubview(stack)
                cell.textField = field
                NSLayoutConstraint.activate([
                    stack.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
                    stack.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
                    stack.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
                ])
            }
            switch key {
            case "size": cell.textField?.stringValue = item.regular ? formatBytes(item.size) : "—"
            case "date": cell.textField?.stringValue = item.modified.formatted(date: .abbreviated, time: .shortened)
            case "type": cell.textField?.stringValue = item.type
            case "mode": cell.textField?.stringValue = item.permissions
            default:
                cell.textField?.stringValue = item.name
                let ext = (item.name as NSString).pathExtension.lowercased()
                let type: UTType = item.directory ? .folder : item.link ? .symbolicLink : UTType(filenameExtension: ext) ?? .data
                let identifier = type.identifier as NSString
                if let icon = icons.object(forKey: identifier) { cell.imageView?.image = icon }
                else {
                    let icon = NSWorkspace.shared.icon(for: type)
                    icons.setObject(icon, forKey: identifier)
                    cell.imageView?.image = icon
                }
            }
            return cell
        }
        @objc func open() {
            guard let row = table?.clickedRow, items.indices.contains(row) else { return }
            let item = items[row]
            guard item.directory || item.link else { return }
            parent.vm.selected = [item.name]
            parent.action("open")
        }
        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let table else { return }
            if table.clickedRow >= 0, !table.selectedRowIndexes.contains(table.clickedRow) {
                table.selectRowIndexes(IndexSet(integer: table.clickedRow), byExtendingSelection: false)
            }
            let selection = parent.vm.selection
            let actions: [(String, String, Bool)] = [
                ("Открыть", "open", selection.count == 1 && (selection[0].directory || selection[0].link)),
                ("Передать", "transfer", parent.canTransfer && !selection.isEmpty),
                ("Переименовать", "rename", selection.count == 1),
                ("Создать папку", "folder", true),
                ("Создать пустой файл", "file", true),
                ("Скопировать путь", "path", !selection.isEmpty),
                ("Права доступа…", "chmod", parent.vm.remote && !selection.isEmpty && selection.allSatisfy { !$0.link }),
                (parent.vm.remote ? "Удалить…" : "Переместить в корзину", "delete", !selection.isEmpty),
                ("Удалить безвозвратно…", "permanent", !parent.vm.remote && !selection.isEmpty)
            ]
            for (label, action, visible) in actions where visible {
                let entry = NSMenuItem(title: label, action: #selector(menuAction(_:)), keyEquivalent: "")
                entry.target = self
                entry.representedObject = action
                menu.addItem(entry)
            }
        }
        @objc func menuAction(_ sender: NSMenuItem) {
            if let action = sender.representedObject as? String { parent.action(action) }
        }
    }
}

struct ProfilesView: View {
    @Bindable var model: ConnectionManager
    @Environment(\.dismiss) private var dismiss
    @StoredState private var selected: UUID?
    @StoredState private var draft = Profile()
    @StoredState private var secret = Secrets()
    @StoredState private var ready = true
    @StoredState private var importing = false
    @StoredState private var error: String?
    var body: some View {
        VStack(alignment: .leading) {
            HStack(alignment: .top, spacing: 16) {
                VStack {
                    List(model.profiles, selection: $selected) { profile in
                        Text(profile.name.isEmpty ? profile.host : profile.name).tag(profile.id)
                    }
                    HStack {
                        Button("Добавить", systemImage: "plus") {
                            selected = nil
                            draft = Profile()
                            secret = Secrets()
                            ready = true
                            error = nil
                        }.labelStyle(.iconOnly)
                        Button("Удалить", systemImage: "minus") { deleteProfile() }.labelStyle(.iconOnly)
                            .disabled(selected == nil || !ready)
                        Spacer()
                    }
                }.frame(width: 185)
                Form {
                    TextField("Название", text: $draft.name)
                    Picker("Протокол", selection: Binding(
                        get: { draft.ftp == true },
                        set: { ftp in
                            if draft.port == (ftp ? "22" : "21") { draft.port = ftp ? "21" : "22" }
                            draft.ftp = ftp
                        }
                    )) {
                        Text("SFTP").tag(false)
                        Text("FTP").tag(true)
                    }.pickerStyle(.segmented)
                    TextField("Хост", text: $draft.host)
                    TextField("Порт", text: $draft.port)
                    TextField("Пользователь", text: $draft.user)
                    SecureField("Пароль", text: $secret.password)
                    if draft.ftp == true {
                        Text("FTP передаёт пароль и файлы без шифрования.").foregroundStyle(.orange)
                    } else {
                        HStack {
                            Button(secret.key.isEmpty ? "Выбрать SSH-ключ…" : "Заменить SSH-ключ…") { importing = true }
                            if !secret.key.isEmpty { Button("Убрать ключ") { secret.key = ""; secret.phrase = "" } }
                        }
                        if !secret.key.isEmpty { SecureField("Парольная фраза", text: $secret.phrase) }
                    }
                    TextField("Локальная папка", text: $draft.local)
                    TextField("Удалённая папка", text: $draft.remote)
                }
                .disabled(!ready || model.connecting)
            }
            if let problem = error ?? model.error { Text(problem).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("Закрыть") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Забыть ключ сервера") {
                    if model.forgetHostKey(draft) { error = nil }
                }
                .disabled(!ready || !model.canForgetHostKey(draft))
                .help("Удалить доверие к ключу для указанного хоста и порта. Активное подключение сначала нужно отключить.")
                Spacer()
                if model.connecting { ProgressView().controlSize(.small) }
                Button("Сохранить") { save(connect: false) }.disabled(!ready || model.connecting)
                Button("Подключить") { save(connect: true) }.keyboardShortcut(.defaultAction)
                    .disabled(!ready || model.connecting || draft.host.isEmpty || draft.user.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 660, height: 400)
        .onChange(of: selected) { _, id in
            guard let profile = model.profiles.first(where: { $0.id == id }) else { return }
            error = nil
            draft = profile
            secret = Secrets()
            ready = false
            Task {
                do {
                    let stored = try await model.secrets(profile)
                    if selected == id { secret = stored; ready = true }
                } catch {
                    if selected == id { self.error = error.localizedDescription }
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            do {
                let url = try result.get()
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let length = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                guard length <= 1024 * 1024 else { throw AirError("Файл ключа слишком большой") }
                secret.key = try String(contentsOf: url, encoding: .utf8)
                error = nil
            } catch { self.error = error.localizedDescription }
        }
    }
    private func save(connect: Bool) {
        let profile = draft
        let credentials = secret
        error = nil
        ready = false
        Task {
            defer { ready = true }
            do {
                try await model.save(profile, secrets: credentials)
                if connect { await model.connect(profile) }
                else { selected = profile.id }
            } catch { self.error = error.localizedDescription }
        }
    }
    private func deleteProfile() {
        guard let profile = model.profiles.first(where: { $0.id == selected }),
              confirm("Удалить подключение?", profile.name.isEmpty ? profile.host : profile.name, "Удалить") else { return }
        Task {
            do {
                try await model.delete(profile)
                selected = nil
                draft = Profile()
                secret = Secrets()
            } catch { self.error = error.localizedDescription }
        }
    }
}
