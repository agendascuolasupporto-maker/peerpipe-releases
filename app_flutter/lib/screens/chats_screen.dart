import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../core/vault_controller.dart';
import 'transfers_screen.dart';

enum _ChatKind { contact, group }

class _ChatThread {
  const _ChatThread({required this.id, required this.kind, required this.title, required this.subtitle, required this.messages, required this.pendingCount, required this.lastTimestamp, this.group});
  final String id;
  final _ChatKind kind;
  final String title;
  final String subtitle;
  final List<TransferItem> messages;
  final int pendingCount;
  final int lastTimestamp;
  final GroupItem? group;
  String get key => '${kind.name}:$id';
  TransferItem? get lastMessage => messages.isEmpty ? null : messages.last;
}

class ChatsScreen extends StatefulWidget {
  const ChatsScreen({super.key, required this.controller});
  final VaultController controller;
  @override
  State<ChatsScreen> createState() => _ChatsScreenState();
}

class _ChatsScreenState extends State<ChatsScreen> {
  String? _selectedKey;
  bool _showQueueView = false;

  List<_ChatThread> _buildThreads(VaultController c) {
    final threads = <_ChatThread>[];
    for (final contact in c.contacts) {
      final msgs = c.transfers.where((t) => t.groupIdHex == null && t.senderNodeId == contact.nodeId).toList()..sort((a, b) => a.createdAt.compareTo(b.createdAt));
      threads.add(_ChatThread(id: contact.nodeId, kind: _ChatKind.contact, title: contact.label, subtitle: contact.shortNodeId, messages: msgs, pendingCount: msgs.where((t) => t.isIncomingStandby).length, lastTimestamp: msgs.isEmpty ? 0 : msgs.last.createdAt));
    }
    for (final group in c.groups) {
      final msgs = c.transfers.where((t) => t.groupIdHex == group.groupIdHex).toList()..sort((a, b) => a.createdAt.compareTo(b.createdAt));
      threads.add(_ChatThread(id: group.groupIdHex, kind: _ChatKind.group, title: group.name, subtitle: '${group.members.length} membri • Epoca ${group.epoch}', messages: msgs, pendingCount: msgs.where((t) => t.isIncomingStandby).length, lastTimestamp: msgs.isEmpty ? 0 : msgs.last.createdAt, group: group));
    }
    threads.sort((a, b) { final byTime = b.lastTimestamp.compareTo(a.lastTimestamp); return byTime != 0 ? byTime : a.title.toLowerCase().compareTo(b.title.toLowerCase()); });
    return threads;
  }

  String _resolveGroupSender(VaultController c, GroupItem? group, TransferItem item) {
    if (!item.isIncoming) return 'Tu';
    final sid = item.senderNodeId;
    if (sid == null || sid.isEmpty) return 'Membro del gruppo';
    if (group != null) { for (final m in group.members) { if (m.nodeId == sid && m.label.trim().isNotEmpty) return m.label; } }
    return c.contactLabelFor(sid) ?? formatShortHex(sid);
  }

  Future<void> _sendFileInThread(_ChatThread thread) async {
    final file = await FilePicker.pickFile();
    if (file == null) return;
    final path = file.path;
    if (path == null || path.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Impossibile leggere il percorso del file selezionato.')));
      return;
    }
    final mime = inferMimeTypeFromFileName(file.name);
    if (thread.kind == _ChatKind.contact) {
      await widget.controller.sendFile1v1(filePath: path, contactNodeId: thread.id, displayName: file.name, mimeType: mime);
    } else {
      await widget.controller.sendFileToGroup(filePath: path, groupIdHex: thread.id, displayName: file.name, mimeType: mime);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final threads = _buildThreads(c);
    if (_showQueueView) {
      return Column(children: <Widget>[_TopModeBar(showQueue: true, onToggle: (bool q) => setState(() => _showQueueView = q)), const Divider(height: 1), Expanded(child: TransfersScreen(controller: c))]);
    }
    return LayoutBuilder(builder: (BuildContext context, BoxConstraints constraints) {
      final isWide = constraints.maxWidth >= 720;
      _ChatThread? selected;
      if (_selectedKey != null) { for (final t in threads) { if (t.key == _selectedKey) { selected = t; break; } } }
      if (isWide && selected == null && threads.isNotEmpty) { selected = threads.first; }
      return Column(children: <Widget>[
        _TopModeBar(showQueue: false, onToggle: (bool q) => setState(() => _showQueueView = q), onRefresh: c.busy ? null : c.refreshAll),
        const Divider(height: 1),
        if (c.busy) const LinearProgressIndicator(minHeight: 3),
        Expanded(child: threads.isEmpty ? _EmptyChatsState() : isWide ? Row(children: <Widget>[
          SizedBox(width: 310, child: _ThreadList(threads: threads, selectedKey: selected?.key, onSelect: (t) => setState(() => _selectedKey = t.key))),
          const VerticalDivider(width: 1),
          Expanded(child: selected == null ? const Center(child: Text('Seleziona una chat')) : _ChatConversationView(thread: selected, controller: c, showBackButton: false, onBack: () {}, onSendFile: () => _sendFileInThread(selected!), resolveGroupSender: (item) => _resolveGroupSender(c, selected!.group, item))),
        ]) : selected == null ? _ThreadList(threads: threads, selectedKey: null, onSelect: (t) => setState(() => _selectedKey = t.key)) : _ChatConversationView(thread: selected, controller: c, showBackButton: true, onBack: () => setState(() => _selectedKey = null), onSendFile: () => _sendFileInThread(selected!), resolveGroupSender: (item) => _resolveGroupSender(c, selected!.group, item))),
      ]);
    });
  }
}

class _TopModeBar extends StatelessWidget {
  const _TopModeBar({required this.showQueue, required this.onToggle, this.onRefresh});
  final bool showQueue;
  final ValueChanged<bool> onToggle;
  final VoidCallback? onRefresh;
  @override
  Widget build(BuildContext context) {
    return Padding(padding: const EdgeInsets.fromLTRB(16, 10, 16, 10), child: Row(children: <Widget>[
      Expanded(child: Text(showQueue ? 'Coda globale' : 'Chat file', style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700))),
      if (onRefresh != null) IconButton(tooltip: 'Aggiorna', onPressed: onRefresh, icon: const Icon(Icons.refresh_rounded)),
      const SizedBox(width: 6),
      SegmentedButton<bool>(segments: const <ButtonSegment<bool>>[ButtonSegment<bool>(value: false, icon: Icon(Icons.chat_bubble_outline_rounded, size: 17), label: Text('Chat')), ButtonSegment<bool>(value: true, icon: Icon(Icons.swap_horiz_rounded, size: 17), label: Text('Coda'))], selected: <bool>{showQueue}, onSelectionChanged: (Set<bool> s) => onToggle(s.first)),
    ]));
  }
}

class _EmptyChatsState extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return Center(child: Padding(padding: const EdgeInsets.all(24), child: Column(mainAxisSize: MainAxisSize.min, children: <Widget>[Icon(Icons.forum_outlined, size: 56, color: Theme.of(context).colorScheme.onSurfaceVariant), const SizedBox(height: 12), const Text('Nessuna chat disponibile', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)), const SizedBox(height: 6), const Text('Aggiungi un contatto nella sezione Pairing o crea un gruppo in Contatti per iniziare a scambiare file.', textAlign: TextAlign.center)])));
  }
}

class _ThreadList extends StatelessWidget {
  const _ThreadList({required this.threads, required this.selectedKey, required this.onSelect});
  final List<_ChatThread> threads;
  final String? selectedKey;
  final ValueChanged<_ChatThread> onSelect;
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return ListView.separated(padding: const EdgeInsets.symmetric(vertical: 8), itemCount: threads.length, separatorBuilder: (_, __) => const Divider(height: 1, indent: 68), itemBuilder: (BuildContext context, int index) {
      final t = threads[index];
      final last = t.lastMessage;
      final preview = last == null ? 'Nessun file scambiato' : '${last.isIncoming ? "Ricevuto" : "Inviato"}: ${last.displayName}';
      return ListTile(selected: t.key == selectedKey, selectedTileColor: scheme.primaryContainer.withValues(alpha: 0.35), onTap: () => onSelect(t), leading: CircleAvatar(backgroundColor: t.kind == _ChatKind.group ? scheme.secondaryContainer : scheme.primaryContainer, child: Icon(t.kind == _ChatKind.group ? Icons.groups_rounded : Icons.person_rounded, color: t.kind == _ChatKind.group ? scheme.onSecondaryContainer : scheme.onPrimaryContainer)), title: Row(children: <Widget>[Expanded(child: Text(t.title, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700))), if (t.lastTimestamp > 0) Text(formatTimestamp(t.lastTimestamp).split(' ').last, style: Theme.of(context).textTheme.labelSmall?.copyWith(color: scheme.onSurfaceVariant))]), subtitle: Text(preview, maxLines: 1, overflow: TextOverflow.ellipsis), trailing: t.pendingCount > 0 ? Container(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3), decoration: BoxDecoration(color: const Color(0xFFD97706), borderRadius: BorderRadius.circular(12)), child: Text('${t.pendingCount}', style: const TextStyle(color: Colors.white, fontWeight: FontWeight.w700, fontSize: 12))) : null);
    });
  }
}

class _ChatConversationView extends StatelessWidget {
  const _ChatConversationView({required this.thread, required this.controller, required this.showBackButton, required this.onBack, required this.onSendFile, required this.resolveGroupSender});
  final _ChatThread thread;
  final VaultController controller;
  final bool showBackButton;
  final VoidCallback onBack;
  final VoidCallback onSendFile;
  final String Function(TransferItem item) resolveGroupSender;
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isGroup = thread.kind == _ChatKind.group;
    return Column(children: <Widget>[
      Container(padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10), color: Theme.of(context).cardTheme.color, child: Row(children: <Widget>[
        if (showBackButton) IconButton(onPressed: onBack, icon: const Icon(Icons.arrow_back_rounded)),
        CircleAvatar(radius: 18, backgroundColor: isGroup ? scheme.secondaryContainer : scheme.primaryContainer, child: Icon(isGroup ? Icons.groups_rounded : Icons.person_rounded, size: 19, color: isGroup ? scheme.onSecondaryContainer : scheme.onPrimaryContainer)),
        const SizedBox(width: 10),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: <Widget>[Text(thread.title, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15)), Text(thread.subtitle, maxLines: 1, overflow: TextOverflow.ellipsis, style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant))])),
      ])),
      const Divider(height: 1),
      Expanded(child: thread.messages.isEmpty ? Center(child: Padding(padding: const EdgeInsets.all(24), child: Text('Nessun file in questa chat.\nUsa "Invia file" qui sotto per iniziare.', textAlign: TextAlign.center, style: TextStyle(color: scheme.onSurfaceVariant)))) : ListView.builder(padding: const EdgeInsets.all(16), itemCount: thread.messages.length, itemBuilder: (BuildContext context, int index) { final item = thread.messages[index]; return _FileChatBubble(item: item, controller: controller, senderLabel: isGroup && item.isIncoming ? resolveGroupSender(item) : null); })),
      const Divider(height: 1),
      SafeArea(top: false, child: Padding(padding: const EdgeInsets.fromLTRB(12, 8, 12, 8), child: Row(children: <Widget>[Expanded(child: Text(isGroup ? 'Invio cifrato E2E a tutto il gruppo' : 'Invio cifrato E2E diretto 1-a-1', style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant))), FilledButton.icon(onPressed: controller.busy ? null : onSendFile, icon: const Icon(Icons.attach_file_rounded, size: 18), label: const Text('Invia file'))]))),
    ]);
  }
}

class _FileChatBubble extends StatelessWidget {
  const _FileChatBubble({required this.item, required this.controller, this.senderLabel});
  final TransferItem item;
  final VaultController controller;
  final String? senderLabel;
  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isOutgoing = !item.isIncoming;
    final statusColor = _statusColor(item.status, scheme);
    final bubbleColor = isOutgoing ? scheme.primaryContainer.withValues(alpha: 0.65) : Theme.of(context).cardTheme.color ?? scheme.surfaceContainerLow;
    return Align(alignment: isOutgoing ? Alignment.centerRight : Alignment.centerLeft, child: ConstrainedBox(constraints: const BoxConstraints(maxWidth: 420), child: Container(margin: const EdgeInsets.only(bottom: 10), padding: const EdgeInsets.all(12), decoration: BoxDecoration(color: bubbleColor, borderRadius: BorderRadius.only(topLeft: const Radius.circular(14), topRight: const Radius.circular(14), bottomLeft: Radius.circular(isOutgoing ? 14 : 4), bottomRight: Radius.circular(isOutgoing ? 4 : 14)), border: Border.all(color: Theme.of(context).dividerColor.withValues(alpha: 0.35))), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: <Widget>[
      if (senderLabel != null) ...<Widget>[Text(senderLabel!, style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: scheme.primary)), const SizedBox(height: 4)],
      Row(children: <Widget>[Container(width: 36, height: 36, decoration: BoxDecoration(color: statusColor.withValues(alpha: 0.14), borderRadius: BorderRadius.circular(9)), child: Icon(_categoryIcon(item.category), color: statusColor, size: 20)), const SizedBox(width: 10), Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: <Widget>[Text(item.displayName, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14)), Text('${formatBytes(item.plaintextSize)} • ${item.status.label}', style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant))]))]),
      if (item.status == TransferStatus.downloading || item.status == TransferStatus.accepted || item.status == TransferStatus.paused) ...<Widget>[const SizedBox(height: 8), ClipRRect(borderRadius: BorderRadius.circular(4), child: LinearProgressIndicator(value: (item.status == TransferStatus.accepted || item.status == TransferStatus.downloading) && item.progressPercent == 0 ? null : (item.progressPercent.clamp(0, 100) / 100), minHeight: 5, color: statusColor))],
      if (item.isIncomingStandby) ...<Widget>[const SizedBox(height: 10), Row(mainAxisAlignment: MainAxisAlignment.end, children: <Widget>[OutlinedButton(onPressed: controller.busy ? null : () => controller.rejectTransfer(item.fileIdHex), child: const Text('Rifiuta')), const SizedBox(width: 8), FilledButton(onPressed: controller.busy ? null : () => controller.acceptTransfer(item.fileIdHex), child: const Text('Accetta'))])] else if (item.status == TransferStatus.paused) ...<Widget>[const SizedBox(height: 10), Row(mainAxisAlignment: MainAxisAlignment.end, children: <Widget>[OutlinedButton(onPressed: controller.busy ? null : () => controller.cancelTransfer(item.fileIdHex), child: const Text('Ferma')), const SizedBox(width: 8), FilledButton(onPressed: controller.busy ? null : () => controller.resumeTransfer(item.fileIdHex), child: const Text('Riprendi'))])] else if ((!item.isIncoming && item.status == TransferStatus.standby) || item.status == TransferStatus.accepted || item.status == TransferStatus.downloading) ...<Widget>[const SizedBox(height: 10), Row(mainAxisAlignment: MainAxisAlignment.end, children: <Widget>[OutlinedButton(onPressed: controller.busy ? null : () => controller.pauseTransfer(item.fileIdHex), child: const Text('Pausa')), const SizedBox(width: 8), OutlinedButton(onPressed: controller.busy ? null : () => controller.cancelTransfer(item.fileIdHex), style: OutlinedButton.styleFrom(foregroundColor: scheme.error), child: const Text('Ferma'))])],
      const SizedBox(height: 6),
      Align(alignment: Alignment.centerRight, child: Text(formatTimestamp(item.createdAt), style: Theme.of(context).textTheme.labelSmall?.copyWith(color: scheme.onSurfaceVariant))),
    ]))));
  }
  Color _statusColor(TransferStatus status, ColorScheme scheme) { switch (status) { case TransferStatus.standby: return const Color(0xFFD97706); case TransferStatus.accepted: return const Color(0xFF0891B2); case TransferStatus.downloading: return scheme.primary; case TransferStatus.paused: return const Color(0xFF64748B); case TransferStatus.seeding: return const Color(0xFF059669); case TransferStatus.rejected: case TransferStatus.cancelled: return scheme.error; } }
  IconData _categoryIcon(FileCategory cat) { switch (cat) { case FileCategory.image: return Icons.image_outlined; case FileCategory.video: return Icons.videocam_outlined; case FileCategory.document: return Icons.description_outlined; case FileCategory.archive: return Icons.folder_zip_outlined; case FileCategory.all: case FileCategory.other: return Icons.insert_drive_file_outlined; } }
}
