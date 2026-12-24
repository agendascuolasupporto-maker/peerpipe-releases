import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../core/vault_controller.dart';

/// Live transfer queue screen:
/// - Pick & send a file (1v1 contact or encrypted group swarm)
/// - Monitor active offers (`Standby`, `Accepted`, `Downloading`, `Seeding`, `Rejected`)
/// - Seeder swarm count and progress bar
/// - Explicit Accetta / Rifiuta buttons for `Standby` offers
class TransfersScreen extends StatefulWidget {
  const TransfersScreen({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  State<TransfersScreen> createState() => _TransfersScreenState();
}

class _TransfersScreenState extends State<TransfersScreen> {
  Future<void> _showSendDialog() async {
    final c = widget.controller;
    if (c.contacts.isEmpty && c.groups.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Aggiungi prima un contatto o un gruppo nella sezione Pairing / Contatti.',
          ),
        ),
      );
      return;
    }

    String targetMode = c.contacts.isNotEmpty ? 'contact' : 'group';
    String? selectedTargetId = c.contacts.isNotEmpty
        ? c.contacts.first.nodeId
        : c.groups.first.groupIdHex;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) => StatefulBuilder(
        builder: (BuildContext ctx, StateSetter setLocalState) {
          final isContact = targetMode == 'contact';
          final items = isContact
              ? c.contacts
                  .map(
                    (ContactItem p) => DropdownMenuItem<String>(
                      value: p.nodeId,
                      child: Text(p.label),
                    ),
                  )
                  .toList()
              : c.groups
                  .map(
                    (GroupItem g) => DropdownMenuItem<String>(
                      value: g.groupIdHex,
                      child: Text('${g.name} (Epoca ${g.epoch})'),
                    ),
                  )
                  .toList();

          return AlertDialog(
            title: const Text('Invia file cifrato'),
            content: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  SegmentedButton<String>(
                    segments: <ButtonSegment<String>>[
                      ButtonSegment<String>(
                        value: 'contact',
                        label: const Text('1v1 Peer'),
                        enabled: c.contacts.isNotEmpty,
                        icon: const Icon(Icons.person_outline_rounded),
                      ),
                      ButtonSegment<String>(
                        value: 'group',
                        label: const Text('Gruppo (Swarm)'),
                        enabled: c.groups.isNotEmpty,
                        icon: const Icon(Icons.groups_outlined),
                      ),
                    ],
                    selected: <String>{targetMode},
                    onSelectionChanged: (Set<String> s) {
                      final next = s.first;
                      setLocalState(() {
                        targetMode = next;
                        selectedTargetId = next == 'contact'
                            ? c.contacts.firstOrNull?.nodeId
                            : c.groups.firstOrNull?.groupIdHex;
                      });
                    },
                  ),
                  const SizedBox(height: 16),
                  DropdownButtonFormField<String>(
                    initialValue: selectedTargetId,
                    decoration: InputDecoration(
                      labelText: isContact ? 'Destinatario' : 'Gruppo destinatario',
                    ),
                    items: items,
                    onChanged: (String? v) =>
                        setLocalState(() => selectedTargetId = v),
                  ),
                  const SizedBox(height: 10),
                  Text(
                    'Il file sarà cifrato localmente in formato .vaultblob '
                    '(XChaCha20-Poly1305) prima dell\'invio dell\'offerta.',
                    style: Theme.of(ctx).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(false),
                child: const Text('Annulla'),
              ),
              FilledButton.icon(
                onPressed: selectedTargetId == null
                    ? null
                    : () => Navigator.of(ctx).pop(true),
                icon: const Icon(Icons.attach_file_rounded, size: 18),
                label: const Text('Scegli file'),
              ),
            ],
          );
        },
      ),
    );

    if (confirmed != true || selectedTargetId == null) return;

    final file = await FilePicker.pickFile();
    if (file == null) return;
    final path = file.path;
    if (path == null || path.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Impossibile leggere il percorso del file selezionato.'),
        ),
      );
      return;
    }

    final mime = inferMimeTypeFromFileName(file.name);
    if (targetMode == 'contact') {
      await c.sendFile1v1(
        filePath: path,
        contactNodeId: selectedTargetId!,
        displayName: file.name,
        mimeType: mime,
      );
    } else {
      await c.sendFileToGroup(
        filePath: path,
        groupIdHex: selectedTargetId!,
        displayName: file.name,
        mimeType: mime,
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final transfers = c.transfers;
    final incomingStandby =
        transfers.where((t) => t.isIncomingStandby).toList();
    final outgoingStandby = transfers
        .where((t) =>
            !t.isIncoming &&
            (t.status == TransferStatus.standby ||
                t.status == TransferStatus.paused))
        .toList();
    final others = transfers
        .where((t) =>
            !t.isIncomingStandby &&
            !(!t.isIncoming &&
                (t.status == TransferStatus.standby ||
                    t.status == TransferStatus.paused)))
        .toList();

    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Coda trasferimenti',
                      style: Theme.of(context)
                          .textTheme
                          .headlineSmall
                          ?.copyWith(fontWeight: FontWeight.w700),
                    ),
                    Text(
                      '${incomingStandby.length} in arrivo • ${c.activeSeeders} seeder attivi',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: Theme.of(context).colorScheme.onSurfaceVariant,
                          ),
                    ),
                  ],
                ),
              ),
              IconButton(
                tooltip: 'Aggiorna',
                onPressed: c.busy ? null : c.refreshAll,
                icon: const Icon(Icons.refresh_rounded),
              ),
              const SizedBox(width: 4),
              FilledButton.icon(
                key: const Key('send_file_button'),
                onPressed: c.busy ? null : _showSendDialog,
                icon: const Icon(Icons.upload_file_rounded, size: 18),
                label: const Text('Invia file'),
              ),
            ],
          ),
        ),
        if (c.busy)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                const ClipRRect(
                  borderRadius: BorderRadius.all(Radius.circular(6)),
                  child: LinearProgressIndicator(minHeight: 6),
                ),
                const SizedBox(height: 4),
                Text(
                  'Operazione in corso (crittografia / trasferimento P2P)…',
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: Theme.of(context).colorScheme.primary,
                        fontWeight: FontWeight.w600,
                      ),
                ),
              ],
            ),
          ),
        Expanded(
          child: transfers.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Icon(
                          Icons.swap_horiz_rounded,
                          size: 56,
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                        const SizedBox(height: 12),
                        const Text(
                          'Nessun trasferimento in coda',
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          'Le offerte in arrivo resteranno in Standby finché non scegli Accetta o Rifiuta.',
                          textAlign: TextAlign.center,
                        ),
                      ],
                    ),
                  ),
                )
              : ListView(
                  padding: const EdgeInsets.all(16),
                  children: <Widget>[
                    if (incomingStandby.isNotEmpty) ...<Widget>[
                      _SectionHeader(
                        label: 'In arrivo — da confermare (${incomingStandby.length})',
                        color: const Color(0xFFD97706),
                      ),
                      const SizedBox(height: 8),
                      ...incomingStandby.map(
                        (TransferItem t) => Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: _TransferCard(item: t, controller: c),
                        ),
                      ),
                      const SizedBox(height: 12),
                    ],
                    if (outgoingStandby.isNotEmpty) ...<Widget>[
                      _SectionHeader(
                        label: 'Inviati — in attesa del destinatario (${outgoingStandby.length})',
                        color: const Color(0xFF0891B2),
                      ),
                      const SizedBox(height: 8),
                      ...outgoingStandby.map(
                        (TransferItem t) => Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: _TransferCard(item: t, controller: c),
                        ),
                      ),
                      const SizedBox(height: 12),
                    ],
                    if (others.isNotEmpty) ...<Widget>[
                      _SectionHeader(
                        label: 'Attivi e completati (${others.length})',
                        color: Theme.of(context).colorScheme.primary,
                      ),
                      const SizedBox(height: 8),
                      ...others.map(
                        (TransferItem t) => Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: _TransferCard(item: t, controller: c),
                        ),
                      ),
                    ],
                  ],
                ),
        ),
      ],
    );
  }
}

class _SectionHeader extends StatelessWidget {
  const _SectionHeader({required this.label, required this.color});
  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Text(
      label.toUpperCase(),
      style: TextStyle(
        fontSize: 11.5,
        letterSpacing: 0.6,
        fontWeight: FontWeight.w700,
        color: color,
      ),
    );
  }
}

class _TransferCard extends StatelessWidget {
  const _TransferCard({
    required this.item,
    required this.controller,
  });

  final TransferItem item;
  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final groupName = controller.groupNameFor(item.groupIdHex);
    final senderName = controller.contactLabelFor(item.senderNodeId);
    final statusColor = _statusColor(item.status, scheme);

    return Card(
      key: Key('transfer_card_${item.fileIdHex}'),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: statusColor.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Icon(_categoryIcon(item.category), color: statusColor),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        item.displayName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        <String>[
                          formatBytes(item.plaintextSize),
                          if (groupName != null) 'Gruppo: $groupName',
                          if (senderName != null)
                            item.isIncoming ? 'Da: $senderName' : 'A: $senderName',
                        ].join(' • '),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  decoration: BoxDecoration(
                    color: statusColor.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(color: statusColor.withValues(alpha: 0.35)),
                  ),
                  child: Text(
                    item.status.label,
                    style: TextStyle(
                      color: statusColor,
                      fontWeight: FontWeight.w700,
                      fontSize: 11.5,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Row(
              children: <Widget>[
                Icon(
                  Icons.hub_outlined,
                  size: 15,
                  color: scheme.onSurfaceVariant,
                ),
                const SizedBox(width: 4),
                Text(
                  'Swarm: ${item.seederCount} seeder',
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                ),
                const Spacer(),
                Text(
                  '${item.progressPercent}%',
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            ClipRRect(
              borderRadius: BorderRadius.circular(6),
              child: LinearProgressIndicator(
                value: (item.status == TransferStatus.accepted ||
                            item.status == TransferStatus.downloading) &&
                        item.progressPercent == 0
                    ? null
                    : (item.status == TransferStatus.rejected ||
                            item.status == TransferStatus.cancelled)
                        ? 0
                        : (item.progressPercent.clamp(0, 100) / 100),
                minHeight: 6,
                color: statusColor,
                backgroundColor: scheme.surfaceContainerHighest,
              ),
            ),
            if (item.isIncomingStandby) ...<Widget>[
              const SizedBox(height: 12),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: <Widget>[
                  OutlinedButton.icon(
                    key: Key('reject_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.rejectTransfer(item.fileIdHex),
                    icon: const Icon(Icons.close_rounded, size: 18),
                    label: const Text('Rifiuta'),
                  ),
                  const SizedBox(width: 8),
                  FilledButton.icon(
                    key: Key('accept_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.acceptTransfer(item.fileIdHex),
                    icon: const Icon(Icons.check_rounded, size: 18),
                    label: const Text('Accetta'),
                  ),
                ],
              ),
            ] else if (item.status == TransferStatus.paused) ...<Widget>[
              const SizedBox(height: 12),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: <Widget>[
                  OutlinedButton.icon(
                    key: Key('cancel_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.cancelTransfer(item.fileIdHex),
                    icon: const Icon(Icons.stop_rounded, size: 18),
                    label: const Text('Ferma'),
                  ),
                  const SizedBox(width: 8),
                  FilledButton.icon(
                    key: Key('resume_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.resumeTransfer(item.fileIdHex),
                    icon: const Icon(Icons.play_arrow_rounded, size: 18),
                    label: const Text('Riprendi'),
                  ),
                ],
              ),
            ] else if ((!item.isIncoming &&
                    item.status == TransferStatus.standby) ||
                item.status == TransferStatus.accepted ||
                item.status == TransferStatus.downloading) ...<Widget>[
              const SizedBox(height: 12),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: <Widget>[
                  OutlinedButton.icon(
                    key: Key('pause_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.pauseTransfer(item.fileIdHex),
                    icon: const Icon(Icons.pause_rounded, size: 18),
                    label: const Text('Pausa'),
                  ),
                  const SizedBox(width: 8),
                  OutlinedButton.icon(
                    key: Key('cancel_transfer_${item.fileIdHex}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.cancelTransfer(item.fileIdHex),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: scheme.error,
                    ),
                    icon: const Icon(Icons.stop_rounded, size: 18),
                    label: const Text('Ferma'),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  Color _statusColor(TransferStatus status, ColorScheme scheme) {
    switch (status) {
      case TransferStatus.standby:
        return const Color(0xFFD97706);
      case TransferStatus.accepted:
        return const Color(0xFF0891B2);
      case TransferStatus.downloading:
        return scheme.primary;
      case TransferStatus.paused:
        return const Color(0xFF64748B);
      case TransferStatus.seeding:
        return const Color(0xFF059669);
      case TransferStatus.rejected:
      case TransferStatus.cancelled:
        return scheme.error;
    }
  }

  IconData _categoryIcon(FileCategory cat) {
    switch (cat) {
      case FileCategory.image:
        return Icons.image_outlined;
      case FileCategory.video:
        return Icons.videocam_outlined;
      case FileCategory.document:
        return Icons.description_outlined;
      case FileCategory.archive:
        return Icons.folder_zip_outlined;
      case FileCategory.all:
      case FileCategory.other:
        return Icons.insert_drive_file_outlined;
    }
  }
}
