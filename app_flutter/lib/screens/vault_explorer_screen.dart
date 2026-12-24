import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../core/vault_controller.dart';
import '../widgets/privacy_export_dialog.dart';
import '../widgets/winfsp_fallback_dialog.dart';

/// Internal encrypted Vault Explorer screen:
/// - Live search bar
/// - Category filter chips (`Tutti`, `Immagini`, `Video`, `Documenti`, `Archivi`, `Altro`)
/// - Optional group filter
/// - **Apri** action via native `ContentProvider` (Android) or WinFsp read-only mount /
///   ACL temporary fallback with warning dialog (Windows)
/// - **Esporta** action ALWAYS gated by blocking [PrivacyExportDialog]
class VaultExplorerScreen extends StatefulWidget {
  const VaultExplorerScreen({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  State<VaultExplorerScreen> createState() => _VaultExplorerScreenState();
}

class _VaultExplorerScreenState extends State<VaultExplorerScreen> {
  final _searchCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _searchCtrl.text = widget.controller.searchQuery;
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _handleOpen(VaultFileItem file) async {
    final c = widget.controller;
    bool allowFallback = false;

    if (c.nativeChannel.isWindows) {
      final hasWinFsp = await c.nativeChannel.checkWinFspAvailable();
      if (!hasWinFsp) {
        if (!mounted) return;
        final agreed = await WinFspFallbackDialog.show(
          context,
          displayName: file.displayName,
        );
        if (!agreed) return;
        allowFallback = true;
      }
    }

    final result = await c.openVaultFile(
      file,
      allowWinFspFallback: allowFallback,
    );
    if (!mounted) return;
    if (!result.opened) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            result.errorMessage ?? 'Impossibile aprire il file con l\'app di sistema.',
          ),
        ),
      );
    }
  }

  Future<void> _handleExport(VaultFileItem file) async {
    // Security invariant: ALWAYS require explicit user confirmation before any export.
    final confirmed = await PrivacyExportDialog.show(
      context,
      displayName: file.displayName,
    );
    if (!confirmed || !mounted) return;

    final destUri = await FilePicker.pickDirectory(
      dialogTitle: 'Scegli cartella di esportazione fuori dal vault',
    );
    if (destUri == null || !mounted) return;

    if (destUri.scheme == 'content') {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'La cartella selezionata usa un URI content:// (Android SAF) non '
            'scrivibile direttamente come percorso filesystem. Scegli una '
            'directory filesystem locale scrivibile.',
          ),
        ),
      );
      return;
    }

    if (destUri.scheme != 'file' && destUri.scheme.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            'Schema URI di destinazione non supportato (${destUri.scheme}://). '
            'Seleziona una directory filesystem scrivibile.',
          ),
        ),
      );
      return;
    }

    final sanitized = file.displayName
        .replaceAll(RegExp(r'[\\/:*?"<>|]'), '_')
        .trim();
    final targetName =
        (sanitized.isEmpty || sanitized == '.' || sanitized == '..')
            ? 'exported_file'
            : sanitized;
    final destDir = destUri.scheme == 'file'
        ? destUri.toFilePath()
        : destUri.toString();
    final destPath = '$destDir${Platform.pathSeparator}$targetName';

    await widget.controller.exportVaultFile(
      fileIdHex: file.fileIdHex,
      destPath: destPath,
      userConfirmedPrivacyLoss: true,
    );
  }

  Future<void> _handleDelete(VaultFileItem file) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) {
        final scheme = Theme.of(ctx).colorScheme;
        return AlertDialog(
          icon: Icon(Icons.delete_forever_rounded, color: scheme.error, size: 32),
          title: const Text('Eliminare dal vault?'),
          content: Text(
            'Il file cifrato "${file.displayName}" verrà rimosso definitivamente '
            'da questo dispositivo.',
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Annulla'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: scheme.error,
                foregroundColor: scheme.onError,
              ),
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('Elimina'),
            ),
          ],
        );
      },
    );
    if (confirmed != true || !mounted) return;
    await widget.controller.deleteVaultFile(file.fileIdHex);
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final files = c.vaultFiles;
    final scheme = Theme.of(context).colorScheme;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          'Esplora Vault',
                          style: Theme.of(context)
                              .textTheme
                              .headlineSmall
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                        Text(
                          '${files.length} file cifrati • XChaCha20-Poly1305 STREAM',
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                color: scheme.onSurfaceVariant,
                              ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: 'Aggiorna',
                    onPressed: c.refreshVaultFiles,
                    icon: const Icon(Icons.refresh_rounded),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('vault_search_field'),
                controller: _searchCtrl,
                onChanged: c.setSearchQuery,
                decoration: InputDecoration(
                  hintText: 'Cerca file nel vault...',
                  prefixIcon: const Icon(Icons.search_rounded),
                  suffixIcon: _searchCtrl.text.isNotEmpty
                      ? IconButton(
                          tooltip: 'Pulisci ricerca',
                          onPressed: () {
                            _searchCtrl.clear();
                            c.setSearchQuery('');
                          },
                          icon: const Icon(Icons.close_rounded),
                        )
                      : null,
                ),
              ),
              const SizedBox(height: 10),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: <Widget>[
                    ...FileCategory.values.map(
                      (FileCategory cat) => Padding(
                        padding: const EdgeInsets.only(right: 8),
                        child: FilterChip(
                          key: Key('category_chip_${cat.name}'),
                          selected: c.selectedCategory == cat,
                          label: Text(cat.label),
                          onSelected: (_) => c.setCategoryFilter(cat),
                        ),
                      ),
                    ),
                    if (c.groups.isNotEmpty) ...<Widget>[
                      const SizedBox(width: 4),
                      DropdownButtonHideUnderline(
                        child: Container(
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: scheme.outlineVariant),
                          ),
                          child: DropdownButton<String?>(
                            value: c.selectedGroupFilter,
                            hint: const Text('Tutti i gruppi'),
                            items: <DropdownMenuItem<String?>>[
                              const DropdownMenuItem<String?>(
                                value: null,
                                child: Text('Tutti i gruppi'),
                              ),
                              ...c.groups.map(
                                (GroupItem g) => DropdownMenuItem<String?>(
                                  value: g.groupIdHex,
                                  child: Text(g.name),
                                ),
                              ),
                            ],
                            onChanged: c.setGroupFilter,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: files.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Icon(
                          Icons.folder_off_outlined,
                          size: 56,
                          color: scheme.onSurfaceVariant,
                        ),
                        const SizedBox(height: 12),
                        const Text(
                          'Nessun file trovato',
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 6),
                        const Text(
                          'Accetta una offerta o invia un file cifrato per popolarlo.',
                          textAlign: TextAlign.center,
                        ),
                      ],
                    ),
                  ),
                )
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 20),
                  itemCount: files.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 10),
                  itemBuilder: (BuildContext context, int index) {
                    final file = files[index];
                    return _VaultFileCard(
                      file: file,
                      groupName: c.groupNameFor(file.groupIdHex),
                      onOpen: () => _handleOpen(file),
                      onExport: () => _handleExport(file),
                      onDelete: () => _handleDelete(file),
                    );
                  },
                ),
        ),
      ],
    );
  }
}

class _VaultFileCard extends StatelessWidget {
  const _VaultFileCard({
    required this.file,
    required this.groupName,
    required this.onOpen,
    required this.onExport,
    required this.onDelete,
  });

  final VaultFileItem file;
  final String? groupName;
  final VoidCallback onOpen;
  final VoidCallback onExport;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final catColor = _categoryColor(file.category);

    return Card(
      key: Key('vault_file_${file.fileIdHex}'),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          children: <Widget>[
            Container(
              width: 44,
              height: 44,
              decoration: BoxDecoration(
                color: catColor.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(_categoryIcon(file.category), color: catColor),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    file.displayName,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 15,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: <Widget>[
                      Text(
                        formatBytes(file.plaintextSize),
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                      ),
                      _SmallBadge(
                        icon: Icons.lock_rounded,
                        label: 'Cifrato',
                        color: const Color(0xFF059669),
                      ),
                      if (groupName != null)
                        _SmallBadge(
                          icon: Icons.group_rounded,
                          label: groupName!,
                          color: scheme.secondary,
                        ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            Wrap(
              spacing: 0,
              children: <Widget>[
                IconButton.filledTonal(
                  key: Key('open_file_${file.fileIdHex}'),
                  tooltip: 'Apri con app di sistema',
                  visualDensity: VisualDensity.compact,
                  onPressed: onOpen,
                  icon: const Icon(Icons.open_in_new_rounded, size: 18),
                ),
                IconButton(
                  key: Key('export_file_${file.fileIdHex}'),
                  tooltip: 'Esporta fuori dal vault',
                  visualDensity: VisualDensity.compact,
                  onPressed: onExport,
                  icon: const Icon(Icons.download_rounded, size: 19),
                ),
                IconButton(
                  key: Key('delete_file_${file.fileIdHex}'),
                  tooltip: 'Elimina dal vault',
                  visualDensity: VisualDensity.compact,
                  onPressed: onDelete,
                  color: scheme.error,
                  icon: const Icon(Icons.delete_outline_rounded, size: 19),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  IconData _categoryIcon(FileCategory cat) {
    switch (cat) {
      case FileCategory.image:
        return Icons.image_rounded;
      case FileCategory.video:
        return Icons.videocam_rounded;
      case FileCategory.document:
        return Icons.description_rounded;
      case FileCategory.archive:
        return Icons.folder_zip_rounded;
      case FileCategory.all:
      case FileCategory.other:
        return Icons.insert_drive_file_rounded;
    }
  }

  Color _categoryColor(FileCategory cat) {
    switch (cat) {
      case FileCategory.image:
        return const Color(0xFF0891B2);
      case FileCategory.video:
        return const Color(0xFF7C3AED);
      case FileCategory.document:
        return const Color(0xFF1D4ED8);
      case FileCategory.archive:
        return const Color(0xFFD97706);
      case FileCategory.all:
      case FileCategory.other:
        return const Color(0xFF475569);
    }
  }
}

class _SmallBadge extends StatelessWidget {
  const _SmallBadge({
    required this.icon,
    required this.label,
    required this.color,
  });

  final IconData icon;
  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(icon, size: 11, color: color),
          const SizedBox(width: 4),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: color,
                fontSize: 11,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
