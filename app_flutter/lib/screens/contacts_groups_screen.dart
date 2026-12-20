import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../core/vault_controller.dart';

/// Contacts & Groups screen with epoch/key rotation warning on member removal
/// and quick navigation to send encrypted files.
class ContactsGroupsScreen extends StatefulWidget {
  const ContactsGroupsScreen({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  @override
  State<ContactsGroupsScreen> createState() => _ContactsGroupsScreenState();
}

class _ContactsGroupsScreenState extends State<ContactsGroupsScreen> {
  Future<void> _showCreateGroupDialog() async {
    final nameCtrl = TextEditingController();
    final selectedIds = <String>{};
    final contacts = widget.controller.contacts;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext ctx) {
        return StatefulBuilder(
          builder: (BuildContext ctx, StateSetter setLocalState) {
            return AlertDialog(
              title: const Text('Nuovo gruppo cifrato'),
              content: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 420),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    TextField(
                      controller: nameCtrl,
                      decoration: const InputDecoration(
                        labelText: 'Nome gruppo',
                        hintText: 'es. Progetto Alfa',
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      'Seleziona i membri:',
                      style: Theme.of(ctx).textTheme.labelLarge,
                    ),
                    const SizedBox(height: 6),
                    if (contacts.isEmpty)
                      const Text(
                        'Nessun contatto abbinato. Esegui prima un pairing.',
                      )
                    else
                      ConstrainedBox(
                        constraints: const BoxConstraints(maxHeight: 220),
                        child: ListView(
                          shrinkWrap: true,
                          children: contacts.map((ContactItem contact) {
                            final checked = selectedIds.contains(contact.nodeId);
                            return CheckboxListTile(
                              dense: true,
                              value: checked,
                              title: Text(contact.label),
                              subtitle: Text(
                                contact.shortNodeId,
                                style: const TextStyle(fontFamily: 'monospace'),
                              ),
                              onChanged: (bool? v) {
                                setLocalState(() {
                                  if (v == true) {
                                    selectedIds.add(contact.nodeId);
                                  } else {
                                    selectedIds.remove(contact.nodeId);
                                  }
                                });
                              },
                            );
                          }).toList(),
                        ),
                      ),
                  ],
                ),
              ),
              actions: <Widget>[
                TextButton(
                  onPressed: () => Navigator.of(ctx).pop(false),
                  child: const Text('Annulla'),
                ),
                FilledButton(
                  onPressed: () => Navigator.of(ctx).pop(true),
                  child: const Text('Crea gruppo'),
                ),
              ],
            );
          },
        );
      },
    );

    if (confirmed == true && nameCtrl.text.trim().isNotEmpty) {
      await widget.controller.createGroup(
        name: nameCtrl.text.trim(),
        memberNodeIds: selectedIds.toList(),
      );
    }
    nameCtrl.dispose();
  }

  Future<void> _confirmRemoveMember(GroupItem group, GroupMember member) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext ctx) => AlertDialog(
        icon: const Icon(
          Icons.sync_lock_rounded,
          color: Color(0xFFD97706),
          size: 32,
        ),
        title: const Text('Rimuovi membro e ruota chiave'),
        content: Text(
          'Vuoi rimuovere "${member.label}" da "${group.name}"?\n\n'
          'L\'epoca del gruppo passerà da ${group.epoch} a ${group.epoch + 1} '
          'e verrà generata una nuova GroupTopicKey: il membro rimosso non '
          'potrà decifrare i file futuri.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Annulla'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Rimuovi e ruota'),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      await widget.controller.removeGroupMember(
        groupIdHex: group.groupIdHex,
        nodeId: member.nodeId,
      );
    }
  }

  Future<void> _showAddMemberDialog(GroupItem group) async {
    final existingIds = group.members.map((m) => m.nodeId).toSet();
    final candidates = widget.controller.contacts
        .where((c) => !existingIds.contains(c.nodeId))
        .toList();

    if (candidates.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Tutti i contatti abbinati sono già nel gruppo.'),
        ),
      );
      return;
    }

    final selected = await showDialog<ContactItem>(
      context: context,
      builder: (BuildContext ctx) => SimpleDialog(
        title: Text('Aggiungi membro a "${group.name}"'),
        children: candidates
            .map(
              (ContactItem contact) => SimpleDialogOption(
                onPressed: () => Navigator.of(ctx).pop(contact),
                child: Row(
                  children: <Widget>[
                    const Icon(Icons.person_add_alt_1_rounded),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            contact.label,
                            style: const TextStyle(fontWeight: FontWeight.w600),
                          ),
                          Text(
                            contact.shortNodeId,
                            style: const TextStyle(
                              fontSize: 12,
                              fontFamily: 'monospace',
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            )
            .toList(),
      ),
    );

    if (selected != null) {
      await widget.controller.addGroupMember(
        groupIdHex: group.groupIdHex,
        nodeId: selected.nodeId,
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    return DefaultTabController(
      length: 2,
      child: Column(
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    'Contatti & Gruppi',
                    style: Theme.of(context)
                        .textTheme
                        .headlineSmall
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                ),
                FilledButton.icon(
                  onPressed: _showCreateGroupDialog,
                  icon: const Icon(Icons.group_add_rounded, size: 18),
                  label: const Text('Nuovo gruppo'),
                ),
              ],
            ),
          ),
          const TabBar(
            tabs: <Widget>[
              Tab(text: 'Contatti abbinati'),
              Tab(text: 'Gruppi cifrati'),
            ],
          ),
          Expanded(
            child: TabBarView(
              children: <Widget>[
                _ContactsTab(controller: c),
                _GroupsTab(
                  controller: c,
                  onAddMember: _showAddMemberDialog,
                  onRemoveMember: _confirmRemoveMember,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ContactsTab extends StatelessWidget {
  const _ContactsTab({required this.controller});
  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    final contacts = controller.contacts;
    if (contacts.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(
                Icons.people_outline_rounded,
                size: 56,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
              const SizedBox(height: 12),
              const Text(
                'Nessun contatto abbinato',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 6),
              const Text(
                'Usa la sezione Pairing (QR, link #fragment o SPAKE2) per aggiungere un peer.',
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 16),
              OutlinedButton.icon(
                onPressed: () => controller.setSelectedTab(3),
                icon: const Icon(Icons.qr_code_2_rounded),
                label: const Text('Apri Pairing'),
              ),
            ],
          ),
        ),
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: contacts.length,
      separatorBuilder: (_, _) => const SizedBox(height: 10),
      itemBuilder: (BuildContext context, int index) {
        final contact = contacts[index];
        return Card(
          child: ListTile(
            contentPadding:
                const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            leading: CircleAvatar(
              child: Text(
                contact.label.isNotEmpty
                    ? contact.label.substring(0, 1).toUpperCase()
                    : '?',
              ),
            ),
            title: Text(
              contact.label,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
            subtitle: Text(
              'ID: ${contact.shortNodeId}\nAggiunto: ${formatTimestamp(contact.addedAt)}',
              style: const TextStyle(fontSize: 12),
            ),
            isThreeLine: true,
            trailing: Wrap(
              spacing: 4,
              children: <Widget>[
                IconButton(
                  tooltip: 'Invia file',
                  onPressed: () => controller.setSelectedTab(1),
                  icon: const Icon(Icons.send_rounded),
                ),
                IconButton(
                  tooltip: 'Rimuovi contatto',
                  onPressed: () => controller.removeContact(contact.nodeId),
                  icon: const Icon(Icons.delete_outline_rounded),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _GroupsTab extends StatelessWidget {
  const _GroupsTab({
    required this.controller,
    required this.onAddMember,
    required this.onRemoveMember,
  });

  final VaultController controller;
  final void Function(GroupItem group) onAddMember;
  final void Function(GroupItem group, GroupMember member) onRemoveMember;

  @override
  Widget build(BuildContext context) {
    final groups = controller.groups;
    final scheme = Theme.of(context).colorScheme;

    if (groups.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(
                Icons.groups_outlined,
                size: 56,
                color: scheme.onSurfaceVariant,
              ),
              const SizedBox(height: 12),
              const Text(
                'Nessun gruppo cifrato',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 6),
              const Text(
                'Crea un gruppo per distribuire file in modalità sciame (1vTanti).',
                textAlign: TextAlign.center,
              ),
            ],
          ),
        ),
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: groups.length,
      separatorBuilder: (_, _) => const SizedBox(height: 12),
      itemBuilder: (BuildContext context, int index) {
        final group = groups[index];
        return Card(
          child: ExpansionTile(
            shape: const Border(),
            leading: Container(
              width: 42,
              height: 42,
              decoration: BoxDecoration(
                color: scheme.secondaryContainer,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(
                Icons.hub_rounded,
                color: scheme.onSecondaryContainer,
              ),
            ),
            title: Text(
              group.name,
              style: const TextStyle(fontWeight: FontWeight.w700),
            ),
            subtitle: Text(
              'Epoca ${group.epoch} • ${group.members.length} membri • ${group.shortGroupId}',
              style: const TextStyle(fontSize: 12),
            ),
            children: <Widget>[
              const Divider(height: 1),
              ...group.members.map(
                (GroupMember member) => ListTile(
                  dense: true,
                  leading: Icon(
                    member.isAdmin
                        ? Icons.admin_panel_settings_rounded
                        : Icons.person_outline_rounded,
                    size: 20,
                  ),
                  title: Text(member.label),
                  subtitle: Text(
                    '${member.role} • ${member.shortNodeId}',
                    style: const TextStyle(fontSize: 11.5),
                  ),
                  trailing: (group.isAdmin && !member.isAdmin)
                      ? IconButton(
                          tooltip: 'Rimuovi e ruota chiave',
                          onPressed: () => onRemoveMember(group, member),
                          icon: Icon(
                            Icons.person_remove_rounded,
                            color: scheme.error,
                          ),
                        )
                      : null,
                ),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 12),
                child: Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: <Widget>[
                    if (group.isAdmin)
                      OutlinedButton.icon(
                        onPressed: () => onAddMember(group),
                        icon: const Icon(Icons.person_add_alt_1_rounded, size: 18),
                        label: const Text('Aggiungi membro'),
                      ),
                    FilledButton.tonalIcon(
                      onPressed: () => controller.setSelectedTab(1),
                      icon: const Icon(Icons.upload_file_rounded, size: 18),
                      label: const Text('Invia al gruppo'),
                    ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
