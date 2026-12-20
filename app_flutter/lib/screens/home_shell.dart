import 'package:material_ui/material_ui.dart';

import '../core/models.dart';
import '../core/vault_controller.dart';
import 'contacts_groups_screen.dart';
import 'pairing_screen.dart';
import 'transfers_screen.dart';
import 'vault_explorer_screen.dart';

/// Adaptive layout shell:
/// - Mobile (`width < 800`): bottom [NavigationBar]
/// - Desktop (`width >= 800`): fixed sidebar [NavigationRail]
class HomeShell extends StatelessWidget {
  const HomeShell({
    super.key,
    required this.controller,
  });

  final VaultController controller;

  static const double desktopBreakpoint = 800;

  @override
  Widget build(BuildContext context) {
    final c = controller;
    final standbyCount = c.standbyCount;
    final screens = <Widget>[
      VaultExplorerScreen(controller: c),
      TransfersScreen(controller: c),
      ContactsGroupsScreen(controller: c),
      PairingScreen(controller: c),
    ];

    final navLabels = <String>['Vault', 'Trasferimenti', 'Contatti', 'Pairing'];

    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final isDesktop = constraints.maxWidth >= desktopBreakpoint;
        final activeScreen = screens[c.selectedTabIndex.clamp(0, screens.length - 1)];

        if (isDesktop) {
          return Scaffold(
            body: Row(
              children: <Widget>[
                Container(
                  key: const Key('desktop_sidebar'),
                  decoration: BoxDecoration(
                    color: Theme.of(context).cardTheme.color,
                    border: Border(
                      right: BorderSide(
                        color: Theme.of(context).dividerColor.withValues(alpha: 0.4),
                      ),
                    ),
                  ),
                  child: SafeArea(
                    child: SizedBox(
                      width: 248,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          _SidebarHeader(controller: c),
                          const Divider(height: 1),
                          Expanded(
                            child: NavigationRail(
                              extended: true,
                              backgroundColor: Colors.transparent,
                              selectedIndex: c.selectedTabIndex,
                              onDestinationSelected: c.setSelectedTab,
                              destinations: <NavigationRailDestination>[
                                const NavigationRailDestination(
                                  icon: Icon(Icons.folder_outlined),
                                  selectedIcon: Icon(Icons.folder_rounded),
                                  label: Text('Vault'),
                                ),
                                NavigationRailDestination(
                                  icon: _StandbyBadge(
                                    count: standbyCount,
                                    child: const Icon(Icons.swap_horiz_outlined),
                                  ),
                                  selectedIcon: _StandbyBadge(
                                    count: standbyCount,
                                    child: const Icon(Icons.swap_horiz_rounded),
                                  ),
                                  label: const Text('Trasferimenti'),
                                ),
                                const NavigationRailDestination(
                                  icon: Icon(Icons.group_outlined),
                                  selectedIcon: Icon(Icons.group_rounded),
                                  label: Text('Contatti'),
                                ),
                                const NavigationRailDestination(
                                  icon: Icon(Icons.qr_code_2_outlined),
                                  selectedIcon: Icon(Icons.qr_code_2_rounded),
                                  label: Text('Pairing'),
                                ),
                              ],
                            ),
                          ),
                          const Divider(height: 1),
                          _SidebarFooter(controller: c),
                        ],
                      ),
                    ),
                  ),
                ),
                Expanded(
                  child: Column(
                    children: <Widget>[
                      _InlineStatusBanner(controller: c),
                      Expanded(child: activeScreen),
                    ],
                  ),
                ),
              ],
            ),
          );
        }

        // Mobile layout (< 800px)
        return Scaffold(
          appBar: AppBar(
            title: Text(
              'P2PVault • ${navLabels[c.selectedTabIndex.clamp(0, navLabels.length - 1)]}',
              style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 18),
            ),
            actions: <Widget>[
              _NodeStatusChip(
                online: c.nodeOnline,
                activeSeeders: c.activeSeeders,
                compact: true,
              ),
              IconButton(
                key: const Key('lock_vault_button'),
                tooltip: 'Blocca Vault',
                onPressed: c.busy ? null : c.lockVault,
                icon: const Icon(Icons.lock_outline_rounded),
              ),
            ],
          ),
          body: Column(
            children: <Widget>[
              _InlineStatusBanner(controller: c),
              Expanded(child: activeScreen),
            ],
          ),
          bottomNavigationBar: NavigationBar(
            key: const Key('mobile_bottom_nav'),
            selectedIndex: c.selectedTabIndex,
            onDestinationSelected: c.setSelectedTab,
            destinations: <NavigationDestination>[
              const NavigationDestination(
                icon: Icon(Icons.folder_outlined),
                selectedIcon: Icon(Icons.folder_rounded),
                label: 'Vault',
              ),
              NavigationDestination(
                icon: _StandbyBadge(
                  count: standbyCount,
                  child: const Icon(Icons.swap_horiz_outlined),
                ),
                selectedIcon: _StandbyBadge(
                  count: standbyCount,
                  child: const Icon(Icons.swap_horiz_rounded),
                ),
                label: 'Trasferimenti',
              ),
              const NavigationDestination(
                icon: Icon(Icons.group_outlined),
                selectedIcon: Icon(Icons.group_rounded),
                label: 'Contatti',
              ),
              const NavigationDestination(
                icon: Icon(Icons.qr_code_2_outlined),
                selectedIcon: Icon(Icons.qr_code_2_rounded),
                label: 'Pairing',
              ),
            ],
          ),
        );
      },
    );
  }
}

class _SidebarHeader extends StatelessWidget {
  const _SidebarHeader({required this.controller});
  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final id = controller.identity;

    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 18, 16, 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  color: scheme.primaryContainer,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(
                  Icons.shield_rounded,
                  color: scheme.onPrimaryContainer,
                  size: 20,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  'P2PVault',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context)
                      .textTheme
                      .titleMedium
                      ?.copyWith(fontWeight: FontWeight.w800),
                ),
              ),
            ],
          ),
          if (id != null) ...<Widget>[
            const SizedBox(height: 12),
            Text(
              id.nickname,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context)
                  .textTheme
                  .bodyMedium
                  ?.copyWith(fontWeight: FontWeight.w600),
            ),
            Text(
              formatShortHex(id.nodeId),
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                    fontFamily: 'monospace',
                  ),
            ),
          ],
          const SizedBox(height: 10),
          _NodeStatusChip(
            online: controller.nodeOnline,
            activeSeeders: controller.activeSeeders,
          ),
        ],
      ),
    );
  }
}

class _SidebarFooter extends StatelessWidget {
  const _SidebarFooter({required this.controller});
  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(12),
      child: OutlinedButton.icon(
        key: const Key('lock_vault_button'),
        onPressed: controller.busy ? null : controller.lockVault,
        icon: const Icon(Icons.lock_outline_rounded, size: 18),
        label: const Text('Blocca Vault'),
      ),
    );
  }
}

class _NodeStatusChip extends StatelessWidget {
  const _NodeStatusChip({
    required this.online,
    required this.activeSeeders,
    this.compact = false,
  });

  final bool online;
  final int activeSeeders;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final color = online ? const Color(0xFF059669) : const Color(0xFF64748B);
    final text = compact
        ? (online ? '$activeSeeders seed' : 'Offline')
        : (online ? 'P2P attivo • $activeSeeders seed' : 'Nodo offline');
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Container(
            width: 7,
            height: 7,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 6),
          Flexible(
            child: Text(
              text,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: color,
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _StandbyBadge extends StatelessWidget {
  const _StandbyBadge({
    required this.count,
    required this.child,
  });

  final int count;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    if (count <= 0) return child;
    return Badge(
      label: Text('$count'),
      child: child,
    );
  }
}

class _InlineStatusBanner extends StatelessWidget {
  const _InlineStatusBanner({required this.controller});
  final VaultController controller;

  @override
  Widget build(BuildContext context) {
    final err = controller.lastError;
    final msg = controller.statusMessage;
    if (err == null && msg == null) return const SizedBox.shrink();

    final isError = err != null;
    final scheme = Theme.of(context).colorScheme;
    final bg = isError ? scheme.errorContainer : scheme.secondaryContainer;
    final fg = isError ? scheme.onErrorContainer : scheme.onSecondaryContainer;

    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
      child: Material(
        color: bg,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          child: Row(
            children: <Widget>[
              Icon(
                isError ? Icons.error_outline_rounded : Icons.check_circle_outline_rounded,
                size: 18,
                color: fg,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  err ?? msg!,
                  style: TextStyle(color: fg, fontSize: 13),
                ),
              ),
              IconButton(
                visualDensity: VisualDensity.compact,
                onPressed: controller.clearMessages,
                icon: Icon(Icons.close_rounded, size: 18, color: fg),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
