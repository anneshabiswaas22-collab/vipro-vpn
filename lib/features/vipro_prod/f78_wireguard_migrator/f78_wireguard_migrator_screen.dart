// Part of #3 (R28-F78)
import 'package:flutter/material.dart';

const String kF78WireguardMigratorRoute = '/vipro-prod/f78-wireguard-migrator';
const String kF78ProviderUnavailableCode = 'CORE78_PROVIDER_UNAVAILABLE';

enum F78ViewState { loading, empty, error, degraded, ready }

class F78MigrationPeerEntry {
  const F78MigrationPeerEntry({
    required this.id,
    required this.peerName,
    required this.sourcePlatform,
    required this.endpoint,
    required this.migrated,
  });

  final String id;
  final String peerName;
  final String sourcePlatform;
  final String endpoint;
  final bool migrated;

  F78MigrationPeerEntry copyWith({String? peerName, String? sourcePlatform, String? endpoint, bool? migrated}) {
    return F78MigrationPeerEntry(
      id: id,
      peerName: peerName ?? this.peerName,
      sourcePlatform: sourcePlatform ?? this.sourcePlatform,
      endpoint: endpoint ?? this.endpoint,
      migrated: migrated ?? this.migrated,
    );
  }
}

class F78WireguardMigratorScreen extends StatefulWidget {
  const F78WireguardMigratorScreen({
    super.key,
    this.initialState = F78ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialSourcePlatform = 'Tailscale',
    this.initialDryRunEnabled = true,
    this.errorMessage = 'Migration importer failed to read source mesh config.',
    this.degradedMessage = 'Migrator engine offline ($kF78ProviderUnavailableCode). Showing cached peer snapshot.',
    this.onRetry,
  });

  static const String routePath = kF78WireguardMigratorRoute;

  static const List<String> availablePlatforms = ['Tailscale', 'WireGuard (wg-quick)', 'Headscale'];

  static const List<F78MigrationPeerEntry> defaultEntries = [
    F78MigrationPeerEntry(
      id: 'peer-01',
      peerName: 'edge-gw-mum-01',
      sourcePlatform: 'Tailscale',
      endpoint: '100.64.0.10:51820',
      migrated: true,
    ),
    F78MigrationPeerEntry(
      id: 'peer-02',
      peerName: 'db-replica-fra-02',
      sourcePlatform: 'WireGuard (wg-quick)',
      endpoint: '10.200.4.12:51820',
      migrated: false,
    ),
    F78MigrationPeerEntry(
      id: 'peer-03',
      peerName: 'ops-bastion-sin-01',
      sourcePlatform: 'Tailscale',
      endpoint: '100.64.0.42:51820',
      migrated: false,
    ),
  ];

  final F78ViewState initialState;
  final List<F78MigrationPeerEntry> initialEntries;
  final String initialSourcePlatform;
  final bool initialDryRunEnabled;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F78WireguardMigratorScreen> createState() => _F78WireguardMigratorScreenState();
}

class _F78WireguardMigratorScreenState extends State<F78WireguardMigratorScreen> {
  late F78ViewState _viewState;
  late List<F78MigrationPeerEntry> _entries;
  late String _activePlatform;
  late bool _dryRunEnabled;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F78MigrationPeerEntry>.from(widget.initialEntries);
    _activePlatform = widget.initialSourcePlatform;
    _dryRunEnabled = widget.initialDryRunEnabled;
  }

  int get _migratedCount => _entries.where((entry) => entry.migrated).length;

  void _toggleDryRun(bool enabled) {
    setState(() {
      _dryRunEnabled = enabled;
      _statusMessage = enabled
          ? 'Dry-run simulation enabled. No live routes will change.'
          : 'Live cutover mode armed for peer migration.';
    });
  }

  void _cyclePlatform() {
    final currentIndex = F78WireguardMigratorScreen.availablePlatforms.indexOf(_activePlatform);
    final nextIndex = (currentIndex + 1) % F78WireguardMigratorScreen.availablePlatforms.length;
    final nextPlatform = F78WireguardMigratorScreen.availablePlatforms[nextIndex];
    setState(() {
      _activePlatform = nextPlatform;
      _statusMessage = _viewState == F78ViewState.degraded
          ? 'Queued platform switch locally ($kF78ProviderUnavailableCode).'
          : 'Source platform set to $nextPlatform.';
    });
  }

  void _migratePeer(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = _dryRunEnabled
            ? 'Simulated migration for ${entry.peerName}.'
            : 'Migrated peer ${entry.peerName}.';
        return entry.copyWith(migrated: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F78ViewState.empty : F78ViewState.ready;
      _statusMessage = 'Migration peer snapshot refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('One-Click Tailscale/WireGuard Migrator'),
        actions: [
          IconButton(
            key: const Key('f78_refresh_button'),
            tooltip: 'Refresh migration peers',
            onPressed: _viewState == F78ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F78ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildControlCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f78_degraded_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.amber.shade100,
        border: Border.all(color: Colors.amber.shade700),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          Icon(Icons.warning_amber_rounded, color: Colors.amber.shade900),
          const SizedBox(width: 10),
          Expanded(
            child: Text(widget.degradedMessage, style: TextStyle(color: Colors.amber.shade900)),
          ),
        ],
      ),
    );
  }

  Widget _buildSummaryCard(ThemeData theme) {
    return Card(
      key: const Key('f78_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Migration Summary', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f78_platform_chip'),
              avatar: const Icon(Icons.hub_outlined, size: 18),
              label: Text('Source: $_activePlatform'),
            ),
            Chip(
              key: const Key('f78_peer_count_chip'),
              avatar: const Icon(Icons.devices_outlined, size: 18),
              label: Text('Peers: ${_entries.length}'),
            ),
            Chip(
              key: const Key('f78_dry_run_chip'),
              avatar: Icon(_dryRunEnabled ? Icons.science_outlined : Icons.bolt_outlined, size: 18),
              label: Text(_dryRunEnabled ? 'Dry-Run On' : 'Live Cutover'),
            ),
            Chip(
              key: const Key('f78_migrated_count_chip'),
              avatar: const Icon(Icons.check_circle_outline, size: 18),
              label: Text('Migrated: $_migratedCount/${_entries.length}'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildControlCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Migrator Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f78_dry_run_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Dry-Run Mode'),
              subtitle: const Text('Preview peer keys and ACL translation before applying cutover'),
              value: _dryRunEnabled,
              onChanged: _toggleDryRun,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f78_cycle_platform_button'),
              onPressed: _cyclePlatform,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle Source Platform'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f78_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F78ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f78_loading_indicator')),
          ),
        );
      case F78ViewState.error:
        return Card(
          key: const Key('f78_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load migration peers: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f78_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F78ViewState.empty:
        return const Card(
          key: Key('f78_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No Tailscale or WireGuard peers queued.')),
          ),
        );
      case F78ViewState.degraded:
      case F78ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Discovered Peers', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f78_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.migrated ? Icons.check_circle_outline : Icons.router_outlined),
                  title: Text('${entry.peerName} (${entry.sourcePlatform})'),
                  subtitle: Text('Endpoint: ${entry.endpoint}'),
                  trailing: OutlinedButton(
                    key: Key('f78_migrate_${entry.id}'),
                    onPressed: entry.migrated ? null : () => _migratePeer(entry.id),
                    child: Text(entry.migrated ? 'Migrated' : 'Migrate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
