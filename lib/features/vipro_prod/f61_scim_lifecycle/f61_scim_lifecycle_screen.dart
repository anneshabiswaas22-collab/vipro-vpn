// Part of #3 (R28-F61)
import 'package:flutter/material.dart';

const String kF61ScimLifecycleRoute = '/vipro-prod/f61-scim-lifecycle';
const String kF61ProviderUnavailableCode = 'CORE61_PROVIDER_UNAVAILABLE';

enum F61ViewState { loading, empty, error, degraded, ready }

class F61IdpSyncEntry {
  const F61IdpSyncEntry({
    required this.id,
    required this.providerName,
    required this.protocol,
    required this.syncedUsers,
    required this.deprovisionedPeers,
    required this.revoked,
  });

  final String id;
  final String providerName;
  final String protocol;
  final int syncedUsers;
  final int deprovisionedPeers;
  final bool revoked;

  F61IdpSyncEntry copyWith({int? syncedUsers, int? deprovisionedPeers, bool? revoked}) {
    return F61IdpSyncEntry(
      id: id,
      providerName: providerName,
      protocol: protocol,
      syncedUsers: syncedUsers ?? this.syncedUsers,
      deprovisionedPeers: deprovisionedPeers ?? this.deprovisionedPeers,
      revoked: revoked ?? this.revoked,
    );
  }
}

class F61ScimLifecycleScreen extends StatefulWidget {
  const F61ScimLifecycleScreen({
    super.key,
    this.initialState = F61ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialAutoRevoke = true,
    this.errorMessage = 'SCIM 2.0 / SAML IdP sync service did not respond.',
    this.degradedMessage =
        'Identity lifecycle provider offline ($kF61ProviderUnavailableCode). Using cached directory state.',
    this.onRetry,
  });

  static const String routePath = kF61ScimLifecycleRoute;

  static const List<F61IdpSyncEntry> defaultEntries = [
    F61IdpSyncEntry(
      id: 'idp-okta',
      providerName: 'Okta Workforce',
      protocol: 'SCIM 2.0 + SAML',
      syncedUsers: 412,
      deprovisionedPeers: 3,
      revoked: false,
    ),
    F61IdpSyncEntry(
      id: 'idp-entra',
      providerName: 'Entra ID',
      protocol: 'SCIM 2.0 + OIDC',
      syncedUsers: 189,
      deprovisionedPeers: 0,
      revoked: true,
    ),
    F61IdpSyncEntry(
      id: 'idp-google',
      providerName: 'Google Workspace',
      protocol: 'SAML 2.0',
      syncedUsers: 94,
      deprovisionedPeers: 1,
      revoked: false,
    ),
  ];

  final F61ViewState initialState;
  final List<F61IdpSyncEntry> initialEntries;
  final bool initialAutoRevoke;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F61ScimLifecycleScreen> createState() => _F61ScimLifecycleScreenState();
}

class _F61ScimLifecycleScreenState extends State<F61ScimLifecycleScreen> {
  late F61ViewState _viewState;
  late List<F61IdpSyncEntry> _entries;
  late bool _autoRevoke;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F61IdpSyncEntry>.from(widget.initialEntries);
    _autoRevoke = widget.initialAutoRevoke;
  }

  int get _pendingRevocations {
    var total = 0;
    for (final entry in _entries) {
      if (!entry.revoked) total += entry.deprovisionedPeers;
    }
    return total;
  }

  int get _totalSyncedUsers {
    var total = 0;
    for (final entry in _entries) {
      total += entry.syncedUsers;
    }
    return total;
  }

  void _toggleAutoRevoke(bool enabled) {
    setState(() {
      _autoRevoke = enabled;
      _statusMessage = enabled
          ? 'Auto-revoke deprovisioned peers enabled.'
          : 'Auto-revoke deprovisioned peers disabled.';
    });
  }

  void _revokeAllPending() {
    setState(() {
      _entries = _entries.map((entry) {
        return entry.copyWith(deprovisionedPeers: 0, revoked: true);
      }).toList();
      _statusMessage = _viewState == F61ViewState.degraded
          ? 'Queued peer revocation locally ($kF61ProviderUnavailableCode).'
          : 'Revoked all deprovisioned peers across synced IdPs.';
    });
  }

  void _revokeEntry(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Revoked peers for ${entry.providerName}.';
        return entry.copyWith(deprovisionedPeers: 0, revoked: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F61ViewState.empty : F61ViewState.ready;
      _statusMessage = 'SCIM 2.0 / SAML / OIDC sync status refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('SCIM 2.0 & IdP Lifecycle Sync'),
        actions: [
          IconButton(
            key: const Key('f61_refresh_button'),
            tooltip: 'Refresh IdP sync status',
            onPressed: _viewState == F61ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F61ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f61_degraded_banner'),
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
      key: const Key('f61_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('IdP Lifecycle Sync', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f61_synced_users_chip'),
              avatar: const Icon(Icons.people_outline, size: 18),
              label: Text('Synced Users: $_totalSyncedUsers'),
            ),
            Chip(
              key: const Key('f61_pending_revoke_chip'),
              avatar: const Icon(Icons.person_off_outlined, size: 18),
              label: Text('Pending Revoke: $_pendingRevocations'),
            ),
            Chip(
              key: const Key('f61_auto_revoke_chip'),
              avatar: Icon(_autoRevoke ? Icons.verified_user : Icons.gpp_maybe_outlined, size: 18),
              label: Text(_autoRevoke ? 'Auto-Revoke On' : 'Manual Revoke'),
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
            Text('Lifecycle Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f61_auto_revoke_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Revoke Deprovisioned Peers'),
              subtitle: const Text('Immediately drop WireGuard keys when IdP deprovisions a user'),
              value: _autoRevoke,
              onChanged: _toggleAutoRevoke,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f61_revoke_all_button'),
              onPressed: _pendingRevocations > 0 ? _revokeAllPending : null,
              icon: const Icon(Icons.block),
              label: const Text('Revoke Deprovisioned Peers'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f61_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F61ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f61_loading_indicator')),
          ),
        );
      case F61ViewState.error:
        return Card(
          key: const Key('f61_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load IdP sync status: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f61_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F61ViewState.empty:
        return const Card(
          key: Key('f61_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No SCIM 2.0 / SAML / OIDC IdPs connected.')),
          ),
        );
      case F61ViewState.degraded:
      case F61ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Connected IdPs', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f61_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.revoked ? Icons.check_circle : Icons.sync_problem),
                  title: Text('${entry.providerName} (${entry.protocol})'),
                  subtitle: Text(
                    'Users: ${entry.syncedUsers} | '
                    'Deprovisioned: ${entry.deprovisionedPeers}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f61_revoke_${entry.id}'),
                    onPressed: entry.revoked || entry.deprovisionedPeers == 0 ? null : () => _revokeEntry(entry.id),
                    child: Text(entry.revoked ? 'Synced' : 'Revoke'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
