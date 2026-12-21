// Part of #3 (R28-F77)
import 'package:flutter/material.dart';

const String kF77AirgapApplianceRoute = '/vipro-prod/f77-airgap-appliance';
const String kF77ProviderUnavailableCode = 'CORE77_PROVIDER_UNAVAILABLE';

enum F77ViewState { loading, empty, error, degraded, ready }

class F77OfflineBundleEntry {
  const F77OfflineBundleEntry({
    required this.id,
    required this.bundleName,
    required this.isolationTier,
    required this.checksum,
    required this.verified,
  });

  final String id;
  final String bundleName;
  final String isolationTier;
  final String checksum;
  final bool verified;

  F77OfflineBundleEntry copyWith({String? bundleName, String? isolationTier, String? checksum, bool? verified}) {
    return F77OfflineBundleEntry(
      id: id,
      bundleName: bundleName ?? this.bundleName,
      isolationTier: isolationTier ?? this.isolationTier,
      checksum: checksum ?? this.checksum,
      verified: verified ?? this.verified,
    );
  }
}

class F77AirgapApplianceScreen extends StatefulWidget {
  const F77AirgapApplianceScreen({
    super.key,
    this.initialState = F77ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialIsolationTier = 'tier-1:full-airgap',
    this.initialStrictLockEnabled = true,
    this.errorMessage = 'Air-gapped appliance controller did not respond.',
    this.degradedMessage =
        'Appliance sync offline ($kF77ProviderUnavailableCode). Showing cached offline bundle checksums.',
    this.onRetry,
  });

  static const String routePath = kF77AirgapApplianceRoute;

  static const List<String> availableIsolationTiers = [
    'tier-1:full-airgap',
    'tier-2:data-diode',
    'tier-3:staged-sneakernet',
  ];

  static const List<F77OfflineBundleEntry> defaultEntries = [
    F77OfflineBundleEntry(
      id: 'bundle-01',
      bundleName: 'control-plane-2026.12.tar.zst',
      isolationTier: 'tier-1:full-airgap',
      checksum: 'sha256:9f4e2a8c1b7d',
      verified: true,
    ),
    F77OfflineBundleEntry(
      id: 'bundle-02',
      bundleName: 'wireguard-keys-epoch14.bin',
      isolationTier: 'tier-2:data-diode',
      checksum: 'sha256:3c81d4e7a052',
      verified: false,
    ),
    F77OfflineBundleEntry(
      id: 'bundle-03',
      bundleName: 'policy-sigs-r28.bundle',
      isolationTier: 'tier-3:staged-sneakernet',
      checksum: 'sha256:7b20f1c9e64a',
      verified: false,
    ),
  ];

  final F77ViewState initialState;
  final List<F77OfflineBundleEntry> initialEntries;
  final String initialIsolationTier;
  final bool initialStrictLockEnabled;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F77AirgapApplianceScreen> createState() => _F77AirgapApplianceScreenState();
}

class _F77AirgapApplianceScreenState extends State<F77AirgapApplianceScreen> {
  late F77ViewState _viewState;
  late List<F77OfflineBundleEntry> _entries;
  late String _activeIsolationTier;
  late bool _strictLockEnabled;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F77OfflineBundleEntry>.from(widget.initialEntries);
    _activeIsolationTier = widget.initialIsolationTier;
    _strictLockEnabled = widget.initialStrictLockEnabled;
  }

  int get _verifiedCount => _entries.where((entry) => entry.verified).length;

  String get _activeChecksum => _entries.isEmpty ? 'none' : _entries.first.checksum;

  void _toggleStrictLock(bool enabled) {
    setState(() {
      _strictLockEnabled = enabled;
      _statusMessage = enabled ? 'Strict air-gap ingress lock enabled.' : 'Staged sneakernet import window opened.';
    });
  }

  void _cycleIsolationTier() {
    final currentIndex = F77AirgapApplianceScreen.availableIsolationTiers.indexOf(_activeIsolationTier);
    final nextIndex = (currentIndex + 1) % F77AirgapApplianceScreen.availableIsolationTiers.length;
    final nextTier = F77AirgapApplianceScreen.availableIsolationTiers[nextIndex];
    setState(() {
      _activeIsolationTier = nextTier;
      _statusMessage = _viewState == F77ViewState.degraded
          ? 'Queued isolation tier change locally ($kF77ProviderUnavailableCode).'
          : 'Appliance isolation tier set to $nextTier.';
    });
  }

  void _verifyBundle(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Verified offline bundle ${entry.bundleName}.';
        return entry.copyWith(verified: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F77ViewState.empty : F77ViewState.ready;
      _statusMessage = 'Offline bundle inventory refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Sovereign Air-Gapped Control Appliance'),
        actions: [
          IconButton(
            key: const Key('f77_refresh_button'),
            tooltip: 'Refresh offline bundle inventory',
            onPressed: _viewState == F77ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F77ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f77_degraded_banner'),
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
      key: const Key('f77_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Appliance Isolation Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f77_tier_chip'),
              avatar: const Icon(Icons.security_outlined, size: 18),
              label: Text('Tier: $_activeIsolationTier'),
            ),
            Chip(
              key: const Key('f77_checksum_chip'),
              avatar: const Icon(Icons.fingerprint, size: 18),
              label: Text('Checksum: $_activeChecksum'),
            ),
            Chip(
              key: const Key('f77_lock_chip'),
              avatar: Icon(_strictLockEnabled ? Icons.lock_outline : Icons.lock_open_outlined, size: 18),
              label: Text(_strictLockEnabled ? 'Air-Gap Locked' : 'Import Open'),
            ),
            Chip(
              key: const Key('f77_verified_count_chip'),
              avatar: const Icon(Icons.verified_outlined, size: 18),
              label: Text('Verified: $_verifiedCount/${_entries.length}'),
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
            Text('Appliance Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f77_strict_lock_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Enforce Strict Air-Gap Lock'),
              subtitle: const Text('Block all non-verified offline bundle imports and egress'),
              value: _strictLockEnabled,
              onChanged: _toggleStrictLock,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f77_cycle_tier_button'),
              onPressed: _cycleIsolationTier,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle Isolation Tier'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f77_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F77ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f77_loading_indicator')),
          ),
        );
      case F77ViewState.error:
        return Card(
          key: const Key('f77_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load appliance bundles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f77_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F77ViewState.empty:
        return const Card(
          key: Key('f77_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No offline appliance bundles staged.')),
          ),
        );
      case F77ViewState.degraded:
      case F77ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Staged Offline Bundles', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f77_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.verified ? Icons.verified_user_outlined : Icons.inventory_2_outlined),
                  title: Text('${entry.bundleName} (${entry.isolationTier})'),
                  subtitle: Text('Checksum: ${entry.checksum}'),
                  trailing: OutlinedButton(
                    key: Key('f77_verify_${entry.id}'),
                    onPressed: entry.verified ? null : () => _verifyBundle(entry.id),
                    child: Text(entry.verified ? 'Verified' : 'Verify'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
