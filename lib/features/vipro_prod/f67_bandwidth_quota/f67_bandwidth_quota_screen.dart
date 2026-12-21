// Part of #3 (R28-F67)
import 'package:flutter/material.dart';

const String kF67BandwidthQuotaRoute = '/vipro-prod/f67-bandwidth-quota';
const String kF67ProviderUnavailableCode = 'CORE67_PROVIDER_UNAVAILABLE';

enum F67ViewState { loading, empty, error, degraded, ready }

class F67UsageLedgerEntry {
  const F67UsageLedgerEntry({
    required this.id,
    required this.windowLabel,
    required this.consumedGb,
    required this.digest,
    required this.throttled,
  });

  final String id;
  final String windowLabel;
  final int consumedGb;
  final String digest;
  final bool throttled;

  F67UsageLedgerEntry copyWith({String? windowLabel, int? consumedGb, String? digest, bool? throttled}) {
    return F67UsageLedgerEntry(
      id: id,
      windowLabel: windowLabel ?? this.windowLabel,
      consumedGb: consumedGb ?? this.consumedGb,
      digest: digest ?? this.digest,
      throttled: throttled ?? this.throttled,
    );
  }
}

class F67BandwidthQuotaScreen extends StatefulWidget {
  const F67BandwidthQuotaScreen({
    super.key,
    this.initialState = F67ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialQuotaCapGb = 500,
    this.initialThrottleActive = false,
    this.errorMessage = 'Bandwidth metering ledger verifier did not respond.',
    this.degradedMessage = 'Metering provider offline ($kF67ProviderUnavailableCode). Showing cached usage ledger.',
    this.onRetry,
  });

  static const String routePath = kF67BandwidthQuotaRoute;

  static const List<F67UsageLedgerEntry> defaultEntries = [
    F67UsageLedgerEntry(
      id: 'bw-01',
      windowLabel: '2026-12-21 00:00 UTC',
      consumedGb: 142,
      digest: 'sha256:9c41...81e0',
      throttled: false,
    ),
    F67UsageLedgerEntry(
      id: 'bw-02',
      windowLabel: '2026-12-20 00:00 UTC',
      consumedGb: 188,
      digest: 'sha256:4a2f...12b7',
      throttled: false,
    ),
    F67UsageLedgerEntry(
      id: 'bw-03',
      windowLabel: '2026-12-19 00:00 UTC',
      consumedGb: 95,
      digest: 'sha256:7d8e...55a9',
      throttled: true,
    ),
  ];

  final F67ViewState initialState;
  final List<F67UsageLedgerEntry> initialEntries;
  final int initialQuotaCapGb;
  final bool initialThrottleActive;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F67BandwidthQuotaScreen> createState() => _F67BandwidthQuotaScreenState();
}

class _F67BandwidthQuotaScreenState extends State<F67BandwidthQuotaScreen> {
  late F67ViewState _viewState;
  late List<F67UsageLedgerEntry> _entries;
  late int _quotaCapGb;
  late bool _throttleActive;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F67UsageLedgerEntry>.from(widget.initialEntries);
    _quotaCapGb = widget.initialQuotaCapGb;
    _throttleActive = widget.initialThrottleActive;
  }

  int get _totalConsumedGb {
    return _entries.fold<int>(0, (sum, entry) => sum + entry.consumedGb);
  }

  void _toggleThrottle(bool enabled) {
    setState(() {
      _throttleActive = enabled;
      _statusMessage = enabled ? 'Quota guard throttle engaged for new sessions.' : 'Quota guard throttle released.';
    });
  }

  void _raiseQuotaCap() {
    final nextCap = _quotaCapGb + 100;
    setState(() {
      _quotaCapGb = nextCap;
      _statusMessage = _viewState == F67ViewState.degraded
          ? 'Queued quota cap update locally ($kF67ProviderUnavailableCode).'
          : 'Bandwidth quota cap raised to $nextCap GB.';
    });
  }

  void _applyEntryThrottle(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Throttle enforced for ${entry.windowLabel}.';
        return entry.copyWith(throttled: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F67ViewState.empty : F67ViewState.ready;
      _statusMessage = 'Bandwidth usage ledger refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Bandwidth Metering & Quota Guard'),
        actions: [
          IconButton(
            key: const Key('f67_refresh_button'),
            tooltip: 'Refresh usage ledger',
            onPressed: _viewState == F67ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F67ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f67_degraded_banner'),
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
    final consumed = _totalConsumedGb;
    return Card(
      key: const Key('f67_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Immutable Usage Ledger', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f67_quota_chip'),
              avatar: const Icon(Icons.data_usage_outlined, size: 18),
              label: Text('Quota Cap: $_quotaCapGb GB'),
            ),
            Chip(
              key: const Key('f67_consumed_chip'),
              avatar: const Icon(Icons.speed_outlined, size: 18),
              label: Text('Used: $consumed GB'),
            ),
            Chip(
              key: const Key('f67_throttle_chip'),
              avatar: Icon(_throttleActive ? Icons.block : Icons.check_circle_outline, size: 18),
              label: Text(_throttleActive ? 'Throttle On' : 'Throttle Off'),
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
            Text('Quota Guard Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f67_throttle_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Enforce Throttle Action'),
              subtitle: const Text('Rate-limit tunnels when usage approaches the GB quota cap'),
              value: _throttleActive,
              onChanged: _toggleThrottle,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f67_raise_cap_button'),
              onPressed: _raiseQuotaCap,
              icon: const Icon(Icons.add_chart_outlined),
              label: const Text('Raise Quota Cap (+100 GB)'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f67_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F67ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f67_loading_indicator')),
          ),
        );
      case F67ViewState.error:
        return Card(
          key: const Key('f67_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load usage ledger: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f67_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F67ViewState.empty:
        return const Card(
          key: Key('f67_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No bandwidth ledger entries recorded.')),
          ),
        );
      case F67ViewState.degraded:
      case F67ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Ledger Entries', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f67_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.throttled ? Icons.speed : Icons.verified_outlined),
                  title: Text('${entry.windowLabel} - ${entry.consumedGb} GB'),
                  subtitle: Text('Digest: ${entry.digest}'),
                  trailing: OutlinedButton(
                    key: Key('f67_throttle_${entry.id}'),
                    onPressed: entry.throttled ? null : () => _applyEntryThrottle(entry.id),
                    child: Text(entry.throttled ? 'Throttled' : 'Throttle'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
