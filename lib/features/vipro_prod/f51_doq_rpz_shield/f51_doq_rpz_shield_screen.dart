// Part of #3 (R28-F51)
import 'package:flutter/material.dart';

const String kF51DoqRpzShieldRoute = '/vipro-prod/f51-doq-rpz-shield';
const String kF51ProviderUnavailableCode = 'CORE51_PROVIDER_UNAVAILABLE';

enum F51ViewState { loading, empty, error, degraded, ready }

class F51RpzEntry {
  const F51RpzEntry({
    required this.id,
    required this.domain,
    required this.category,
    required this.hitsToday,
    required this.allowlisted,
  });

  final String id;
  final String domain;
  final String category;
  final int hitsToday;
  final bool allowlisted;

  F51RpzEntry copyWith({bool? allowlisted}) {
    return F51RpzEntry(
      id: id,
      domain: domain,
      category: category,
      hitsToday: hitsToday,
      allowlisted: allowlisted ?? this.allowlisted,
    );
  }
}

class F51DoqRpzShieldScreen extends StatefulWidget {
  const F51DoqRpzShieldScreen({
    super.key,
    this.initialState = F51ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialUpstream = 'DoQ: quic://dns.vipro.internal:853',
    this.errorMessage = 'DoQ/DoH3 resolver and RPZ feed timed out.',
    this.degradedMessage = 'RPZ feed sync offline ($kF51ProviderUnavailableCode). Serving cached blocklist.',
    this.onRetry,
  });

  static const String routePath = kF51DoqRpzShieldRoute;

  static const List<String> upstreams = [
    'DoQ: quic://dns.vipro.internal:853',
    'DoH3: https://doh3.vipro.internal/dns-query',
    'DoQ: quic://dns.quad9.net:853',
  ];

  static const List<F51RpzEntry> defaultEntries = [
    F51RpzEntry(id: 'rpz-1', domain: 'tracker.adnet.example', category: 'tracker', hitsToday: 1420, allowlisted: false),
    F51RpzEntry(
      id: 'rpz-2',
      domain: 'telemetry.analytics.example',
      category: 'telemetry',
      hitsToday: 615,
      allowlisted: false,
    ),
    F51RpzEntry(id: 'rpz-3', domain: 'metrics.partner.example', category: 'ads', hitsToday: 84, allowlisted: true),
  ];

  final F51ViewState initialState;
  final List<F51RpzEntry> initialEntries;
  final String initialUpstream;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F51DoqRpzShieldScreen> createState() => _F51DoqRpzShieldScreenState();
}

class _F51DoqRpzShieldScreenState extends State<F51DoqRpzShieldScreen> {
  late F51ViewState _viewState;
  late List<F51RpzEntry> _entries;
  late String _upstream;
  String _categoryFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F51RpzEntry>.from(widget.initialEntries);
    _upstream = widget.initialUpstream;
  }

  List<F51RpzEntry> get _filteredEntries {
    if (_categoryFilter == 'all') return _entries;
    return _entries.where((e) => e.category == _categoryFilter).toList();
  }

  int get _blockedCount => _entries.where((e) => !e.allowlisted).length;

  int get _allowlistedCount => _entries.where((e) => e.allowlisted).length;

  void _toggleAllowlist(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        final next = !entry.allowlisted;
        _statusMessage = next
            ? 'Allowlisted ${entry.domain} (1-click override).'
            : 'Restored RPZ block for ${entry.domain}.';
        return entry.copyWith(allowlisted: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F51ViewState.empty : F51ViewState.ready;
      _statusMessage = 'DoQ/DoH3 resolver and RPZ feed refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('DoQ & RPZ Shield'),
        actions: [
          IconButton(
            key: const Key('f51_refresh_button'),
            tooltip: 'Refresh RPZ shield',
            onPressed: _viewState == F51ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F51ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f51_degraded_banner'),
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
      key: const Key('f51_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('DNS-over-QUIC / RPZ', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f51_blocked_chip'),
              avatar: const Icon(Icons.block, size: 18),
              label: Text('$_blockedCount Blocked'),
            ),
            Chip(
              key: const Key('f51_allowlisted_chip'),
              avatar: const Icon(Icons.check_circle_outline, size: 18),
              label: Text('$_allowlistedCount Allowlisted'),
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
            Text('Upstream Resolver', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            DropdownButton<String>(
              key: const Key('f51_upstream_dropdown'),
              isExpanded: true,
              value: _upstream,
              items: F51DoqRpzShieldScreen.upstreams.map((upstream) {
                return DropdownMenuItem(
                  value: upstream,
                  child: Text(upstream, overflow: TextOverflow.ellipsis),
                );
              }).toList(),
              onChanged: (value) {
                if (value != null) {
                  setState(() {
                    _upstream = value;
                    _statusMessage = 'Switched upstream to $value.';
                  });
                }
              },
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f51_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F51ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f51_loading_indicator')),
          ),
        );
      case F51ViewState.error:
        return Card(
          key: const Key('f51_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load RPZ shield: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f51_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F51ViewState.empty:
        return const Card(
          key: Key('f51_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No RPZ blocklist entries loaded.')),
          ),
        );
      case F51ViewState.degraded:
      case F51ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('RPZ Blocklist', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f51_category_filter'),
                  value: _categoryFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'tracker', child: Text('Tracker')),
                    DropdownMenuItem(value: 'telemetry', child: Text('Telemetry')),
                    DropdownMenuItem(value: 'ads', child: Text('Ads')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _categoryFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredEntries.map((entry) {
              return Card(
                key: ValueKey('f51_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.allowlisted ? Icons.check_circle_outline : Icons.shield_outlined),
                  title: Text(entry.domain),
                  subtitle: Text('Category: ${entry.category} | Hits: ${entry.hitsToday}'),
                  trailing: OutlinedButton(
                    key: Key('f51_toggle_${entry.id}'),
                    onPressed: () => _toggleAllowlist(entry.id),
                    child: Text(entry.allowlisted ? 'Block' : 'Allowlist'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
