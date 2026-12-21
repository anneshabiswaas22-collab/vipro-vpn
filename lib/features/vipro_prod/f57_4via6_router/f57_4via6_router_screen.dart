// Part of #3 (R28-F57)
import 'package:flutter/material.dart';

const String kF57FourViaSixRouterRoute = '/vipro-prod/f57-4via6-router';
const String kF57ProviderUnavailableCode = 'CORE57_PROVIDER_UNAVAILABLE';

enum F57ViewState { loading, empty, error, degraded, ready }

class F57SubnetTranslation {
  const F57SubnetTranslation({
    required this.id,
    required this.siteId,
    required this.ipv4Cidr,
    required this.ipv6UlaPrefix,
    required this.active,
  });

  final String id;
  final int siteId;
  final String ipv4Cidr;
  final String ipv6UlaPrefix;
  final bool active;

  F57SubnetTranslation copyWith({int? siteId, String? ipv4Cidr, String? ipv6UlaPrefix, bool? active}) {
    return F57SubnetTranslation(
      id: id,
      siteId: siteId ?? this.siteId,
      ipv4Cidr: ipv4Cidr ?? this.ipv4Cidr,
      ipv6UlaPrefix: ipv6UlaPrefix ?? this.ipv6UlaPrefix,
      active: active ?? this.active,
    );
  }
}

class F57FourViaSixRouterScreen extends StatefulWidget {
  const F57FourViaSixRouterScreen({
    super.key,
    this.initialState = F57ViewState.ready,
    this.initialTranslations = defaultTranslations,
    this.initialAutoTranslate = true,
    this.initialSiteId = 101,
    this.errorMessage = '4via6 subnet translator daemon did not respond.',
    this.degradedMessage = '4via6 routing provider offline ($kF57ProviderUnavailableCode). Using cached ULA prefixes.',
    this.onRetry,
  });

  static const String routePath = kF57FourViaSixRouterRoute;

  static const List<F57SubnetTranslation> defaultTranslations = [
    F57SubnetTranslation(
      id: 'site-101',
      siteId: 101,
      ipv4Cidr: '192.168.1.0/24',
      ipv6UlaPrefix: 'fd7a:115c:a1e0:b1a:0:65:c0a8:100/120',
      active: true,
    ),
    F57SubnetTranslation(
      id: 'site-102',
      siteId: 102,
      ipv4Cidr: '192.168.1.0/24',
      ipv6UlaPrefix: 'fd7a:115c:a1e0:b1a:0:66:c0a8:100/120',
      active: false,
    ),
    F57SubnetTranslation(
      id: 'site-103',
      siteId: 103,
      ipv4Cidr: '10.0.0.0/16',
      ipv6UlaPrefix: 'fd7a:115c:a1e0:b1a:0:67:0a00:0/112',
      active: false,
    ),
  ];

  final F57ViewState initialState;
  final List<F57SubnetTranslation> initialTranslations;
  final bool initialAutoTranslate;
  final int initialSiteId;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F57FourViaSixRouterScreen> createState() => _F57FourViaSixRouterScreenState();
}

class _F57FourViaSixRouterScreenState extends State<F57FourViaSixRouterScreen> {
  late F57ViewState _viewState;
  late List<F57SubnetTranslation> _translations;
  late bool _autoTranslate;
  late int _siteId;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _translations = List<F57SubnetTranslation>.from(widget.initialTranslations);
    _autoTranslate = widget.initialAutoTranslate;
    _siteId = widget.initialSiteId;
  }

  F57SubnetTranslation? get _activeTranslation {
    for (final entry in _translations) {
      if (entry.active) return entry;
    }
    return _translations.isNotEmpty ? _translations.first : null;
  }

  void _cycleSiteId() {
    final nextSiteId = _siteId >= 105 ? 101 : _siteId + 1;
    final hexSite = nextSiteId.toRadixString(16);
    setState(() {
      _siteId = nextSiteId;
      _translations = _translations.map((entry) {
        if (!entry.active) return entry;
        return entry.copyWith(siteId: nextSiteId, ipv6UlaPrefix: 'fd7a:115c:a1e0:b1a:0:$hexSite:c0a8:100/120');
      }).toList();
      _statusMessage = _viewState == F57ViewState.degraded
          ? 'Site ID updated to $nextSiteId locally ($kF57ProviderUnavailableCode).'
          : '4via6 translation updated for site ID $nextSiteId.';
    });
  }

  void _toggleAutoTranslate(bool enabled) {
    setState(() {
      _autoTranslate = enabled;
      _statusMessage = enabled
          ? 'Automatic overlapping-CIDR translation enabled.'
          : 'Automatic overlapping-CIDR translation disabled.';
    });
  }

  void _activateTranslation(String entryId) {
    setState(() {
      _translations = _translations.map((entry) {
        final isTarget = entry.id == entryId;
        if (isTarget) {
          _siteId = entry.siteId;
          _statusMessage = 'Activated 4via6 route for site ${entry.siteId}.';
        }
        return entry.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _translations.isEmpty ? F57ViewState.empty : F57ViewState.ready;
      _statusMessage = '4via6 subnet router mappings refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('4via6 Subnet Router'),
        actions: [
          IconButton(
            key: const Key('f57_refresh_button'),
            tooltip: 'Refresh 4via6 routes',
            onPressed: _viewState == F57ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F57ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f57_degraded_banner'),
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
    final active = _activeTranslation;
    return Card(
      key: const Key('f57_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Overlapping-CIDR Translation', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f57_site_id_chip'),
              avatar: const Icon(Icons.hub_outlined, size: 18),
              label: Text('Site ID: $_siteId'),
            ),
            Chip(
              key: const Key('f57_auto_translate_chip'),
              avatar: Icon(_autoTranslate ? Icons.sync_alt : Icons.sync_disabled, size: 18),
              label: Text(_autoTranslate ? 'Auto-Translate On' : 'Auto-Translate Off'),
            ),
            if (active != null) Chip(avatar: const Icon(Icons.lan_outlined, size: 18), label: Text(active.ipv4Cidr)),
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
            Text('Translation Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f57_auto_translate_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Translate Overlapping CIDRs'),
              subtitle: const Text('Map duplicate IPv4 subnets to unique IPv6 ULA prefixes'),
              value: _autoTranslate,
              onChanged: _toggleAutoTranslate,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f57_cycle_site_button'),
              onPressed: _cycleSiteId,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Increment Site ID'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f57_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F57ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f57_loading_indicator')),
          ),
        );
      case F57ViewState.error:
        return Card(
          key: const Key('f57_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load 4via6 mappings: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f57_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F57ViewState.empty:
        return const Card(
          key: Key('f57_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No 4via6 subnet translations configured.')),
          ),
        );
      case F57ViewState.degraded:
      case F57ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Site Translations', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._translations.map((entry) {
              return Card(
                key: ValueKey('f57_translation_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.active ? Icons.router : Icons.router_outlined),
                  title: Text('Site ${entry.siteId} - ${entry.ipv4Cidr}'),
                  subtitle: Text('ULA: ${entry.ipv6UlaPrefix}'),
                  trailing: OutlinedButton(
                    key: Key('f57_activate_${entry.id}'),
                    onPressed: entry.active ? null : () => _activateTranslation(entry.id),
                    child: Text(entry.active ? 'Active' : 'Activate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
