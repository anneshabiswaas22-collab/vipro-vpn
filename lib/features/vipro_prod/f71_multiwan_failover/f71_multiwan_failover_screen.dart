// Part of #3 (R28-F71)
import 'package:flutter/material.dart';

const String kF71MultiwanFailoverRoute = '/vipro-prod/f71-multiwan-failover';
const String kF71ProviderUnavailableCode = 'CORE71_PROVIDER_UNAVAILABLE';

enum F71ViewState { loading, empty, error, degraded, ready }

class F71WanLink {
  const F71WanLink({
    required this.id,
    required this.interfaceName,
    required this.linkType,
    required this.latencyMs,
    required this.active,
  });

  final String id;
  final String interfaceName;
  final String linkType;
  final int latencyMs;
  final bool active;

  F71WanLink copyWith({String? interfaceName, String? linkType, int? latencyMs, bool? active}) {
    return F71WanLink(
      id: id,
      interfaceName: interfaceName ?? this.interfaceName,
      linkType: linkType ?? this.linkType,
      latencyMs: latencyMs ?? this.latencyMs,
      active: active ?? this.active,
    );
  }
}

class F71MultiwanFailoverScreen extends StatefulWidget {
  const F71MultiwanFailoverScreen({
    super.key,
    this.initialState = F71ViewState.ready,
    this.initialLinks = defaultLinks,
    this.initialAutoFailback = true,
    this.initialThresholdMs = 150,
    this.errorMessage = 'Multi-WAN failover controller did not respond.',
    this.degradedMessage = 'Failover provider offline ($kF71ProviderUnavailableCode). Showing cached link telemetry.',
    this.onRetry,
  });

  static const String routePath = kF71MultiwanFailoverRoute;

  static const List<F71WanLink> defaultLinks = [
    F71WanLink(id: 'wan-01', interfaceName: 'wlan0', linkType: 'Wi-Fi 6', latencyMs: 24, active: true),
    F71WanLink(id: 'wan-02', interfaceName: 'rmnet0', linkType: '5G Cellular', latencyMs: 48, active: false),
    F71WanLink(id: 'wan-03', interfaceName: 'eth0', linkType: 'Backup Ethernet', latencyMs: 18, active: false),
  ];

  final F71ViewState initialState;
  final List<F71WanLink> initialLinks;
  final bool initialAutoFailback;
  final int initialThresholdMs;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F71MultiwanFailoverScreen> createState() => _F71MultiwanFailoverScreenState();
}

class _F71MultiwanFailoverScreenState extends State<F71MultiwanFailoverScreen> {
  late F71ViewState _viewState;
  late List<F71WanLink> _links;
  late bool _autoFailback;
  late int _thresholdMs;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _links = List<F71WanLink>.from(widget.initialLinks);
    _autoFailback = widget.initialAutoFailback;
    _thresholdMs = widget.initialThresholdMs;
  }

  String get _activeLinkLabel {
    for (final link in _links) {
      if (link.active) return '${link.linkType} (${link.interfaceName})';
    }
    return 'None';
  }

  void _toggleAutoFailback(bool enabled) {
    setState(() {
      _autoFailback = enabled;
      _statusMessage = enabled ? 'Automatic failback to primary Wi-Fi enabled.' : 'Automatic failback disabled.';
    });
  }

  void _adjustThreshold() {
    final nextThreshold = _thresholdMs < 400 ? _thresholdMs + 50 : 100;
    setState(() {
      _thresholdMs = nextThreshold;
      _statusMessage = _viewState == F71ViewState.degraded
          ? 'Queued threshold update locally ($kF71ProviderUnavailableCode).'
          : 'Failover threshold updated to $nextThreshold ms.';
    });
  }

  void _promoteLink(String linkId) {
    setState(() {
      _links = _links.map((link) {
        final isTarget = link.id == linkId;
        if (isTarget) {
          _statusMessage = 'Active link switched to ${link.linkType} (${link.interfaceName}).';
        }
        return link.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _links.isEmpty ? F71ViewState.empty : F71ViewState.ready;
      _statusMessage = 'Multi-WAN link telemetry refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Multi-WAN Cellular+Wi-Fi Failover'),
        actions: [
          IconButton(
            key: const Key('f71_refresh_button'),
            tooltip: 'Refresh WAN links',
            onPressed: _viewState == F71ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F71ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f71_degraded_banner'),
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
      key: const Key('f71_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('WAN Failover Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f71_active_link_chip'),
              avatar: const Icon(Icons.network_wifi_outlined, size: 18),
              label: Text('Active: $_activeLinkLabel'),
            ),
            Chip(
              key: const Key('f71_threshold_chip'),
              avatar: const Icon(Icons.timer_outlined, size: 18),
              label: Text('Threshold: $_thresholdMs ms'),
            ),
            Chip(
              key: const Key('f71_failback_chip'),
              avatar: Icon(_autoFailback ? Icons.sync : Icons.sync_disabled, size: 18),
              label: Text(_autoFailback ? 'Auto-Failback On' : 'Auto-Failback Off'),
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
            Text('Failover Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f71_failback_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Failback'),
              subtitle: const Text('Return from cellular to Wi-Fi once latency stabilizes below threshold'),
              value: _autoFailback,
              onChanged: _toggleAutoFailback,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f71_threshold_button'),
              onPressed: _adjustThreshold,
              icon: const Icon(Icons.speed_outlined),
              label: const Text('Increase Threshold (+50 ms)'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f71_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F71ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f71_loading_indicator')),
          ),
        );
      case F71ViewState.error:
        return Card(
          key: const Key('f71_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load multi-WAN failover: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f71_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F71ViewState.empty:
        return const Card(
          key: Key('f71_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No WAN interfaces available for failover.')),
          ),
        );
      case F71ViewState.degraded:
      case F71ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('WAN Interfaces', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._links.map((link) {
              return Card(
                key: ValueKey('f71_link_${link.id}'),
                child: ListTile(
                  leading: Icon(link.active ? Icons.signal_cellular_alt : Icons.swap_calls_outlined),
                  title: Text('${link.linkType} (${link.interfaceName})'),
                  subtitle: Text('Latency: ${link.latencyMs} ms'),
                  trailing: OutlinedButton(
                    key: Key('f71_activate_${link.id}'),
                    onPressed: link.active ? null : () => _promoteLink(link.id),
                    child: Text(link.active ? 'Active' : 'Use Link'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
