// Part of #3 (R28-F45)
import 'package:flutter/material.dart';

const String kF45DerpRelaysRoute = '/vipro-prod/f45-derp-relays';
const String kF45ProviderUnavailableCode = 'CORE45_PROVIDER_UNAVAILABLE';

enum F45ViewState { loading, empty, error, degraded, ready }

class F45DerpRelay {
  const F45DerpRelay({
    required this.id,
    required this.regionCode,
    required this.hostname,
    required this.protocol,
    required this.powDifficulty,
    required this.p95RttMs,
    required this.active,
    required this.loadPct,
  });

  final String id;
  final String regionCode;
  final String hostname;
  final String protocol;
  final int powDifficulty;
  final int p95RttMs;
  final bool active;
  final int loadPct;

  F45DerpRelay copyWith({int? powDifficulty, bool? active}) {
    return F45DerpRelay(
      id: id,
      regionCode: regionCode,
      hostname: hostname,
      protocol: protocol,
      powDifficulty: powDifficulty ?? this.powDifficulty,
      p95RttMs: p95RttMs,
      active: active ?? this.active,
      loadPct: loadPct,
    );
  }
}

class F45DerpRelaysScreen extends StatefulWidget {
  const F45DerpRelaysScreen({
    super.key,
    this.initialState = F45ViewState.ready,
    this.initialRelays = defaultRelays,
    this.errorMessage = 'Geo-Anycast DERP relay control plane timed out.',
    this.degradedMessage = 'DERP relay telemetry offline ($kF45ProviderUnavailableCode). Showing cached region map.',
    this.onRetry,
  });

  static const String routePath = kF45DerpRelaysRoute;

  static const List<F45DerpRelay> defaultRelays = [
    F45DerpRelay(
      id: 'derp-1',
      regionCode: 'eu-fra',
      hostname: 'derp1.fra.vipro.net',
      protocol: 'HTTP/3+QUIC',
      powDifficulty: 16,
      p95RttMs: 14,
      active: true,
      loadPct: 38,
    ),
    F45DerpRelay(
      id: 'derp-2',
      regionCode: 'ap-sgp',
      hostname: 'derp2.sgp.vipro.net',
      protocol: 'HTTP/3+QUIC',
      powDifficulty: 18,
      p95RttMs: 29,
      active: true,
      loadPct: 52,
    ),
    F45DerpRelay(
      id: 'derp-3',
      regionCode: 'us-iad',
      hostname: 'derp3.iad.vipro.net',
      protocol: 'TLS/TCP',
      powDifficulty: 14,
      p95RttMs: 41,
      active: false,
      loadPct: 0,
    ),
  ];

  final F45ViewState initialState;
  final List<F45DerpRelay> initialRelays;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F45DerpRelaysScreen> createState() => _F45DerpRelaysScreenState();
}

class _F45DerpRelaysScreenState extends State<F45DerpRelaysScreen> {
  late F45ViewState _viewState;
  late List<F45DerpRelay> _relays;
  int _selectedPow = 16;
  String _protocolFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _relays = List<F45DerpRelay>.from(widget.initialRelays);
  }

  List<F45DerpRelay> get _filteredRelays {
    if (_protocolFilter == 'all') return _relays;
    return _relays.where((r) => r.protocol == _protocolFilter).toList();
  }

  int get _bestP95Rtt {
    if (_relays.isEmpty) return 0;
    final activeRelays = _relays.where((r) => r.active).toList();
    final source = activeRelays.isNotEmpty ? activeRelays : _relays;
    return source.map((r) => r.p95RttMs).reduce((a, b) => a < b ? a : b);
  }

  void _applyPowDifficulty() {
    setState(() {
      _relays = _relays.map((relay) => relay.copyWith(powDifficulty: _selectedPow)).toList();
      _statusMessage = _viewState == F45ViewState.degraded
          ? 'PoW difficulty $_selectedPow queued locally ($kF45ProviderUnavailableCode).'
          : 'Applied PoW difficulty $_selectedPow bits to all DERP regions.';
    });
  }

  void _toggleRelay(String relayId) {
    setState(() {
      _relays = _relays.map((relay) {
        if (relay.id != relayId) return relay;
        final next = !relay.active;
        _statusMessage = next ? '${relay.regionCode} relay activated.' : '${relay.regionCode} relay drained.';
        return relay.copyWith(active: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _relays.isEmpty ? F45ViewState.empty : F45ViewState.ready;
      _statusMessage = 'DERP relay map refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Geo-Anycast DERP Relays'),
        actions: [
          IconButton(
            key: const Key('f45_refresh_button'),
            tooltip: 'Refresh DERP relays',
            onPressed: _viewState == F45ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F45ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildPowCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f45_degraded_banner'),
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
    final activeCount = _relays.where((r) => r.active).length;
    final quicCount = _relays.where((r) => r.protocol == 'HTTP/3+QUIC').length;
    return Card(
      key: const Key('f45_relay_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Anycast Relay Mesh', style: theme.textTheme.titleMedium),
            Chip(avatar: const Icon(Icons.public, size: 18), label: Text('$activeCount/${_relays.length} Active')),
            Chip(avatar: const Icon(Icons.bolt_outlined, size: 18), label: Text('$quicCount HTTP/3+QUIC')),
            Chip(avatar: const Icon(Icons.speed_outlined, size: 18), label: Text('Best p95: ${_bestP95Rtt}ms')),
          ],
        ),
      ),
    );
  }

  Widget _buildPowCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Admission PoW Difficulty', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: DropdownButton<int>(
                    key: const Key('f45_pow_dropdown'),
                    value: _selectedPow,
                    isExpanded: true,
                    items: const [
                      DropdownMenuItem(value: 14, child: Text('14 bits (Low)')),
                      DropdownMenuItem(value: 16, child: Text('16 bits (Standard)')),
                      DropdownMenuItem(value: 18, child: Text('18 bits (Hardened)')),
                      DropdownMenuItem(value: 20, child: Text('20 bits (DDoS Guard)')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _selectedPow = value);
                    },
                  ),
                ),
                const SizedBox(width: 12),
                FilledButton.icon(
                  key: const Key('f45_apply_pow_button'),
                  onPressed: _applyPowDifficulty,
                  icon: const Icon(Icons.shield_outlined),
                  label: const Text('Apply PoW'),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f45_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F45ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f45_loading_indicator')),
          ),
        );
      case F45ViewState.error:
        return Card(
          key: const Key('f45_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load DERP relays: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f45_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F45ViewState.empty:
        return const Card(
          key: Key('f45_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No self-hosted DERP relay regions configured yet.')),
          ),
        );
      case F45ViewState.degraded:
      case F45ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Relay Regions', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f45_protocol_filter'),
                  value: _protocolFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'HTTP/3+QUIC', child: Text('HTTP/3+QUIC')),
                    DropdownMenuItem(value: 'TLS/TCP', child: Text('TLS/TCP')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _protocolFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredRelays.map((relay) {
              return Card(
                key: ValueKey('f45_relay_${relay.id}'),
                child: ListTile(
                  leading: Icon(relay.active ? Icons.router_outlined : Icons.portable_wifi_off),
                  title: Text('${relay.regionCode} (${relay.hostname})'),
                  subtitle: Text(
                    '${relay.protocol} | PoW: ${relay.powDifficulty}b'
                    ' | p95: ${relay.p95RttMs}ms | Load: ${relay.loadPct}%',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f45_toggle_${relay.id}'),
                    onPressed: () => _toggleRelay(relay.id),
                    child: Text(relay.active ? 'Drain' : 'Activate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
