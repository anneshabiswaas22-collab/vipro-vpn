// Part of #3 (R28-F76)
import 'package:flutter/material.dart';

const String kF76ShadowsocksTorRoute = '/vipro-prod/f76-shadowsocks-tor';
const String kF76ProviderUnavailableCode = 'CORE76_PROVIDER_UNAVAILABLE';

enum F76ViewState { loading, empty, error, degraded, ready }

class F76BridgeEndpointEntry {
  const F76BridgeEndpointEntry({
    required this.id,
    required this.bridgeLabel,
    required this.transport,
    required this.obfsMode,
    required this.active,
  });

  final String id;
  final String bridgeLabel;
  final String transport;
  final String obfsMode;
  final bool active;

  F76BridgeEndpointEntry copyWith({String? bridgeLabel, String? transport, String? obfsMode, bool? active}) {
    return F76BridgeEndpointEntry(
      id: id,
      bridgeLabel: bridgeLabel ?? this.bridgeLabel,
      transport: transport ?? this.transport,
      obfsMode: obfsMode ?? this.obfsMode,
      active: active ?? this.active,
    );
  }
}

class F76ShadowsocksTorScreen extends StatefulWidget {
  const F76ShadowsocksTorScreen({
    super.key,
    this.initialState = F76ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialTransport = 'shadowsocks-aead',
    this.initialObfsMode = 'obfs4',
    this.initialFallbackEnabled = true,
    this.errorMessage = 'Bridge fallback directory did not respond.',
    this.degradedMessage = 'Bridge provider offline ($kF76ProviderUnavailableCode). Showing cached fallback endpoints.',
    this.onRetry,
  });

  static const String routePath = kF76ShadowsocksTorRoute;

  static const List<String> transportOptions = ['shadowsocks-aead', 'tor-bridge'];

  static const List<String> obfsOptions = ['obfs4', 'snowflake', 'meek-azure'];

  static const List<F76BridgeEndpointEntry> defaultEntries = [
    F76BridgeEndpointEntry(
      id: 'br-01',
      bridgeLabel: 'hel-ss-bridge-01',
      transport: 'shadowsocks-aead',
      obfsMode: 'obfs4',
      active: true,
    ),
    F76BridgeEndpointEntry(
      id: 'br-02',
      bridgeLabel: 'ams-tor-bridge-02',
      transport: 'tor-bridge',
      obfsMode: 'snowflake',
      active: false,
    ),
    F76BridgeEndpointEntry(
      id: 'br-03',
      bridgeLabel: 'tyo-tor-bridge-05',
      transport: 'tor-bridge',
      obfsMode: 'meek-azure',
      active: false,
    ),
  ];

  final F76ViewState initialState;
  final List<F76BridgeEndpointEntry> initialEntries;
  final String initialTransport;
  final String initialObfsMode;
  final bool initialFallbackEnabled;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F76ShadowsocksTorScreen> createState() => _F76ShadowsocksTorScreenState();
}

class _F76ShadowsocksTorScreenState extends State<F76ShadowsocksTorScreen> {
  late F76ViewState _viewState;
  late List<F76BridgeEndpointEntry> _entries;
  late String _transport;
  late String _obfsMode;
  late bool _fallbackEnabled;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F76BridgeEndpointEntry>.from(widget.initialEntries);
    _transport = widget.initialTransport;
    _obfsMode = widget.initialObfsMode;
    _fallbackEnabled = widget.initialFallbackEnabled;
  }

  void _toggleFallback(bool enabled) {
    setState(() {
      _fallbackEnabled = enabled;
      _statusMessage = enabled
          ? 'Automatic Shadow-SOCKS & Tor bridge fallback enabled.'
          : 'Automatic bridge fallback disabled.';
    });
  }

  void _cycleObfsMode() {
    final currentIndex = F76ShadowsocksTorScreen.obfsOptions.indexOf(_obfsMode);
    final nextIndex = (currentIndex + 1) % F76ShadowsocksTorScreen.obfsOptions.length;
    final nextObfs = F76ShadowsocksTorScreen.obfsOptions[nextIndex];
    setState(() {
      _obfsMode = nextObfs;
      _statusMessage = _viewState == F76ViewState.degraded
          ? 'Queued obfs mode update locally ($kF76ProviderUnavailableCode).'
          : 'Pluggable obfs mode switched to $nextObfs.';
    });
  }

  void _cycleTransport() {
    final currentIndex = F76ShadowsocksTorScreen.transportOptions.indexOf(_transport);
    final nextIndex = (currentIndex + 1) % F76ShadowsocksTorScreen.transportOptions.length;
    final nextTransport = F76ShadowsocksTorScreen.transportOptions[nextIndex];
    setState(() {
      _transport = nextTransport;
      _statusMessage = 'Fallback transport set to $nextTransport.';
    });
  }

  void _activateBridge(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        final isSelected = entry.id == entryId;
        if (isSelected) {
          _statusMessage = 'Activated fallback bridge ${entry.bridgeLabel}.';
        }
        return entry.copyWith(active: isSelected);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F76ViewState.empty : F76ViewState.ready;
      _statusMessage = 'Bridge fallback endpoints refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Shadow-SOCKS & Tor Bridge Fallback'),
        actions: [
          IconButton(
            key: const Key('f76_refresh_button'),
            tooltip: 'Refresh fallback bridges',
            onPressed: _viewState == F76ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F76ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f76_degraded_banner'),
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
      key: const Key('f76_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Bridge Fallback Profile', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f76_transport_chip'),
              avatar: const Icon(Icons.alt_route_outlined, size: 18),
              label: Text('Transport: $_transport'),
            ),
            Chip(
              key: const Key('f76_obfs_chip'),
              avatar: const Icon(Icons.visibility_off_outlined, size: 18),
              label: Text('Obfs: $_obfsMode'),
            ),
            Chip(
              key: const Key('f76_fallback_chip'),
              avatar: Icon(_fallbackEnabled ? Icons.check_circle_outline : Icons.cancel_outlined, size: 18),
              label: Text(_fallbackEnabled ? 'Fallback On' : 'Fallback Off'),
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
            Text('Fallback Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f76_fallback_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Enable Automatic Bridge Fallback'),
              subtitle: const Text('Switch to Shadow-SOCKS or Tor bridges when direct DPI blocks occur'),
              value: _fallbackEnabled,
              onChanged: _toggleFallback,
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  key: const Key('f76_cycle_obfs_button'),
                  onPressed: _cycleObfsMode,
                  icon: const Icon(Icons.shuffle),
                  label: const Text('Cycle Obfs Mode'),
                ),
                OutlinedButton.icon(
                  key: const Key('f76_cycle_transport_button'),
                  onPressed: _cycleTransport,
                  icon: const Icon(Icons.swap_horiz),
                  label: const Text('Cycle Transport'),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f76_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F76ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f76_loading_indicator')),
          ),
        );
      case F76ViewState.error:
        return Card(
          key: const Key('f76_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load fallback bridges: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f76_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F76ViewState.empty:
        return const Card(
          key: Key('f76_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No fallback bridge endpoints configured.')),
          ),
        );
      case F76ViewState.degraded:
      case F76ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Bridge Endpoints', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f76_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.active ? Icons.router : Icons.router_outlined),
                  title: Text(entry.bridgeLabel),
                  subtitle: Text('Transport: ${entry.transport} | Obfs: ${entry.obfsMode}'),
                  trailing: OutlinedButton(
                    key: Key('f76_activate_${entry.id}'),
                    onPressed: entry.active ? null : () => _activateBridge(entry.id),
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
