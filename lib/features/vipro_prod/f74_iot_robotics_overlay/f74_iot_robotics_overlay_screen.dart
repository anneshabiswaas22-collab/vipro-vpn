// Part of #3 (R28-F74)
import 'package:flutter/material.dart';

const String kF74IotRoboticsOverlayRoute = '/vipro-prod/f74-iot-robotics-overlay';
const String kF74ProviderUnavailableCode = 'CORE74_PROVIDER_UNAVAILABLE';

enum F74ViewState { loading, empty, error, degraded, ready }

class F74FleetNodeEntry {
  const F74FleetNodeEntry({
    required this.id,
    required this.nodeLabel,
    required this.fleetClass,
    required this.heartbeatMs,
    required this.isolated,
  });

  final String id;
  final String nodeLabel;
  final String fleetClass;
  final int heartbeatMs;
  final bool isolated;

  F74FleetNodeEntry copyWith({String? nodeLabel, String? fleetClass, int? heartbeatMs, bool? isolated}) {
    return F74FleetNodeEntry(
      id: id,
      nodeLabel: nodeLabel ?? this.nodeLabel,
      fleetClass: fleetClass ?? this.fleetClass,
      heartbeatMs: heartbeatMs ?? this.heartbeatMs,
      isolated: isolated ?? this.isolated,
    );
  }
}

class F74IotRoboticsOverlayScreen extends StatefulWidget {
  const F74IotRoboticsOverlayScreen({
    super.key,
    this.initialState = F74ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialFleetClass = 'amr-edge',
    this.initialHeartbeatMs = 500,
    this.initialPeerLimit = 64,
    this.initialAutoIsolate = true,
    this.errorMessage = 'Edge robotics fleet telemetry did not respond.',
    this.degradedMessage = 'Fleet overlay provider offline ($kF74ProviderUnavailableCode). Showing cached node state.',
    this.onRetry,
  });

  static const String routePath = kF74IotRoboticsOverlayRoute;

  static const List<int> heartbeatOptionsMs = [250, 500, 1000];

  static const List<F74FleetNodeEntry> defaultEntries = [
    F74FleetNodeEntry(
      id: 'bot-01',
      nodeLabel: 'warehouse-amr-01',
      fleetClass: 'amr-edge',
      heartbeatMs: 480,
      isolated: false,
    ),
    F74FleetNodeEntry(
      id: 'bot-02',
      nodeLabel: 'lidar-drone-04',
      fleetClass: 'aerial-edge',
      heartbeatMs: 920,
      isolated: false,
    ),
    F74FleetNodeEntry(
      id: 'bot-03',
      nodeLabel: 'plc-gateway-09',
      fleetClass: 'iot-sensor',
      heartbeatMs: 1450,
      isolated: true,
    ),
  ];

  final F74ViewState initialState;
  final List<F74FleetNodeEntry> initialEntries;
  final String initialFleetClass;
  final int initialHeartbeatMs;
  final int initialPeerLimit;
  final bool initialAutoIsolate;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F74IotRoboticsOverlayScreen> createState() => _F74IotRoboticsOverlayScreenState();
}

class _F74IotRoboticsOverlayScreenState extends State<F74IotRoboticsOverlayScreen> {
  late F74ViewState _viewState;
  late List<F74FleetNodeEntry> _entries;
  late String _fleetClass;
  late int _heartbeatMs;
  late int _peerLimit;
  late bool _autoIsolate;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F74FleetNodeEntry>.from(widget.initialEntries);
    _fleetClass = widget.initialFleetClass;
    _heartbeatMs = widget.initialHeartbeatMs;
    _peerLimit = widget.initialPeerLimit;
    _autoIsolate = widget.initialAutoIsolate;
  }

  void _toggleAutoIsolate(bool enabled) {
    setState(() {
      _autoIsolate = enabled;
      _statusMessage = enabled
          ? 'Automatic isolation enabled for stale heartbeats.'
          : 'Automatic isolation disabled for fleet overlay.';
    });
  }

  void _raisePeerLimit() {
    final nextLimit = _peerLimit + 16;
    setState(() {
      _peerLimit = nextLimit;
      _statusMessage = _viewState == F74ViewState.degraded
          ? 'Queued peer limit update locally ($kF74ProviderUnavailableCode).'
          : 'Fleet overlay peer limit raised to $nextLimit.';
    });
  }

  void _cycleHeartbeatMs() {
    final currentIndex = F74IotRoboticsOverlayScreen.heartbeatOptionsMs.indexOf(_heartbeatMs);
    final nextIndex = (currentIndex + 1) % F74IotRoboticsOverlayScreen.heartbeatOptionsMs.length;
    final nextHeartbeat = F74IotRoboticsOverlayScreen.heartbeatOptionsMs[nextIndex];
    setState(() {
      _heartbeatMs = nextHeartbeat;
      _statusMessage = 'Heartbeat interval set to $nextHeartbeat ms.';
    });
  }

  void _isolateNode(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Isolated fleet node ${entry.nodeLabel}.';
        return entry.copyWith(isolated: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F74ViewState.empty : F74ViewState.ready;
      _statusMessage = 'IoT & robotics fleet overlay refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('IoT & Edge Robotics Fleet Overlay'),
        actions: [
          IconButton(
            key: const Key('f74_refresh_button'),
            tooltip: 'Refresh fleet overlay',
            onPressed: _viewState == F74ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F74ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f74_degraded_banner'),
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
      key: const Key('f74_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Fleet Overlay Profile', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f74_class_chip'),
              avatar: const Icon(Icons.precision_manufacturing_outlined, size: 18),
              label: Text('Class: $_fleetClass'),
            ),
            Chip(
              key: const Key('f74_heartbeat_chip'),
              avatar: const Icon(Icons.monitor_heart_outlined, size: 18),
              label: Text('Heartbeat: $_heartbeatMs ms'),
            ),
            Chip(
              key: const Key('f74_peer_limit_chip'),
              avatar: const Icon(Icons.hub_outlined, size: 18),
              label: Text('Peer Limit: $_peerLimit'),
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
            Text('Fleet Policy Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f74_auto_isolate_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Isolate Stale Peers'),
              subtitle: const Text('Quarantine nodes exceeding the configured heartbeat window'),
              value: _autoIsolate,
              onChanged: _toggleAutoIsolate,
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  key: const Key('f74_raise_peer_limit_button'),
                  onPressed: _raisePeerLimit,
                  icon: const Icon(Icons.group_add_outlined),
                  label: const Text('Raise Peer Limit (+16)'),
                ),
                OutlinedButton.icon(
                  key: const Key('f74_cycle_heartbeat_button'),
                  onPressed: _cycleHeartbeatMs,
                  icon: const Icon(Icons.timer_outlined),
                  label: const Text('Cycle Heartbeat ms'),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f74_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F74ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f74_loading_indicator')),
          ),
        );
      case F74ViewState.error:
        return Card(
          key: const Key('f74_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load fleet overlay: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f74_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F74ViewState.empty:
        return const Card(
          key: Key('f74_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No IoT or robotics fleet nodes connected.')),
          ),
        );
      case F74ViewState.degraded:
      case F74ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Fleet Nodes', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f74_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.isolated ? Icons.link_off_outlined : Icons.memory_outlined),
                  title: Text(entry.nodeLabel),
                  subtitle: Text(
                    'Class: ${entry.fleetClass} | '
                    'Heartbeat: ${entry.heartbeatMs} ms',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f74_isolate_${entry.id}'),
                    onPressed: entry.isolated ? null : () => _isolateNode(entry.id),
                    child: Text(entry.isolated ? 'Isolated' : 'Isolate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
