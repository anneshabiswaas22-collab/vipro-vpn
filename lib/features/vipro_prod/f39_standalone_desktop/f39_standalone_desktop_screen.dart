// Part of #2 (R28-F39), Refs #18
import 'package:flutter/material.dart';

const String kF39StandaloneDesktopRoute = '/vipro-prod/f39-standalone-desktop';
const String kF39ProviderUnavailableCode = 'COL22_PROVIDER_UNAVAILABLE';

enum F39ViewState { loading, empty, error, degraded, ready }

enum F39OsBridge { wintun, ne, nftables }

class F39SyncDelta {
  const F39SyncDelta({required this.id, required this.operation, required this.sizeBytes, required this.status});

  final String id;
  final String operation;
  final int sizeBytes;
  final String status;

  F39SyncDelta copyWith({String? status}) {
    return F39SyncDelta(id: id, operation: operation, sizeBytes: sizeBytes, status: status ?? this.status);
  }
}

class F39StandaloneDesktopScreen extends StatefulWidget {
  const F39StandaloneDesktopScreen({
    super.key,
    this.initialState = F39ViewState.ready,
    this.initialBridge = F39OsBridge.wintun,
    this.initialAirGapped = false,
    this.initialQueue = defaultQueue,
    this.errorMessage = 'Desktop daemon IPC channel disconnected.',
    this.degradedMessage = 'Delta sync coordinator unreachable ($kF39ProviderUnavailableCode). Operating offline.',
    this.onRetry,
  });

  static const String routePath = kF39StandaloneDesktopRoute;

  static const List<F39SyncDelta> defaultQueue = [
    F39SyncDelta(id: 'd-1', operation: 'policy.snapshot.delta', sizeBytes: 1420, status: 'pending'),
    F39SyncDelta(id: 'd-2', operation: 'peer.keys.rotate', sizeBytes: 512, status: 'pending'),
  ];

  final F39ViewState initialState;
  final F39OsBridge initialBridge;
  final bool initialAirGapped;
  final List<F39SyncDelta> initialQueue;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F39StandaloneDesktopScreen> createState() => _F39StandaloneDesktopScreenState();
}

class _F39StandaloneDesktopScreenState extends State<F39StandaloneDesktopScreen> {
  late F39ViewState _viewState;
  late F39OsBridge _selectedBridge;
  late bool _airGapped;
  late List<F39SyncDelta> _queue;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _selectedBridge = widget.initialBridge;
    _airGapped = widget.initialAirGapped;
    _queue = List<F39SyncDelta>.from(widget.initialQueue);
  }

  String _bridgeLabel(F39OsBridge bridge) {
    switch (bridge) {
      case F39OsBridge.wintun:
        return 'WinTun';
      case F39OsBridge.ne:
        return 'NE';
      case F39OsBridge.nftables:
        return 'nftables';
    }
  }

  void _flushQueue() {
    if (_airGapped) {
      setState(() {
        _statusMessage = 'Cannot flush delta queue while air-gapped mode is enabled.';
      });
      return;
    }
    setState(() {
      _queue = _queue.map((delta) => delta.copyWith(status: 'synced')).toList();
      _statusMessage = 'Delta sync queue flushed via ${_bridgeLabel(_selectedBridge)}.';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _queue.isEmpty ? F39ViewState.empty : F39ViewState.ready;
      _statusMessage = 'Desktop bridge status refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Standalone Desktop App'),
        actions: [
          IconButton(
            key: const Key('f39_refresh_button'),
            tooltip: 'Refresh desktop state',
            onPressed: _viewState == F39ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F39ViewState.degraded) _buildDegradedBanner(),
          _buildBridgeControls(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f39_degraded_banner'),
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

  Widget _buildBridgeControls(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('OS Tunnel Bridge', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            SegmentedButton<F39OsBridge>(
              key: const Key('f39_bridge_selector'),
              segments: const [
                ButtonSegment(value: F39OsBridge.wintun, label: Text('WinTun')),
                ButtonSegment(value: F39OsBridge.ne, label: Text('NE')),
                ButtonSegment(value: F39OsBridge.nftables, label: Text('nftables')),
              ],
              selected: {_selectedBridge},
              onSelectionChanged: (selection) {
                setState(() {
                  _selectedBridge = selection.first;
                  _statusMessage = 'Selected OS bridge: ${_bridgeLabel(_selectedBridge)}.';
                });
              },
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('f39_airgap_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Air-Gapped Mode'),
              subtitle: const Text('Keep all delta operations queued locally'),
              value: _airGapped,
              onChanged: (value) {
                setState(() {
                  _airGapped = value;
                  _statusMessage = value ? 'Air-gapped mode enabled.' : 'Air-gapped mode disabled.';
                });
              },
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f39_flush_button'),
              onPressed: _flushQueue,
              icon: const Icon(Icons.sync_outlined),
              label: const Text('Flush Delta Sync Queue'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f39_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F39ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f39_loading_indicator')),
          ),
        );
      case F39ViewState.error:
        return Card(
          key: const Key('f39_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load desktop queue: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f39_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F39ViewState.empty:
        return const Card(
          key: Key('f39_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('Offline delta sync queue is empty.')),
          ),
        );
      case F39ViewState.degraded:
      case F39ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Offline Delta Sync Queue', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._queue.map((delta) {
              return Card(
                key: ValueKey('f39_delta_${delta.id}'),
                child: ListTile(
                  leading: const Icon(Icons.queue_outlined),
                  title: Text(delta.operation),
                  subtitle: Text('Payload: ${delta.sizeBytes} bytes'),
                  trailing: Chip(label: Text(delta.status)),
                ),
              );
            }),
          ],
        );
    }
  }
}
