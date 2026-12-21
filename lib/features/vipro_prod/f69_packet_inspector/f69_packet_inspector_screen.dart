// Part of #3 (R28-F69)
import 'package:flutter/material.dart';

const String kF69PacketInspectorRoute = '/vipro-prod/f69-packet-inspector';
const String kF69ProviderUnavailableCode = 'CORE69_PROVIDER_UNAVAILABLE';

enum F69ViewState { loading, empty, error, degraded, ready }

class F69PacketFlow {
  const F69PacketFlow({
    required this.id,
    required this.flowLabel,
    required this.filterExpr,
    required this.sampleRatePct,
    required this.pinned,
  });

  final String id;
  final String flowLabel;
  final String filterExpr;
  final int sampleRatePct;
  final bool pinned;

  F69PacketFlow copyWith({String? flowLabel, String? filterExpr, int? sampleRatePct, bool? pinned}) {
    return F69PacketFlow(
      id: id,
      flowLabel: flowLabel ?? this.flowLabel,
      filterExpr: filterExpr ?? this.filterExpr,
      sampleRatePct: sampleRatePct ?? this.sampleRatePct,
      pinned: pinned ?? this.pinned,
    );
  }
}

class F69PacketInspectorScreen extends StatefulWidget {
  const F69PacketInspectorScreen({
    super.key,
    this.initialState = F69ViewState.ready,
    this.initialFlows = defaultFlows,
    this.initialCaptureEnabled = true,
    this.initialSampleRatePct = 25,
    this.initialRingBufferMb = 64,
    this.errorMessage = 'Packet flow capture engine did not respond.',
    this.degradedMessage = 'Inspector provider offline ($kF69ProviderUnavailableCode). Showing buffered flows.',
    this.onRetry,
  });

  static const String routePath = kF69PacketInspectorRoute;

  static const List<F69PacketFlow> defaultFlows = [
    F69PacketFlow(
      id: 'pkt-01',
      flowLabel: 'wg0 -> eu-west-1',
      filterExpr: 'udp port 51820',
      sampleRatePct: 25,
      pinned: false,
    ),
    F69PacketFlow(
      id: 'pkt-02',
      flowLabel: 'wg0 -> us-east-1',
      filterExpr: 'tcp port 443',
      sampleRatePct: 10,
      pinned: false,
    ),
    F69PacketFlow(id: 'pkt-03', flowLabel: 'dns-tunnel-guard', filterExpr: 'port 53', sampleRatePct: 50, pinned: true),
  ];

  final F69ViewState initialState;
  final List<F69PacketFlow> initialFlows;
  final bool initialCaptureEnabled;
  final int initialSampleRatePct;
  final int initialRingBufferMb;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F69PacketInspectorScreen> createState() => _F69PacketInspectorScreenState();
}

class _F69PacketInspectorScreenState extends State<F69PacketInspectorScreen> {
  late F69ViewState _viewState;
  late List<F69PacketFlow> _flows;
  late bool _captureEnabled;
  late int _sampleRatePct;
  late int _ringBufferMb;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _flows = List<F69PacketFlow>.from(widget.initialFlows);
    _captureEnabled = widget.initialCaptureEnabled;
    _sampleRatePct = widget.initialSampleRatePct;
    _ringBufferMb = widget.initialRingBufferMb;
  }

  void _toggleCapture(bool enabled) {
    setState(() {
      _captureEnabled = enabled;
      _statusMessage = enabled ? 'Live packet flow capture active.' : 'Live packet flow capture paused.';
    });
  }

  void _stepSampleRate() {
    final nextRate = _sampleRatePct < 100 ? _sampleRatePct + 25 : 25;
    setState(() {
      _sampleRatePct = nextRate;
      _statusMessage = _viewState == F69ViewState.degraded
          ? 'Queued sample rate update locally ($kF69ProviderUnavailableCode).'
          : 'Packet sample rate set to $nextRate%.';
    });
  }

  void _pinFlow(String flowId) {
    setState(() {
      _flows = _flows.map((flow) {
        if (flow.id != flowId) return flow;
        _statusMessage = 'Pinned route flow ${flow.flowLabel} in ring buffer.';
        return flow.copyWith(pinned: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _flows.isEmpty ? F69ViewState.empty : F69ViewState.ready;
      _statusMessage = 'Live packet flow inspector refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Live Packet Flow & Route Inspector'),
        actions: [
          IconButton(
            key: const Key('f69_refresh_button'),
            tooltip: 'Refresh packet flows',
            onPressed: _viewState == F69ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F69ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f69_degraded_banner'),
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
      key: const Key('f69_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Ring Buffer Capture Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f69_sample_chip'),
              avatar: const Icon(Icons.percent_outlined, size: 18),
              label: Text('Sample Rate: $_sampleRatePct%'),
            ),
            Chip(
              key: const Key('f69_buffer_chip'),
              avatar: const Icon(Icons.memory_outlined, size: 18),
              label: Text('Ring Buffer: $_ringBufferMb MB'),
            ),
            Chip(
              key: const Key('f69_capture_chip'),
              avatar: Icon(_captureEnabled ? Icons.graphic_eq : Icons.pause_circle_outline, size: 18),
              label: Text(_captureEnabled ? 'Capture On' : 'Capture Off'),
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
            Text('Inspector Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f69_capture_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Capture Filter Active'),
              subtitle: const Text('Inspect route metadata without storing packet payloads'),
              value: _captureEnabled,
              onChanged: _toggleCapture,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f69_sample_button'),
              onPressed: _stepSampleRate,
              icon: const Icon(Icons.tune_outlined),
              label: const Text('Cycle Sample Rate (+25%)'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f69_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F69ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f69_loading_indicator')),
          ),
        );
      case F69ViewState.error:
        return Card(
          key: const Key('f69_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load packet inspector: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f69_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F69ViewState.empty:
        return const Card(
          key: Key('f69_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No captured packet flows in ring buffer.')),
          ),
        );
      case F69ViewState.degraded:
      case F69ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Captured Flows', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._flows.map((flow) {
              return Card(
                key: ValueKey('f69_flow_${flow.id}'),
                child: ListTile(
                  leading: Icon(flow.pinned ? Icons.push_pin : Icons.alt_route_outlined),
                  title: Text('${flow.flowLabel} - ${flow.sampleRatePct}%'),
                  subtitle: Text('Filter: ${flow.filterExpr}'),
                  trailing: OutlinedButton(
                    key: Key('f69_pin_${flow.id}'),
                    onPressed: flow.pinned ? null : () => _pinFlow(flow.id),
                    child: Text(flow.pinned ? 'Pinned' : 'Pin'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
