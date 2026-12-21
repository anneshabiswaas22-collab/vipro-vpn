// Part of #3 (R28-F56)
import 'package:flutter/material.dart';

const String kF56OtlpTelemetryRoute = '/vipro-prod/f56-otlp-telemetry';
const String kF56ProviderUnavailableCode = 'CORE56_PROVIDER_UNAVAILABLE';

enum F56ViewState { loading, empty, error, degraded, ready }

class F56TelemetryExporter {
  const F56TelemetryExporter({
    required this.id,
    required this.endpoint,
    required this.protocol,
    required this.samplingPercent,
    required this.active,
  });

  final String id;
  final String endpoint;
  final String protocol;
  final int samplingPercent;
  final bool active;

  F56TelemetryExporter copyWith({int? samplingPercent, bool? active}) {
    return F56TelemetryExporter(
      id: id,
      endpoint: endpoint,
      protocol: protocol,
      samplingPercent: samplingPercent ?? this.samplingPercent,
      active: active ?? this.active,
    );
  }
}

class F56OtlpTelemetryScreen extends StatefulWidget {
  const F56OtlpTelemetryScreen({
    super.key,
    this.initialState = F56ViewState.ready,
    this.initialExporters = defaultExporters,
    this.initialSamplingPercent = 10,
    this.initialZeroPii = true,
    this.errorMessage = 'OTLP collector health check failed.',
    this.degradedMessage = 'Telemetry exporter offline ($kF56ProviderUnavailableCode). Buffering flow metrics locally.',
    this.onRetry,
  });

  static const String routePath = kF56OtlpTelemetryRoute;

  static const List<F56TelemetryExporter> defaultExporters = [
    F56TelemetryExporter(
      id: 'exp-1',
      endpoint: 'https://otlp.mesh.vipro.internal:4317',
      protocol: 'gRPC',
      samplingPercent: 10,
      active: true,
    ),
    F56TelemetryExporter(
      id: 'exp-2',
      endpoint: 'https://otlp-http.mesh.vipro.internal:4318/v1/traces',
      protocol: 'HTTP/protobuf',
      samplingPercent: 5,
      active: false,
    ),
  ];

  final F56ViewState initialState;
  final List<F56TelemetryExporter> initialExporters;
  final int initialSamplingPercent;
  final bool initialZeroPii;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F56OtlpTelemetryScreen> createState() => _F56OtlpTelemetryScreenState();
}

class _F56OtlpTelemetryScreenState extends State<F56OtlpTelemetryScreen> {
  late F56ViewState _viewState;
  late List<F56TelemetryExporter> _exporters;
  late int _samplingPercent;
  late bool _zeroPii;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _exporters = List<F56TelemetryExporter>.from(widget.initialExporters);
    _samplingPercent = widget.initialSamplingPercent;
    _zeroPii = widget.initialZeroPii;
  }

  void _toggleZeroPii(bool enabled) {
    setState(() {
      _zeroPii = enabled;
      _statusMessage = enabled
          ? 'Zero-PII redaction enabled.'
          : 'Zero-PII redaction disabled (review compliance policy).';
    });
  }

  void _updateSampling(int? value) {
    if (value == null) return;
    setState(() {
      _samplingPercent = value;
      _exporters = _exporters.map((exp) {
        if (!exp.active) return exp;
        return exp.copyWith(samplingPercent: value);
      }).toList();
      _statusMessage = _viewState == F56ViewState.degraded
          ? 'Sampling set to $value% locally ($kF56ProviderUnavailableCode).'
          : 'Mesh flow sampling rate updated to $value%.';
    });
  }

  void _activateExporter(String exporterId) {
    setState(() {
      _exporters = _exporters.map((exp) {
        final isTarget = exp.id == exporterId;
        if (isTarget) {
          _samplingPercent = exp.samplingPercent;
          _statusMessage = 'Active OTLP endpoint switched to ${exp.endpoint}.';
        }
        return exp.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _exporters.isEmpty ? F56ViewState.empty : F56ViewState.ready;
      _statusMessage = 'OTLP telemetry exporters refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('OTLP Mesh Flow Telemetry'),
        actions: [
          IconButton(
            key: const Key('f56_refresh_button'),
            tooltip: 'Refresh exporters',
            onPressed: _viewState == F56ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F56ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f56_degraded_banner'),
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
      key: const Key('f56_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('OTLP Export Summary', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f56_sampling_chip'),
              avatar: const Icon(Icons.analytics_outlined, size: 18),
              label: Text('Sampling: $_samplingPercent%'),
            ),
            Chip(
              key: const Key('f56_zero_pii_chip'),
              avatar: Icon(_zeroPii ? Icons.privacy_tip_outlined : Icons.warning_outlined, size: 18),
              label: Text(_zeroPii ? 'Zero-PII On' : 'Zero-PII Off'),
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
            Text('Telemetry Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f56_zero_pii_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Zero-PII Mode'),
              subtitle: const Text('Strip client IPs and user identifiers before export'),
              value: _zeroPii,
              onChanged: _toggleZeroPii,
            ),
            Row(
              children: [
                const Text('Sampling Rate: '),
                const SizedBox(width: 8),
                DropdownButton<int>(
                  key: const Key('f56_sampling_dropdown'),
                  value: _samplingPercent,
                  items: const [
                    DropdownMenuItem(value: 1, child: Text('1%')),
                    DropdownMenuItem(value: 5, child: Text('5%')),
                    DropdownMenuItem(value: 10, child: Text('10%')),
                    DropdownMenuItem(value: 25, child: Text('25%')),
                    DropdownMenuItem(value: 100, child: Text('100%')),
                  ],
                  onChanged: _updateSampling,
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f56_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F56ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f56_loading_indicator')),
          ),
        );
      case F56ViewState.error:
        return Card(
          key: const Key('f56_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load OTLP exporters: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f56_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F56ViewState.empty:
        return const Card(
          key: Key('f56_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No OTLP telemetry endpoints configured.')),
          ),
        );
      case F56ViewState.degraded:
      case F56ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('OTLP Endpoints', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._exporters.map((exp) {
              return Card(
                key: ValueKey('f56_exporter_${exp.id}'),
                child: ListTile(
                  leading: Icon(exp.active ? Icons.hub : Icons.hub_outlined),
                  title: Text(exp.endpoint),
                  subtitle: Text('Protocol: ${exp.protocol} | Sampling: ${exp.samplingPercent}%'),
                  trailing: OutlinedButton(
                    key: Key('f56_activate_${exp.id}'),
                    onPressed: exp.active ? null : () => _activateExporter(exp.id),
                    child: Text(exp.active ? 'Active' : 'Use'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
