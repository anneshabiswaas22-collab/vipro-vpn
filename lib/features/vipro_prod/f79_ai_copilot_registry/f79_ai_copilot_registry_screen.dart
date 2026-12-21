// Part of #3 (R28-F79)
import 'package:flutter/material.dart';

const String kF79AiCopilotRegistryRoute = '/vipro-prod/f79-ai-copilot-registry';
const String kF79ProviderUnavailableCode = 'CORE79_PROVIDER_UNAVAILABLE';

enum F79ViewState { loading, empty, error, degraded, ready }

class F79ModelEntry {
  const F79ModelEntry({
    required this.id,
    required this.modelName,
    required this.licenseTier,
    required this.quantization,
    required this.contextWindow,
    required this.approved,
  });

  final String id;
  final String modelName;
  final String licenseTier;
  final String quantization;
  final String contextWindow;
  final bool approved;

  F79ModelEntry copyWith({
    String? modelName,
    String? licenseTier,
    String? quantization,
    String? contextWindow,
    bool? approved,
  }) {
    return F79ModelEntry(
      id: id,
      modelName: modelName ?? this.modelName,
      licenseTier: licenseTier ?? this.licenseTier,
      quantization: quantization ?? this.quantization,
      contextWindow: contextWindow ?? this.contextWindow,
      approved: approved ?? this.approved,
    );
  }
}

class F79AiCopilotRegistryScreen extends StatefulWidget {
  const F79AiCopilotRegistryScreen({
    super.key,
    this.initialState = F79ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialLicenseTier = 'Apache-2.0',
    this.initialQuantization = 'Q4_K_M',
    this.initialContextWindow = '128k',
    this.initialOpenWeightOnly = true,
    this.errorMessage = 'AI model registry service did not respond.',
    this.degradedMessage = 'Model registry offline ($kF79ProviderUnavailableCode). Showing cached open-weight catalog.',
    this.onRetry,
  });

  static const String routePath = kF79AiCopilotRegistryRoute;

  static const List<String> availableQuantizations = ['Q4_K_M', 'Q8_0', 'FP16'];

  static const List<F79ModelEntry> defaultEntries = [
    F79ModelEntry(
      id: 'model-01',
      modelName: 'vipro-policy-8b',
      licenseTier: 'Apache-2.0',
      quantization: 'Q4_K_M',
      contextWindow: '128k',
      approved: true,
    ),
    F79ModelEntry(
      id: 'model-02',
      modelName: 'netsec-reasoner-32b',
      licenseTier: 'MIT',
      quantization: 'Q8_0',
      contextWindow: '64k',
      approved: false,
    ),
    F79ModelEntry(
      id: 'model-03',
      modelName: 'audit-copilot-70b',
      licenseTier: 'Llama-Community',
      quantization: 'FP16',
      contextWindow: '128k',
      approved: false,
    ),
  ];

  final F79ViewState initialState;
  final List<F79ModelEntry> initialEntries;
  final String initialLicenseTier;
  final String initialQuantization;
  final String initialContextWindow;
  final bool initialOpenWeightOnly;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F79AiCopilotRegistryScreen> createState() => _F79AiCopilotRegistryScreenState();
}

class _F79AiCopilotRegistryScreenState extends State<F79AiCopilotRegistryScreen> {
  late F79ViewState _viewState;
  late List<F79ModelEntry> _entries;
  late String _activeLicenseTier;
  late String _activeQuantization;
  late String _activeContextWindow;
  late bool _openWeightOnly;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F79ModelEntry>.from(widget.initialEntries);
    _activeLicenseTier = widget.initialLicenseTier;
    _activeQuantization = widget.initialQuantization;
    _activeContextWindow = widget.initialContextWindow;
    _openWeightOnly = widget.initialOpenWeightOnly;
  }

  int get _approvedCount => _entries.where((entry) => entry.approved).length;

  void _toggleOpenWeightOnly(bool enabled) {
    setState(() {
      _openWeightOnly = enabled;
      _statusMessage = enabled
          ? 'Restricted registry to open-weight local models.'
          : 'Permitted external research weights for evaluation.';
    });
  }

  void _cycleQuantization() {
    final currentIndex = F79AiCopilotRegistryScreen.availableQuantizations.indexOf(_activeQuantization);
    final nextIndex = (currentIndex + 1) % F79AiCopilotRegistryScreen.availableQuantizations.length;
    final nextQuant = F79AiCopilotRegistryScreen.availableQuantizations[nextIndex];
    setState(() {
      _activeQuantization = nextQuant;
      _statusMessage = _viewState == F79ViewState.degraded
          ? 'Queued quantization filter locally ($kF79ProviderUnavailableCode).'
          : 'Target quantization set to $nextQuant.';
    });
  }

  void _approveModel(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Approved model ${entry.modelName}.';
        return entry.copyWith(approved: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F79ViewState.empty : F79ViewState.ready;
      _statusMessage = 'Open-weight model registry refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Open-Weight AI Model & Copilot Registry'),
        actions: [
          IconButton(
            key: const Key('f79_refresh_button'),
            tooltip: 'Refresh model registry',
            onPressed: _viewState == F79ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F79ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f79_degraded_banner'),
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
      key: const Key('f79_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Copilot Registry Profile', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f79_license_chip'),
              avatar: const Icon(Icons.gavel_outlined, size: 18),
              label: Text('License: $_activeLicenseTier'),
            ),
            Chip(
              key: const Key('f79_quant_chip'),
              avatar: const Icon(Icons.memory_outlined, size: 18),
              label: Text('Quant: $_activeQuantization'),
            ),
            Chip(
              key: const Key('f79_context_chip'),
              avatar: const Icon(Icons.view_stream_outlined, size: 18),
              label: Text('Context: $_activeContextWindow'),
            ),
            Chip(
              key: const Key('f79_weight_policy_chip'),
              avatar: Icon(_openWeightOnly ? Icons.lock_outline : Icons.lock_open_outlined, size: 18),
              label: Text(_openWeightOnly ? 'Open-Weight Only' : 'All Weights'),
            ),
            Chip(
              key: const Key('f79_approved_count_chip'),
              avatar: const Icon(Icons.verified_outlined, size: 18),
              label: Text('Approved: $_approvedCount/${_entries.length}'),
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
            Text('Registry Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f79_open_weight_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Require Open-Weight Models'),
              subtitle: const Text('Limit policy copilot deployments to auditable open weights'),
              value: _openWeightOnly,
              onChanged: _toggleOpenWeightOnly,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f79_cycle_quant_button'),
              onPressed: _cycleQuantization,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle Quantization'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f79_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F79ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f79_loading_indicator')),
          ),
        );
      case F79ViewState.error:
        return Card(
          key: const Key('f79_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load model registry: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f79_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F79ViewState.empty:
        return const Card(
          key: Key('f79_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No open-weight AI models registered.')),
          ),
        );
      case F79ViewState.degraded:
      case F79ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Registered Models', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f79_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.approved ? Icons.verified_outlined : Icons.auto_awesome_outlined),
                  title: Text('${entry.modelName} (${entry.licenseTier})'),
                  subtitle: Text('Quant: ${entry.quantization} • Context: ${entry.contextWindow}'),
                  trailing: OutlinedButton(
                    key: Key('f79_approve_${entry.id}'),
                    onPressed: entry.approved ? null : () => _approveModel(entry.id),
                    child: Text(entry.approved ? 'Approved' : 'Approve'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
