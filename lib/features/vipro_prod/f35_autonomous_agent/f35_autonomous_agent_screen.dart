// Part of #2 (R28-F35), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF35AutonomousAgentSlug = 'self-optimizing-autonomous-domain-agent-v2';
const String kF35AutonomousAgentRoute = '/vipro-prod/f35-autonomous-agent';
const String kF35AutonomousAgentEndpoint = '/api/v2/vipro_vpn/self-optimizing-autonomous-domain-agent-v2';
const String kF35ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF35AutonomousAgentFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF35AutonomousAgentSlug,
      title: 'Self-Optimizing Autonomous Domain Agent v2',
      endpoint: kF35AutonomousAgentEndpoint,
      builder: (_) => const F35AutonomousAgentScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F35AutonomousAgentScreen extends StatefulWidget {
  const F35AutonomousAgentScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F35AutonomousAgentScreen> createState() => _F35AutonomousAgentScreenState();
}

class _F35AutonomousAgentScreenState extends State<F35AutonomousAgentScreen> {
  late final ViproProdClient _client;
  final TextEditingController _policyNameController = TextEditingController();
  final TextEditingController _targetMetricController = TextEditingController();
  final TextEditingController _guardrailController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _autoRollbackEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _autonomyMode = 'supervised';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _policies = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadPolicies();
  }

  @override
  void dispose() {
    _policyNameController.dispose();
    _targetMetricController.dispose();
    _guardrailController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF35ProviderUnavailableCode ||
        providerCode == kF35ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadPolicies() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF35AutonomousAgentEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['policies'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Agent optimizer unavailable ($kF35ProviderUnavailableCode). Policy writes are buffered.')
            : null;
        _policies = items;
        _viewState = items.isEmpty ? _ViewState.empty : _ViewState.ready;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = error.toString();
        _viewState = _ViewState.error;
      });
    }
  }

  Future<void> _savePolicy() async {
    final policyName = _policyNameController.text.trim();
    final targetMetric = _targetMetricController.text.trim();
    final guardrail = _guardrailController.text.trim();
    if (policyName.isEmpty || targetMetric.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both agent policy name and target metric before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f35-agent-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF35AutonomousAgentEndpoint, {
        'autonomy_mode': _autonomyMode,
        'policy_name': policyName,
        'target_metric': targetMetric,
        'guardrail_threshold': guardrail.isEmpty ? '0.99' : guardrail,
        'auto_rollback': _autoRollbackEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'policy_name': policyName,
        'target_metric': targetMetric,
        'autonomy_mode': _autonomyMode,
        'status': response['status'] ?? (degraded ? 'queued' : 'active'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Optimizer unavailable ($kF35ProviderUnavailableCode). Policy queued.')
            : _degradedMessage;
        _policies = [created, ..._policies];
        _viewState = _ViewState.ready;
        _policyNameController.clear();
        _targetMetricController.clear();
        _guardrailController.clear();
        _statusMessage = degraded
            ? 'Agent policy queued in degraded mode ($kF35ProviderUnavailableCode).'
            : 'Saved $_autonomyMode policy $policyName.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Save failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredPolicies {
    if (_statusFilter == 'all') return _policies;
    return _policies.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Autonomous Domain Agent v2'),
        actions: [
          IconButton(
            key: const Key('f35_refresh_button'),
            tooltip: 'Refresh agent policies',
            onPressed: _viewState == _ViewState.loading ? null : _loadPolicies,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f35_degraded_banner'),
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
                    child: Text(
                      _degradedMessage ?? 'Degraded mode: $kF35ProviderUnavailableCode',
                      style: TextStyle(color: Colors.amber.shade900),
                    ),
                  ),
                ],
              ),
            ),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Autonomous Optimization Policy', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f35_mode_dropdown'),
                    value: _autonomyMode,
                    decoration: const InputDecoration(labelText: 'Autonomy Mode', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'supervised', child: Text('Supervised')),
                      DropdownMenuItem(value: 'canary', child: Text('Canary')),
                      DropdownMenuItem(value: 'autonomous', child: Text('Autonomous')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _autonomyMode = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f35_policy_name_input'),
                    controller: _policyNameController,
                    decoration: const InputDecoration(
                      labelText: 'Policy Name',
                      hintText: 'route-latency-optimizer',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f35_target_metric_input'),
                    controller: _targetMetricController,
                    decoration: const InputDecoration(
                      labelText: 'Target Metric',
                      hintText: 'p95_handshake_ms',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f35_guardrail_input'),
                    controller: _guardrailController,
                    decoration: const InputDecoration(
                      labelText: 'Guardrail Threshold (Optional)',
                      hintText: '0.99',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f35_rollback_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Auto-Rollback on Drift'),
                    value: _autoRollbackEnabled,
                    onChanged: (value) => setState(() => _autoRollbackEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f35_save_button'),
                    onPressed: _isSubmitting ? null : _savePolicy,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.auto_awesome_outlined),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save Agent Policy'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f35_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Active Optimization Policies', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f35_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'active', child: Text('Active')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'paused', child: Text('Paused')),
                ],
                onChanged: (value) {
                  if (value != null) setState(() => _statusFilter = value);
                },
              ),
            ],
          ),
          const SizedBox(height: 8),
          _buildContent(),
        ],
      ),
    );
  }

  Widget _buildContent() {
    switch (_viewState) {
      case _ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f35_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f35_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load agent policies: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f35_retry_button'),
                  onPressed: _loadPolicies,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f35_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No autonomous agent policies configured yet. Create a policy above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredPolicies;
        if (items.isEmpty) {
          return const Card(
            key: Key('f35_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No agent policies match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final name = entry['policy_name']?.toString() ?? 'agent.policy';
            final metric = entry['target_metric']?.toString() ?? 'latency';
            final status = entry['status']?.toString() ?? 'active';
            return Card(
              key: ValueKey('f35_policy_${entry['id'] ?? name}'),
              child: ListTile(
                leading: const Icon(Icons.psychology_outlined),
                title: Text(name),
                subtitle: Text('Metric: $metric'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
