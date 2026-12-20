// Part of #2 (R28-F25), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF25FeatureFlagsSlug = 'r16-feature-flags-controlled-rollout-sdk';
const String kF25FeatureFlagsEndpoint = '/api/v2/vipro_vpn/r16-feature-flags-controlled-rollout-sdk';
const String kF25ProviderUnavailableCode = 'OWN14_PROVIDER_UNAVAILABLE';

void registerF25FeatureFlagsFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF25FeatureFlagsSlug,
      title: 'Feature Flags & Controlled Rollout SDK',
      endpoint: kF25FeatureFlagsEndpoint,
      builder: (_) => const F25FeatureFlagsScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, success }

class F25FeatureFlagsScreen extends StatefulWidget {
  const F25FeatureFlagsScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F25FeatureFlagsScreen> createState() => _F25FeatureFlagsScreenState();
}

class _F25FeatureFlagsScreenState extends State<F25FeatureFlagsScreen> {
  late final ViproProdClient _client;
  final TextEditingController _flagKeyController = TextEditingController();
  final TextEditingController _searchController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _environment = 'staging';
  double _rolloutPercent = 25;
  bool _flagEnabled = true;
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _flags = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadFlags();
  }

  @override
  void dispose() {
    _flagKeyController.dispose();
    _searchController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF25ProviderUnavailableCode ||
        providerCode == kF25ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadFlags() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF25FeatureFlagsEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['flags'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Rollout SDK provider unavailable ($kF25ProviderUnavailableCode). Using safe local defaults.')
            : null;
        _flags = items;
        _viewState = items.isEmpty ? _ViewState.empty : _ViewState.success;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _errorMessage = error.toString();
        _viewState = _ViewState.error;
      });
    }
  }

  Future<void> _upsertFlag() async {
    final key = _flagKeyController.text.trim();
    if (key.isEmpty) {
      setState(() {
        _statusMessage = 'Enter a feature flag key before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final rollout = _rolloutPercent.round();
    final idempotencyKey = 'f25-flag-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF25FeatureFlagsEndpoint, {
        'key': key,
        'environment': _environment,
        'rollout_percent': rollout,
        'enabled': _flagEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final updated = <String, dynamic>{
        'key': key,
        'environment': _environment,
        'rollout_percent': rollout,
        'enabled': _flagEnabled,
        'status': response['status'] ?? (degraded ? 'pending_sync' : 'active'),
      };
      final nextFlags = _flags.where((f) => f['key']?.toString() != key).toList();
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Provider unavailable ($kF25ProviderUnavailableCode). Change staged for sync.')
            : _degradedMessage;
        _flags = [updated, ...nextFlags];
        _viewState = _ViewState.success;
        _flagKeyController.clear();
        _statusMessage = degraded
            ? 'Flag "$key" staged in degraded mode ($kF25ProviderUnavailableCode).'
            : 'Saved flag "$key" ($rollout% in $_environment).';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Failed to save flag: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredFlags {
    final query = _searchController.text.trim().toLowerCase();
    if (query.isEmpty) return _flags;
    return _flags.where((flag) {
      final key = flag['key']?.toString().toLowerCase() ?? '';
      final env = flag['environment']?.toString().toLowerCase() ?? '';
      return key.contains(query) || env.contains(query);
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Feature Flags & Rollout SDK'),
        actions: [
          IconButton(
            key: const Key('f25_refresh_button'),
            tooltip: 'Refresh feature flags',
            onPressed: _viewState == _ViewState.loading ? null : _loadFlags,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f25_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF25ProviderUnavailableCode',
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
                  Text('Update Rollout Policy', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f25_flag_key_input'),
                    controller: _flagKeyController,
                    decoration: const InputDecoration(
                      labelText: 'Flag Key',
                      hintText: 'vpn_quantum_tunnel',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f25_env_dropdown'),
                    value: _environment,
                    decoration: const InputDecoration(labelText: 'Environment', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'staging', child: Text('Staging')),
                      DropdownMenuItem(value: 'canary', child: Text('Canary')),
                      DropdownMenuItem(value: 'production', child: Text('Production')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _environment = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  Text('Rollout Percentage: ${_rolloutPercent.round()}%'),
                  Slider(
                    key: const Key('f25_rollout_slider'),
                    value: _rolloutPercent,
                    min: 0,
                    max: 100,
                    divisions: 20,
                    label: '${_rolloutPercent.round()}%',
                    onChanged: (value) => setState(() => _rolloutPercent = value),
                  ),
                  SwitchListTile(
                    key: const Key('f25_enabled_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Flag enabled'),
                    value: _flagEnabled,
                    onChanged: (value) => setState(() => _flagEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f25_save_button'),
                    onPressed: _isSubmitting ? null : _upsertFlag,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.flag),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save Rollout'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f25_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          TextField(
            key: const Key('f25_search_input'),
            controller: _searchController,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              prefixIcon: Icon(Icons.search),
              labelText: 'Filter flags by key or environment',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 12),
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
            child: CircularProgressIndicator(key: Key('f25_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f25_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load feature flags: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f25_retry_button'),
                  onPressed: _loadFlags,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f25_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No feature flags configured. Add a rollout policy above.')),
          ),
        );
      case _ViewState.success:
        final items = _filteredFlags;
        if (items.isEmpty) {
          return const Card(
            key: Key('f25_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No feature flags match your filter.')),
            ),
          );
        }
        return Column(
          children: items.map((flag) {
            final key = flag['key']?.toString() ?? 'unknown_flag';
            final env = flag['environment']?.toString() ?? 'staging';
            final rollout = flag['rollout_percent']?.toString() ?? '0';
            final enabled = flag['enabled'] == true;
            return Card(
              key: ValueKey('f25_flag_$key'),
              child: ListTile(
                leading: Icon(enabled ? Icons.toggle_on : Icons.toggle_off),
                title: Text(key),
                subtitle: Text('Environment: $env | Rollout: $rollout%'),
                trailing: Chip(label: Text(enabled ? 'enabled' : 'disabled')),
              ),
            );
          }).toList(),
        );
    }
  }
}
