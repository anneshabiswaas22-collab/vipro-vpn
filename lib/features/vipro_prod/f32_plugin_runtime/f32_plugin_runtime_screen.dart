// Part of #2 (R28-F32), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF32PluginRuntimeSlug = 'sandboxed-plugin-marketplace-hook-runtime';
const String kF32PluginRuntimeRoute = '/vipro-prod/f32-plugin-runtime';
const String kF32PluginRuntimeEndpoint = '/api/v2/vipro_vpn/sandboxed-plugin-marketplace-hook-runtime';
const String kF32ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF32PluginRuntimeFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF32PluginRuntimeSlug,
      title: 'Sandboxed Plugin & Marketplace Hook Runtime',
      endpoint: kF32PluginRuntimeEndpoint,
      builder: (_) => const F32PluginRuntimeScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F32PluginRuntimeScreen extends StatefulWidget {
  const F32PluginRuntimeScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F32PluginRuntimeScreen> createState() => _F32PluginRuntimeScreenState();
}

class _F32PluginRuntimeScreenState extends State<F32PluginRuntimeScreen> {
  late final ViproProdClient _client;
  final TextEditingController _pluginNameController = TextEditingController();
  final TextEditingController _entrypointController = TextEditingController();
  final TextEditingController _memoryLimitController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _strictSandboxEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _hookTrigger = 'on_connect';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _pluginHooks = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadHooks();
  }

  @override
  void dispose() {
    _pluginNameController.dispose();
    _entrypointController.dispose();
    _memoryLimitController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF32ProviderUnavailableCode ||
        providerCode == kF32ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadHooks() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF32PluginRuntimeEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['hooks'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Plugin sandbox runtime unavailable ($kF32ProviderUnavailableCode). Hook updates are buffered.')
            : null;
        _pluginHooks = items;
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

  Future<void> _registerHook() async {
    final pluginName = _pluginNameController.text.trim();
    final entrypoint = _entrypointController.text.trim();
    final memoryLimit = _memoryLimitController.text.trim();
    if (pluginName.isEmpty || entrypoint.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both plugin name and entrypoint package URL before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f32-plugin-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF32PluginRuntimeEndpoint, {
        'trigger': _hookTrigger,
        'plugin_name': pluginName,
        'entrypoint': entrypoint,
        'memory_limit_mb': memoryLimit.isEmpty ? '64' : memoryLimit,
        'strict_sandbox': _strictSandboxEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'plugin_name': pluginName,
        'trigger': _hookTrigger,
        'entrypoint': entrypoint,
        'status': response['status'] ?? (degraded ? 'queued' : 'active'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Runtime unavailable ($kF32ProviderUnavailableCode). Hook registration queued.')
            : _degradedMessage;
        _pluginHooks = [created, ..._pluginHooks];
        _viewState = _ViewState.ready;
        _pluginNameController.clear();
        _entrypointController.clear();
        _memoryLimitController.clear();
        _statusMessage = degraded
            ? 'Plugin hook queued in degraded mode ($kF32ProviderUnavailableCode).'
            : 'Registered $_hookTrigger hook for $pluginName.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Registration failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredHooks {
    if (_statusFilter == 'all') return _pluginHooks;
    return _pluginHooks.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Plugin & Hook Runtime'),
        actions: [
          IconButton(
            key: const Key('f32_refresh_button'),
            tooltip: 'Refresh plugin hooks',
            onPressed: _viewState == _ViewState.loading ? null : _loadHooks,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f32_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF32ProviderUnavailableCode',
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
                  Text('Register Sandboxed Marketplace Hook', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f32_trigger_dropdown'),
                    value: _hookTrigger,
                    decoration: const InputDecoration(labelText: 'Hook Trigger', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'on_connect', child: Text('On Connect')),
                      DropdownMenuItem(value: 'on_disconnect', child: Text('On Disconnect')),
                      DropdownMenuItem(value: 'on_policy_eval', child: Text('On Policy Evaluate')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _hookTrigger = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f32_plugin_name_input'),
                    controller: _pluginNameController,
                    decoration: const InputDecoration(
                      labelText: 'Plugin Name',
                      hintText: 'dns-threat-guard',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f32_entrypoint_input'),
                    controller: _entrypointController,
                    decoration: const InputDecoration(
                      labelText: 'Entrypoint URL / Package',
                      hintText: 'https://plugins.example.com/dns-guard.wasm',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f32_memory_limit_input'),
                    controller: _memoryLimitController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                      labelText: 'Memory Limit (MB, Optional)',
                      hintText: '64',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f32_sandbox_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Strict Wasm Sandbox Isolation'),
                    value: _strictSandboxEnabled,
                    onChanged: (value) => setState(() => _strictSandboxEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f32_save_button'),
                    onPressed: _isSubmitting ? null : _registerHook,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.extension_outlined),
                    label: Text(_isSubmitting ? 'Registering...' : 'Register Plugin Hook'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f32_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Installed Plugin Hooks', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f32_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'active', child: Text('Active')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'quarantined', child: Text('Quarantined')),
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
            child: CircularProgressIndicator(key: Key('f32_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f32_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load plugin hooks: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f32_retry_button'),
                  onPressed: _loadHooks,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f32_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No sandboxed plugin hooks registered yet. Add a marketplace hook above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredHooks;
        if (items.isEmpty) {
          return const Card(
            key: Key('f32_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No plugin hooks match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final name = entry['plugin_name']?.toString() ?? 'plugin.hook';
            final trigger = entry['trigger']?.toString() ?? 'on_connect';
            final status = entry['status']?.toString() ?? 'active';
            return Card(
              key: ValueKey('f32_hook_${entry['id'] ?? name}'),
              child: ListTile(
                leading: const Icon(Icons.extension),
                title: Text(name),
                subtitle: Text('Trigger: $trigger'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
