// Part of #2 (R28-F36), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF36MultiRegionSlug = 'active-active-multi-region-geo-replication';
const String kF36MultiRegionRoute = '/vipro-prod/f36-multi-region';
const String kF36MultiRegionEndpoint = '/api/v2/vipro_vpn/active-active-multi-region-geo-replication';
const String kF36ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF36MultiRegionFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF36MultiRegionSlug,
      title: 'Active-Active Multi-Region Geo-Replication',
      endpoint: kF36MultiRegionEndpoint,
      builder: (_) => const F36MultiRegionScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F36MultiRegionScreen extends StatefulWidget {
  const F36MultiRegionScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F36MultiRegionScreen> createState() => _F36MultiRegionScreenState();
}

class _F36MultiRegionScreenState extends State<F36MultiRegionScreen> {
  late final ViproProdClient _client;
  final TextEditingController _primaryRegionController = TextEditingController();
  final TextEditingController _peerRegionController = TextEditingController();
  final TextEditingController _maxLagController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _autoFailoverEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _conflictStrategy = 'crdt_lww';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _links = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadLinks();
  }

  @override
  void dispose() {
    _primaryRegionController.dispose();
    _peerRegionController.dispose();
    _maxLagController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF36ProviderUnavailableCode ||
        providerCode == kF36ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadLinks() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF36MultiRegionEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['replication_links'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Geo-replication mesh unavailable ($kF36ProviderUnavailableCode). Writes are buffered.')
            : null;
        _links = items;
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

  Future<void> _saveLink() async {
    final primaryRegion = _primaryRegionController.text.trim();
    final peerRegion = _peerRegionController.text.trim();
    final maxLag = _maxLagController.text.trim();
    if (primaryRegion.isEmpty || peerRegion.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both primary region and peer region before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f36-geo-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF36MultiRegionEndpoint, {
        'conflict_strategy': _conflictStrategy,
        'primary_region': primaryRegion,
        'peer_region': peerRegion,
        'max_lag_ms': maxLag.isEmpty ? '250' : maxLag,
        'auto_failover': _autoFailoverEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'primary_region': primaryRegion,
        'peer_region': peerRegion,
        'conflict_strategy': _conflictStrategy,
        'status': response['status'] ?? (degraded ? 'queued' : 'replicated'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Replication mesh unavailable ($kF36ProviderUnavailableCode). Link queued.')
            : _degradedMessage;
        _links = [created, ..._links];
        _viewState = _ViewState.ready;
        _primaryRegionController.clear();
        _peerRegionController.clear();
        _maxLagController.clear();
        _statusMessage = degraded
            ? 'Geo-replication link queued in degraded mode ($kF36ProviderUnavailableCode).'
            : 'Saved replication link $primaryRegion <-> $peerRegion.';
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

  List<Map<String, dynamic>> get _filteredLinks {
    if (_statusFilter == 'all') return _links;
    return _links.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Multi-Region Geo-Replication'),
        actions: [
          IconButton(
            key: const Key('f36_refresh_button'),
            tooltip: 'Refresh replication links',
            onPressed: _viewState == _ViewState.loading ? null : _loadLinks,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f36_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF36ProviderUnavailableCode',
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
                  Text('Active-Active Replication Mesh', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f36_conflict_strategy_dropdown'),
                    value: _conflictStrategy,
                    decoration: const InputDecoration(
                      labelText: 'Conflict Resolution Strategy',
                      border: OutlineInputBorder(),
                    ),
                    items: const [
                      DropdownMenuItem(value: 'crdt_lww', child: Text('CRDT Last-Write-Wins')),
                      DropdownMenuItem(value: 'vector_clock', child: Text('Vector Clock')),
                      DropdownMenuItem(value: 'primary_wins', child: Text('Primary Region Wins')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _conflictStrategy = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f36_primary_region_input'),
                    controller: _primaryRegionController,
                    decoration: const InputDecoration(
                      labelText: 'Primary Region',
                      hintText: 'eu-central-1',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f36_peer_region_input'),
                    controller: _peerRegionController,
                    decoration: const InputDecoration(
                      labelText: 'Peer Region',
                      hintText: 'ap-south-1',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f36_max_lag_input'),
                    controller: _maxLagController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                      labelText: 'Max Replication Lag (ms, Optional)',
                      hintText: '250',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f36_failover_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Automatic Geo-Failover'),
                    value: _autoFailoverEnabled,
                    onChanged: (value) => setState(() => _autoFailoverEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f36_save_button'),
                    onPressed: _isSubmitting ? null : _saveLink,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.sync_alt_outlined),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save Replication Link'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f36_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Replication Links', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f36_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'replicated', child: Text('Replicated')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'lagging', child: Text('Lagging')),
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
            child: CircularProgressIndicator(key: Key('f36_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f36_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load replication links: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f36_retry_button'),
                  onPressed: _loadLinks,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f36_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No multi-region replication links configured yet. Add a peer link above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredLinks;
        if (items.isEmpty) {
          return const Card(
            key: Key('f36_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No replication links match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final primary = entry['primary_region']?.toString() ?? 'eu-central-1';
            final peer = entry['peer_region']?.toString() ?? 'ap-south-1';
            final status = entry['status']?.toString() ?? 'replicated';
            return Card(
              key: ValueKey('f36_link_${entry['id'] ?? '$primary-$peer'}'),
              child: ListTile(
                leading: const Icon(Icons.hub_outlined),
                title: Text('$primary <-> $peer'),
                subtitle: Text('Strategy: ${entry['conflict_strategy'] ?? 'crdt_lww'}'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
