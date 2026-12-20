// Part of #2 (R28-F28), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF28LightRagSlug = 'r42-lightrag-multi-hop-context-enrichment';
const String kF28LightRagRoute = '/vipro-prod/f28-lightrag-graph';
const String kF28LightRagEndpoint = '/api/v2/vipro_vpn/r42-lightrag-multi-hop-context-enrichment';
const String kF28ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF28LightRagGraphFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF28LightRagSlug,
      title: 'R42 LightRAG Multi-Hop Context Enrichment',
      endpoint: kF28LightRagEndpoint,
      builder: (_) => const F28LightRagGraphScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F28LightRagGraphScreen extends StatefulWidget {
  const F28LightRagGraphScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F28LightRagGraphScreen> createState() => _F28LightRagGraphScreenState();
}

class _F28LightRagGraphScreenState extends State<F28LightRagGraphScreen> {
  late final ViproProdClient _client;
  final TextEditingController _queryController = TextEditingController();
  final TextEditingController _seedEntityController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _retrievalMode = 'hybrid';
  int _maxHops = 2;
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _subgraphs = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadSubgraphs();
  }

  @override
  void dispose() {
    _queryController.dispose();
    _seedEntityController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF28ProviderUnavailableCode ||
        providerCode == kF28ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadSubgraphs() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF28LightRagEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['subgraphs'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'LightRAG graph store unavailable ($kF28ProviderUnavailableCode). Using cached context.')
            : null;
        _subgraphs = items;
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

  Future<void> _runEnrichment() async {
    final query = _queryController.text.trim();
    final seedEntity = _seedEntityController.text.trim();
    if (query.isEmpty) {
      setState(() {
        _statusMessage = 'Enter a context query before running multi-hop enrichment.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f28-lightrag-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF28LightRagEndpoint, {
        'query': query,
        'seed_entity': seedEntity,
        'mode': _retrievalMode,
        'max_hops': _maxHops,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'query': query,
        'seed_entity': seedEntity.isEmpty ? 'auto' : seedEntity,
        'mode': _retrievalMode,
        'hops': response['hops'] ?? _maxHops,
        'status': response['status'] ?? (degraded ? 'cached' : 'enriched'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Graph index unavailable ($kF28ProviderUnavailableCode). Returned cached hop summary.')
            : _degradedMessage;
        _subgraphs = [created, ..._subgraphs];
        _viewState = _ViewState.ready;
        _queryController.clear();
        _seedEntityController.clear();
        _statusMessage = degraded
            ? 'Enrichment served in degraded mode ($kF28ProviderUnavailableCode).'
            : 'Enriched "$query" via $_retrievalMode ($_maxHops hops).';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Enrichment failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredSubgraphs {
    if (_statusFilter == 'all') return _subgraphs;
    return _subgraphs.where((item) {
      final status = item['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('LightRAG Multi-Hop Graph'),
        actions: [
          IconButton(
            key: const Key('f28_refresh_button'),
            tooltip: 'Refresh subgraphs',
            onPressed: _viewState == _ViewState.loading ? null : _loadSubgraphs,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f28_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF28ProviderUnavailableCode',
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
                  Text('Run Multi-Hop Context Query', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f28_mode_dropdown'),
                    value: _retrievalMode,
                    decoration: const InputDecoration(labelText: 'Retrieval Mode', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'hybrid', child: Text('Hybrid (Local + Global)')),
                      DropdownMenuItem(value: 'local', child: Text('Local Entity Neighborhood')),
                      DropdownMenuItem(value: 'global', child: Text('Global Relation Summary')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _retrievalMode = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<int>(
                    key: const Key('f28_hops_dropdown'),
                    value: _maxHops,
                    decoration: const InputDecoration(labelText: 'Max Hop Depth', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 1, child: Text('1 Hop')),
                      DropdownMenuItem(value: 2, child: Text('2 Hops')),
                      DropdownMenuItem(value: 3, child: Text('3 Hops')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _maxHops = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f28_query_input'),
                    controller: _queryController,
                    decoration: const InputDecoration(
                      labelText: 'Context Query',
                      hintText: 'Trace policy dependencies for egress region',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f28_seed_entity_input'),
                    controller: _seedEntityController,
                    decoration: const InputDecoration(
                      labelText: 'Seed Entity (Optional)',
                      hintText: 'gateway-eu-west',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  FilledButton.icon(
                    key: const Key('f28_enrich_button'),
                    onPressed: _isSubmitting ? null : _runEnrichment,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.hub_outlined),
                    label: Text(_isSubmitting ? 'Enriching...' : 'Run Multi-Hop Enrichment'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f28_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Enriched Context Subgraphs', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f28_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'enriched', child: Text('Enriched')),
                  DropdownMenuItem(value: 'cached', child: Text('Cached')),
                  DropdownMenuItem(value: 'stale', child: Text('Stale')),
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
            child: CircularProgressIndicator(key: Key('f28_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f28_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load LightRAG subgraphs: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f28_retry_button'),
                  onPressed: _loadSubgraphs,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f28_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No enriched subgraphs yet. Submit a multi-hop query above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredSubgraphs;
        if (items.isEmpty) {
          return const Card(
            key: Key('f28_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No subgraphs match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((item) {
            final query = item['query']?.toString() ?? '(Untitled query)';
            final seed = item['seed_entity']?.toString() ?? 'auto';
            final mode = item['mode']?.toString() ?? 'hybrid';
            final hops = item['hops']?.toString() ?? '2';
            final status = item['status']?.toString() ?? 'enriched';
            return Card(
              key: ValueKey('f28_graph_${item['id'] ?? query}'),
              child: ListTile(
                leading: const Icon(Icons.account_tree_outlined),
                title: Text(query),
                subtitle: Text('Seed: $seed | Mode: $mode | Hops: $hops'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
