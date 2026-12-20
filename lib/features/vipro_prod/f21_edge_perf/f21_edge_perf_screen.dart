// Part of #2 (R28-F21), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String f21EdgePerfFeatureId = 'R28-F21';
const String f21EdgePerfSlug = 'edge-caching-streaming-latency-optimization';
const String f21EdgePerfTitle = 'Edge Caching & Streaming Latency';
const String f21EdgePerfEndpoint = '/api/v2/vipro_vpn/edge-caching-streaming-latency-optimization';

/// Registers the R28-F21 edge performance feature in the Vipro production registry.
void registerF21EdgePerfFeature({ViproProdClient? client}) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: f21EdgePerfFeatureId,
      slug: f21EdgePerfSlug,
      title: f21EdgePerfTitle,
      endpoint: f21EdgePerfEndpoint,
      builder: (_) => F21EdgePerfScreen(client: client),
    ),
  );
}

enum _EdgeViewState { loading, empty, error, ready }

/// Edge caching and streaming latency optimization screen for R28-F21.
class F21EdgePerfScreen extends StatefulWidget {
  const F21EdgePerfScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F21EdgePerfScreen> createState() => _F21EdgePerfScreenState();
}

class _F21EdgePerfScreenState extends State<F21EdgePerfScreen> {
  late final ViproProdClient _client = widget.client ?? ViproProdClient.defaultLocal();

  _EdgeViewState _viewState = _EdgeViewState.loading;
  bool _isDegraded = false;
  bool _isSubmitting = false;
  bool _lowLatencyMode = true;
  String? _degradedReason;
  String? _errorMessage;
  String? _statusMessage;
  double _cacheHitRatio = 0;
  int _p50Ms = 0;
  int _p95Ms = 0;
  List<Map<String, dynamic>> _nodes = const [];

  @override
  void initState() {
    super.initState();
    _loadMetrics();
  }

  Future<void> _loadMetrics() async {
    setState(() {
      _viewState = _EdgeViewState.loading;
      _errorMessage = null;
      _statusMessage = null;
    });

    try {
      final response = await _client.getJson(f21EdgePerfEndpoint);
      final rawNodes = response['nodes'] ?? response['regions'];
      final parsedNodes = <Map<String, dynamic>>[];
      if (rawNodes is List) {
        for (final item in rawNodes) {
          if (item is Map) {
            parsedNodes.add(Map<String, dynamic>.from(item));
          }
        }
      }

      final degraded = response['degraded'] == true || response['status'] == 'degraded';
      final hitRatio = (response['cache_hit_ratio'] is num) ? (response['cache_hit_ratio'] as num).toDouble() : 0.0;
      final p50 = (response['p50_ms'] is num) ? (response['p50_ms'] as num).round() : 0;
      final p95 = (response['p95_ms'] is num) ? (response['p95_ms'] as num).round() : 0;
      final hasData = parsedNodes.isNotEmpty || hitRatio > 0 || p50 > 0 || p95 > 0;

      if (!mounted) return;
      setState(() {
        _isDegraded = degraded;
        _degradedReason = degraded
            ? (response['reason']?.toString() ?? 'Edge telemetry is delayed; showing last known snapshot.')
            : null;
        _lowLatencyMode = response['low_latency_mode'] != false;
        _cacheHitRatio = hitRatio;
        _p50Ms = p50;
        _p95Ms = p95;
        _nodes = parsedNodes;
        _viewState = hasData || degraded ? _EdgeViewState.ready : _EdgeViewState.empty;
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _errorMessage = err.toString();
        _viewState = _EdgeViewState.error;
      });
    }
  }

  Future<void> _submitAction(String action, {Map<String, dynamic>? extra}) async {
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });

    try {
      final body = <String, dynamic>{'action': action, if (extra != null) ...extra};
      final key = 'f21-$action-${DateTime.now().millisecondsSinceEpoch}';
      final result = await _client.postJson(f21EdgePerfEndpoint, body, idempotencyKey: key);

      if (!mounted) return;
      setState(() {
        _statusMessage = result['message']?.toString() ?? 'Edge optimization updated.';
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Edge action failed: $err';
      });
    } finally {
      if (mounted) {
        setState(() => _isSubmitting = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text(f21EdgePerfTitle),
        actions: [
          IconButton(
            key: const Key('f21_refresh_button'),
            tooltip: 'Refresh edge metrics',
            icon: const Icon(Icons.refresh),
            onPressed: _loadMetrics,
          ),
        ],
      ),
      body: _buildBody(context),
    );
  }

  Widget _buildBody(BuildContext context) {
    switch (_viewState) {
      case _EdgeViewState.loading:
        return const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(key: Key('f21_loading_indicator')),
              SizedBox(height: 12),
              Text('Loading edge cache telemetry...'),
            ],
          ),
        );
      case _EdgeViewState.error:
        return Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline, size: 48, color: Colors.redAccent),
                const SizedBox(height: 12),
                Text('Failed to load edge metrics.', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                Text(_errorMessage ?? 'Unknown error', textAlign: TextAlign.center),
                const SizedBox(height: 16),
                ElevatedButton.icon(
                  key: const Key('f21_retry_button'),
                  onPressed: _loadMetrics,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _EdgeViewState.empty:
        return const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.speed_outlined, size: 48, color: Colors.grey),
              SizedBox(height: 8),
              Text('No edge latency telemetry available yet.', key: Key('f21_empty_text')),
            ],
          ),
        );
      case _EdgeViewState.ready:
        final hitPercent = (_cacheHitRatio * 100).toStringAsFixed(1);
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_isDegraded) _buildDegradedBanner(),
            if (_statusMessage != null) _buildStatusBanner(_statusMessage!),
            Row(
              children: [
                Expanded(child: _buildMetricCard('Cache Hit', '$hitPercent%')),
                const SizedBox(width: 8),
                Expanded(child: _buildMetricCard('P50 Latency', '$_p50Ms ms')),
                const SizedBox(width: 8),
                Expanded(child: _buildMetricCard('P95 Latency', '$_p95Ms ms')),
              ],
            ),
            const SizedBox(height: 12),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    SwitchListTile(
                      key: const Key('f21_low_latency_switch'),
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Low-Latency Streaming Mode'),
                      subtitle: const Text('Prioritize nearest edge cache PoP for streaming traffic'),
                      value: _lowLatencyMode,
                      onChanged: _isSubmitting
                          ? null
                          : (val) {
                              setState(() => _lowLatencyMode = val);
                              _submitAction('set_profile', extra: {'low_latency_mode': val});
                            },
                    ),
                    const SizedBox(height: 8),
                    ElevatedButton.icon(
                      key: const Key('f21_purge_cache_button'),
                      onPressed: _isSubmitting ? null : () => _submitAction('purge_cache'),
                      icon: const Icon(Icons.cleaning_services_outlined),
                      label: const Text('Purge Edge Cache'),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 16),
            Text('Edge Regions', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            if (_nodes.isEmpty) const Text('No regional PoP metrics reported.') else ..._nodes.map(_buildNodeTile),
          ],
        );
    }
  }

  Widget _buildMetricCard(String label, String value) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          children: [
            Text(label, style: const TextStyle(fontSize: 12, color: Colors.grey)),
            const SizedBox(height: 4),
            Text(value, style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
          ],
        ),
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f21_degraded_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.amber.shade100,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.amber.shade700),
      ),
      child: Row(
        children: [
          Icon(Icons.warning_amber_rounded, color: Colors.amber.shade900),
          const SizedBox(width: 8),
          Expanded(
            child: Text(_degradedReason ?? 'Edge telemetry degraded.', style: TextStyle(color: Colors.amber.shade900)),
          ),
        ],
      ),
    );
  }

  Widget _buildStatusBanner(String message) {
    return Container(
      key: const Key('f21_status_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.blue.shade50,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.blue.shade300),
      ),
      child: Text(message),
    );
  }

  Widget _buildNodeTile(Map<String, dynamic> node) {
    final region = (node['region'] ?? 'unknown').toString();
    final latency = (node['latency_ms'] ?? '--').toString();
    final status = (node['status'] ?? 'ok').toString();
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: ListTile(
        leading: const Icon(Icons.dns_outlined),
        title: Text(region),
        subtitle: Text('Status: $status'),
        trailing: Text('$latency ms'),
      ),
    );
  }
}
