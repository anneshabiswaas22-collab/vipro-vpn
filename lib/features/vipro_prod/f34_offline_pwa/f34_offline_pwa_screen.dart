// Part of #2 (R28-F34), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF34OfflinePwaSlug = 'offline-first-responsive-pwa-push-alerts';
const String kF34OfflinePwaRoute = '/vipro-prod/f34-offline-pwa';
const String kF34OfflinePwaEndpoint = '/api/v2/vipro_vpn/offline-first-responsive-pwa-push-alerts';
const String kF34ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF34OfflinePwaFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF34OfflinePwaSlug,
      title: 'Offline-First Responsive PWA & Push Alerts',
      endpoint: kF34OfflinePwaEndpoint,
      builder: (_) => const F34OfflinePwaScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F34OfflinePwaScreen extends StatefulWidget {
  const F34OfflinePwaScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F34OfflinePwaScreen> createState() => _F34OfflinePwaScreenState();
}

class _F34OfflinePwaScreenState extends State<F34OfflinePwaScreen> {
  late final ViproProdClient _client;
  final TextEditingController _alertChannelController = TextEditingController();
  final TextEditingController _pushEndpointController = TextEditingController();
  final TextEditingController _syncIntervalController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _backgroundSyncEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _cacheStrategy = 'stale_while_revalidate';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _subscriptions = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadSubscriptions();
  }

  @override
  void dispose() {
    _alertChannelController.dispose();
    _pushEndpointController.dispose();
    _syncIntervalController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF34ProviderUnavailableCode ||
        providerCode == kF34ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadSubscriptions() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF34OfflinePwaEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['subscriptions'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Push relay unavailable ($kF34ProviderUnavailableCode). Alerts are queued offline.')
            : null;
        _subscriptions = items;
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

  Future<void> _saveSubscription() async {
    final alertChannel = _alertChannelController.text.trim();
    final pushEndpoint = _pushEndpointController.text.trim();
    final syncInterval = _syncIntervalController.text.trim();
    if (alertChannel.isEmpty || pushEndpoint.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both alert channel and push endpoint URL before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f34-pwa-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF34OfflinePwaEndpoint, {
        'cache_strategy': _cacheStrategy,
        'alert_channel': alertChannel,
        'push_endpoint': pushEndpoint,
        'sync_interval_sec': syncInterval.isEmpty ? '300' : syncInterval,
        'background_sync': _backgroundSyncEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'alert_channel': alertChannel,
        'cache_strategy': _cacheStrategy,
        'push_endpoint': pushEndpoint,
        'status': response['status'] ?? (degraded ? 'queued' : 'synced'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Push relay unavailable ($kF34ProviderUnavailableCode). Subscription queued.')
            : _degradedMessage;
        _subscriptions = [created, ..._subscriptions];
        _viewState = _ViewState.ready;
        _alertChannelController.clear();
        _pushEndpointController.clear();
        _syncIntervalController.clear();
        _statusMessage = degraded
            ? 'PWA alert queued in degraded mode ($kF34ProviderUnavailableCode).'
            : 'Saved PWA push channel $alertChannel.';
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

  List<Map<String, dynamic>> get _filteredSubscriptions {
    if (_statusFilter == 'all') return _subscriptions;
    return _subscriptions.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Offline PWA & Push Alerts'),
        actions: [
          IconButton(
            key: const Key('f34_refresh_button'),
            tooltip: 'Refresh push subscriptions',
            onPressed: _viewState == _ViewState.loading ? null : _loadSubscriptions,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f34_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF34ProviderUnavailableCode',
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
                  Text('Offline Cache & Web Push Subscription', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f34_cache_strategy_dropdown'),
                    value: _cacheStrategy,
                    decoration: const InputDecoration(labelText: 'Cache Strategy', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'stale_while_revalidate', child: Text('Stale While Revalidate')),
                      DropdownMenuItem(value: 'cache_first', child: Text('Cache First')),
                      DropdownMenuItem(value: 'network_first', child: Text('Network First')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _cacheStrategy = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f34_alert_channel_input'),
                    controller: _alertChannelController,
                    decoration: const InputDecoration(
                      labelText: 'Alert Channel',
                      hintText: 'vpn-outage-alerts',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f34_push_endpoint_input'),
                    controller: _pushEndpointController,
                    decoration: const InputDecoration(
                      labelText: 'Push Endpoint URL',
                      hintText: 'https://push.example.com/v1/subscribe',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f34_sync_interval_input'),
                    controller: _syncIntervalController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                      labelText: 'Sync Interval (sec, Optional)',
                      hintText: '300',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f34_background_sync_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Enable Background Service Worker Sync'),
                    value: _backgroundSyncEnabled,
                    onChanged: (value) => setState(() => _backgroundSyncEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f34_save_button'),
                    onPressed: _isSubmitting ? null : _saveSubscription,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.notifications_active_outlined),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save PWA Push Config'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f34_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Push Subscriptions', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f34_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'synced', child: Text('Synced')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'offline', child: Text('Offline')),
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
            child: CircularProgressIndicator(key: Key('f34_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f34_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load push subscriptions: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f34_retry_button'),
                  onPressed: _loadSubscriptions,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f34_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No offline PWA push alert channels configured yet. Add one above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredSubscriptions;
        if (items.isEmpty) {
          return const Card(
            key: Key('f34_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No push subscriptions match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final channel = entry['alert_channel']?.toString() ?? 'pwa.alert';
            final strategy = entry['cache_strategy']?.toString() ?? 'stale_while_revalidate';
            final status = entry['status']?.toString() ?? 'synced';
            return Card(
              key: ValueKey('f34_sub_${entry['id'] ?? channel}'),
              child: ListTile(
                leading: const Icon(Icons.offline_bolt_outlined),
                title: Text(channel),
                subtitle: Text('Cache: $strategy'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
