// Part of #2 (R28-F31), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF31SovereignDeploySlug = 'air-gapped-sovereign-docker-helm-bundle';
const String kF31SovereignDeployRoute = '/vipro-prod/f31-sovereign-deploy';
const String kF31SovereignDeployEndpoint = '/api/v2/vipro_vpn/air-gapped-sovereign-docker-helm-bundle';
const String kF31ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF31SovereignDeployFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF31SovereignDeploySlug,
      title: 'Air-Gapped Sovereign Docker/Helm Bundle',
      endpoint: kF31SovereignDeployEndpoint,
      builder: (_) => const F31SovereignDeployScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F31SovereignDeployScreen extends StatefulWidget {
  const F31SovereignDeployScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F31SovereignDeployScreen> createState() => _F31SovereignDeployScreenState();
}

class _F31SovereignDeployScreenState extends State<F31SovereignDeployScreen> {
  late final ViproProdClient _client;
  final TextEditingController _registryController = TextEditingController();
  final TextEditingController _releaseTagController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _includeSbomAndSig = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _bundleFormat = 'helm_oci';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _bundles = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadBundles();
  }

  @override
  void dispose() {
    _registryController.dispose();
    _releaseTagController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF31ProviderUnavailableCode ||
        providerCode == kF31ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadBundles() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF31SovereignDeployEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['bundles'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Artifact registry unavailable ($kF31ProviderUnavailableCode). Serving offline manifest cache.')
            : null;
        _bundles = items;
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

  Future<void> _generateBundle() async {
    final registry = _registryController.text.trim();
    final releaseTag = _releaseTagController.text.trim();
    if (registry.isEmpty || releaseTag.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both internal registry mirror and release tag before building.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f31-bundle-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF31SovereignDeployEndpoint, {
        'format': _bundleFormat,
        'registry_mirror': registry,
        'release_tag': releaseTag,
        'include_sbom_signature': _includeSbomAndSig,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'release_tag': releaseTag,
        'registry_mirror': registry,
        'format': _bundleFormat,
        'status': response['status'] ?? (degraded ? 'queued' : 'signed'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Signing service unavailable ($kF31ProviderUnavailableCode). Bundle queued for air-gap export.')
            : _degradedMessage;
        _bundles = [created, ..._bundles];
        _viewState = _ViewState.ready;
        _registryController.clear();
        _releaseTagController.clear();
        _statusMessage = degraded
            ? 'Bundle queued in degraded mode ($kF31ProviderUnavailableCode).'
            : 'Generated $_bundleFormat bundle for $releaseTag.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Build failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredBundles {
    if (_statusFilter == 'all') return _bundles;
    return _bundles.where((bundle) {
      final status = bundle['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Sovereign Air-Gap Bundle'),
        actions: [
          IconButton(
            key: const Key('f31_refresh_button'),
            tooltip: 'Refresh bundles',
            onPressed: _viewState == _ViewState.loading ? null : _loadBundles,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f31_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF31ProviderUnavailableCode',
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
                  Text('Build Air-Gapped Bundle', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f31_format_dropdown'),
                    value: _bundleFormat,
                    decoration: const InputDecoration(labelText: 'Bundle Format', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'helm_oci', child: Text('Helm OCI Chart + Image Tarball')),
                      DropdownMenuItem(value: 'docker_compose', child: Text('Offline Docker Compose Bundle')),
                      DropdownMenuItem(value: 'kustomize', child: Text('Kustomize Sovereign Overlay')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _bundleFormat = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f31_registry_input'),
                    controller: _registryController,
                    decoration: const InputDecoration(
                      labelText: 'Internal Registry Mirror',
                      hintText: 'registry.sovereign.internal:5000',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f31_release_tag_input'),
                    controller: _releaseTagController,
                    decoration: const InputDecoration(
                      labelText: 'Release Tag',
                      hintText: 'v2.8.0-airgap',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f31_sbom_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Include SBOM & Cosign Signature'),
                    value: _includeSbomAndSig,
                    onChanged: (value) => setState(() => _includeSbomAndSig = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f31_build_button'),
                    onPressed: _isSubmitting ? null : _generateBundle,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.inventory_2_outlined),
                    label: Text(_isSubmitting ? 'Building...' : 'Build Sovereign Bundle'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f31_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Exported Bundles', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f31_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'signed', child: Text('Signed')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'expired', child: Text('Expired')),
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
            child: CircularProgressIndicator(key: Key('f31_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f31_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load sovereign bundles: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f31_retry_button'),
                  onPressed: _loadBundles,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f31_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No sovereign bundles generated yet. Build an offline bundle above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredBundles;
        if (items.isEmpty) {
          return const Card(
            key: Key('f31_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No bundles match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((bundle) {
            final tag = bundle['release_tag']?.toString() ?? '(Untagged)';
            final format = bundle['format']?.toString() ?? 'helm_oci';
            final registry = bundle['registry_mirror']?.toString() ?? 'local';
            final status = bundle['status']?.toString() ?? 'signed';
            return Card(
              key: ValueKey('f31_bundle_${bundle['id'] ?? tag}'),
              child: ListTile(
                leading: const Icon(Icons.cloud_off_outlined),
                title: Text(tag),
                subtitle: Text('Format: $format | Mirror: $registry'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
