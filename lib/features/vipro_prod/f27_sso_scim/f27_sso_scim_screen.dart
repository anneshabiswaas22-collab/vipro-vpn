// Part of #2 (R28-F27), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF27SsoScimSlug = 'sso-saml-oidc-scim-immutable-audit-log';
const String kF27SsoScimRoute = '/vipro-prod/f27-sso-scim';
const String kF27SsoScimEndpoint = '/api/v2/vipro_vpn/sso-saml-oidc-scim-immutable-audit-log';
const String kF27ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF27SsoScimFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF27SsoScimSlug,
      title: 'SSO SAML/OIDC, SCIM & Immutable Audit Log',
      endpoint: kF27SsoScimEndpoint,
      builder: (_) => const F27SsoScimScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F27SsoScimScreen extends StatefulWidget {
  const F27SsoScimScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F27SsoScimScreen> createState() => _F27SsoScimScreenState();
}

class _F27SsoScimScreenState extends State<F27SsoScimScreen> {
  late final ViproProdClient _client;
  final TextEditingController _issuerController = TextEditingController();
  final TextEditingController _entityIdController = TextEditingController();
  final TextEditingController _scimBaseUrlController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _auditHashChainEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _protocol = 'saml';
  String _eventFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _auditEntries = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadAuditLog();
  }

  @override
  void dispose() {
    _issuerController.dispose();
    _entityIdController.dispose();
    _scimBaseUrlController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF27ProviderUnavailableCode ||
        providerCode == kF27ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadAuditLog() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF27SsoScimEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['audit_events'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'IdP directory unavailable ($kF27ProviderUnavailableCode). Audit writes are buffered.')
            : null;
        _auditEntries = items;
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

  Future<void> _saveProviderConfig() async {
    final issuer = _issuerController.text.trim();
    final entityId = _entityIdController.text.trim();
    final scimBaseUrl = _scimBaseUrlController.text.trim();
    if (issuer.isEmpty || entityId.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both issuer URL and entity/client ID before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f27-sso-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF27SsoScimEndpoint, {
        'protocol': _protocol,
        'issuer_url': issuer,
        'entity_id': entityId,
        'scim_base_url': scimBaseUrl,
        'immutable_hash_chain': _auditHashChainEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'action': 'provider.configured',
        'actor': entityId,
        'protocol': _protocol,
        'status': response['status'] ?? (degraded ? 'queued' : 'verified'),
        'hash': response['hash'] ?? 'sha256:pending',
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Provider unavailable ($kF27ProviderUnavailableCode). SCIM sync queued.')
            : _degradedMessage;
        _auditEntries = [created, ..._auditEntries];
        _viewState = _ViewState.ready;
        _issuerController.clear();
        _entityIdController.clear();
        _scimBaseUrlController.clear();
        _statusMessage = degraded
            ? 'SSO/SCIM config queued in degraded mode ($kF27ProviderUnavailableCode).'
            : 'Saved $_protocol SSO config for $entityId.';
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

  List<Map<String, dynamic>> get _filteredEntries {
    if (_eventFilter == 'all') return _auditEntries;
    return _auditEntries.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _eventFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('SSO, SCIM & Audit Log'),
        actions: [
          IconButton(
            key: const Key('f27_refresh_button'),
            tooltip: 'Refresh audit log',
            onPressed: _viewState == _ViewState.loading ? null : _loadAuditLog,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f27_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF27ProviderUnavailableCode',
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
                  Text('Identity Provider & SCIM Provisioning', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f27_protocol_dropdown'),
                    value: _protocol,
                    decoration: const InputDecoration(labelText: 'SSO Protocol', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'saml', child: Text('SAML 2.0')),
                      DropdownMenuItem(value: 'oidc', child: Text('OpenID Connect (OIDC)')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _protocol = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f27_issuer_input'),
                    controller: _issuerController,
                    decoration: const InputDecoration(
                      labelText: 'Issuer / Metadata URL',
                      hintText: 'https://idp.example.com/.well-known/openid-configuration',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f27_entity_id_input'),
                    controller: _entityIdController,
                    decoration: const InputDecoration(
                      labelText: 'Entity ID / Client ID',
                      hintText: 'vipro-vpn-enterprise',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f27_scim_url_input'),
                    controller: _scimBaseUrlController,
                    decoration: const InputDecoration(
                      labelText: 'SCIM 2.0 Base URL (Optional)',
                      hintText: 'https://scim.example.com/v2',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f27_hash_chain_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Immutable SHA-256 Audit Hash Chain'),
                    value: _auditHashChainEnabled,
                    onChanged: (value) => setState(() => _auditHashChainEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f27_save_button'),
                    onPressed: _isSubmitting ? null : _saveProviderConfig,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.verified_user_outlined),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save SSO & SCIM Config'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f27_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Immutable Audit Log', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f27_filter_dropdown'),
                value: _eventFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'verified', child: Text('Verified')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'revoked', child: Text('Revoked')),
                ],
                onChanged: (value) {
                  if (value != null) setState(() => _eventFilter = value);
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
            child: CircularProgressIndicator(key: Key('f27_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f27_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load audit log: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f27_retry_button'),
                  onPressed: _loadAuditLog,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f27_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(
              child: Text('No SSO or SCIM audit events recorded yet. Configure an identity provider above.'),
            ),
          ),
        );
      case _ViewState.ready:
        final items = _filteredEntries;
        if (items.isEmpty) {
          return const Card(
            key: Key('f27_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No audit events match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final action = entry['action']?.toString() ?? 'audit.event';
            final actor = entry['actor']?.toString() ?? 'system';
            final protocol = entry['protocol']?.toString() ?? 'saml';
            final status = entry['status']?.toString() ?? 'verified';
            return Card(
              key: ValueKey('f27_event_${entry['id'] ?? action}'),
              child: ListTile(
                leading: const Icon(Icons.shield_outlined),
                title: Text(action),
                subtitle: Text('Actor: $actor | Protocol: $protocol'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
