// Part of #2 (R28-F33), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF33I18nComplianceSlug = 'full-i18n-rtl-regional-compliance-pack';
const String kF33I18nComplianceRoute = '/vipro-prod/f33-i18n-compliance';
const String kF33I18nComplianceEndpoint = '/api/v2/vipro_vpn/full-i18n-rtl-regional-compliance-pack';
const String kF33ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF33I18nComplianceFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF33I18nComplianceSlug,
      title: 'Full i18n, RTL & Regional Compliance Pack',
      endpoint: kF33I18nComplianceEndpoint,
      builder: (_) => const F33I18nComplianceScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F33I18nComplianceScreen extends StatefulWidget {
  const F33I18nComplianceScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F33I18nComplianceScreen> createState() => _F33I18nComplianceScreenState();
}

class _F33I18nComplianceScreenState extends State<F33I18nComplianceScreen> {
  late final ViproProdClient _client;
  final TextEditingController _localeCodeController = TextEditingController();
  final TextEditingController _complianceProfileController = TextEditingController();
  final TextEditingController _fallbackLocaleController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _enforceRtlEnabled = false;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _region = 'eu_gdpr';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _packs = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadPacks();
  }

  @override
  void dispose() {
    _localeCodeController.dispose();
    _complianceProfileController.dispose();
    _fallbackLocaleController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF33ProviderUnavailableCode ||
        providerCode == kF33ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadPacks() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF33I18nComplianceEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['packs'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Localization service unavailable ($kF33ProviderUnavailableCode). Cached packs active.')
            : null;
        _packs = items;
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

  Future<void> _savePack() async {
    final localeCode = _localeCodeController.text.trim();
    final complianceProfile = _complianceProfileController.text.trim();
    final fallbackLocale = _fallbackLocaleController.text.trim();
    if (localeCode.isEmpty || complianceProfile.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both locale code and compliance profile before saving.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f33-i18n-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF33I18nComplianceEndpoint, {
        'region': _region,
        'locale_code': localeCode,
        'compliance_profile': complianceProfile,
        'fallback_locale': fallbackLocale.isEmpty ? 'en-US' : fallbackLocale,
        'enforce_rtl': _enforceRtlEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'locale_code': localeCode,
        'region': _region,
        'compliance_profile': complianceProfile,
        'status': response['status'] ?? (degraded ? 'queued' : 'compliant'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Compliance service unavailable ($kF33ProviderUnavailableCode). Pack queued.')
            : _degradedMessage;
        _packs = [created, ..._packs];
        _viewState = _ViewState.ready;
        _localeCodeController.clear();
        _complianceProfileController.clear();
        _fallbackLocaleController.clear();
        _statusMessage = degraded
            ? 'Compliance pack queued in degraded mode ($kF33ProviderUnavailableCode).'
            : 'Saved $localeCode compliance pack for $_region.';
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

  List<Map<String, dynamic>> get _filteredPacks {
    if (_statusFilter == 'all') return _packs;
    return _packs.where((entry) {
      final status = entry['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('i18n, RTL & Compliance'),
        actions: [
          IconButton(
            key: const Key('f33_refresh_button'),
            tooltip: 'Refresh compliance packs',
            onPressed: _viewState == _ViewState.loading ? null : _loadPacks,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f33_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF33ProviderUnavailableCode',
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
                  Text('Regional Locale & Compliance Configuration', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f33_region_dropdown'),
                    value: _region,
                    decoration: const InputDecoration(labelText: 'Region / Jurisdiction', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'eu_gdpr', child: Text('EU (GDPR)')),
                      DropdownMenuItem(value: 'in_dpdp', child: Text('India (DPDP)')),
                      DropdownMenuItem(value: 'me_rtl', child: Text('Middle East (RTL)')),
                      DropdownMenuItem(value: 'us_ccpa', child: Text('US (CCPA)')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _region = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f33_locale_input'),
                    controller: _localeCodeController,
                    decoration: const InputDecoration(
                      labelText: 'Locale Code',
                      hintText: 'ar-AE',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f33_compliance_profile_input'),
                    controller: _complianceProfileController,
                    decoration: const InputDecoration(
                      labelText: 'Compliance Profile',
                      hintText: 'gdpr-strict-v2',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f33_fallback_locale_input'),
                    controller: _fallbackLocaleController,
                    decoration: const InputDecoration(
                      labelText: 'Fallback Locale (Optional)',
                      hintText: 'en-US',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f33_rtl_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Enforce RTL Layout Direction'),
                    value: _enforceRtlEnabled,
                    onChanged: (value) => setState(() => _enforceRtlEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f33_save_button'),
                    onPressed: _isSubmitting ? null : _savePack,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.translate_outlined),
                    label: Text(_isSubmitting ? 'Saving...' : 'Save Compliance Pack'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f33_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Active Compliance Packs', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f33_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'compliant', child: Text('Compliant')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'pending_review', child: Text('Pending Review')),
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
            child: CircularProgressIndicator(key: Key('f33_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f33_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load compliance packs: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f33_retry_button'),
                  onPressed: _loadPacks,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f33_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No regional compliance packs configured yet. Add a locale pack above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredPacks;
        if (items.isEmpty) {
          return const Card(
            key: Key('f33_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No compliance packs match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((entry) {
            final locale = entry['locale_code']?.toString() ?? 'en-US';
            final region = entry['region']?.toString() ?? 'eu_gdpr';
            final status = entry['status']?.toString() ?? 'compliant';
            return Card(
              key: ValueKey('f33_pack_${entry['id'] ?? locale}'),
              child: ListTile(
                leading: const Icon(Icons.public),
                title: Text(locale),
                subtitle: Text('Region: $region'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
