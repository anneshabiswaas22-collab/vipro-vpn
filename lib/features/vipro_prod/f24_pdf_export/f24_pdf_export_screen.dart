// Part of #2 (R28-F24), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF24PdfExportSlug = 'r01-deterministic-pdf-branded-report-export';
const String kF24PdfExportEndpoint = '/api/v2/vipro_vpn/r01-deterministic-pdf-branded-report-export';
const String kF24ProviderUnavailableCode = 'OWN01_PROVIDER_UNAVAILABLE';

void registerF24PdfExportFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF24PdfExportSlug,
      title: 'Deterministic PDF Report Export',
      endpoint: kF24PdfExportEndpoint,
      builder: (_) => const F24PdfExportScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, success }

class F24PdfExportScreen extends StatefulWidget {
  const F24PdfExportScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F24PdfExportScreen> createState() => _F24PdfExportScreenState();
}

class _F24PdfExportScreenState extends State<F24PdfExportScreen> {
  late final ViproProdClient _client;
  final TextEditingController _titleController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _brandProfile = 'enterprise';
  String _orientation = 'portrait';
  bool _includeWatermark = true;
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _reports = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadReports();
  }

  @override
  void dispose() {
    _titleController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF24ProviderUnavailableCode ||
        providerCode == kF24ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadReports() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF24PdfExportEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['reports'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'PDF rendering provider unavailable ($kF24ProviderUnavailableCode). Cached exports remain readable.')
            : null;
        _reports = items;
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

  Future<void> _exportReport() async {
    final title = _titleController.text.trim();
    if (title.isEmpty) {
      setState(() {
        _statusMessage = 'Enter a report title before exporting.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f24-export-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF24PdfExportEndpoint, {
        'title': title,
        'brand_profile': _brandProfile,
        'orientation': _orientation,
        'include_watermark': _includeWatermark,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = response['report'] is Map
          ? Map<String, dynamic>.from(response['report'] as Map)
          : <String, dynamic>{
              'id': response['id'] ?? idempotencyKey,
              'title': title,
              'brand_profile': _brandProfile,
              'orientation': _orientation,
              'status': response['status'] ?? (degraded ? 'queued_degraded' : 'ready'),
              'checksum': response['checksum'] ?? 'pending',
            };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Provider unavailable ($kF24ProviderUnavailableCode). Export queued for deterministic retry.')
            : _degradedMessage;
        _reports = [created, ..._reports];
        _viewState = _ViewState.success;
        _titleController.clear();
        _statusMessage = degraded
            ? 'Export queued in degraded mode ($kF24ProviderUnavailableCode).'
            : 'Exported "$title" successfully.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Export failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Branded PDF Report Export'),
        actions: [
          IconButton(
            key: const Key('f24_refresh_button'),
            tooltip: 'Refresh exports',
            onPressed: _viewState == _ViewState.loading ? null : _loadReports,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f24_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF24ProviderUnavailableCode',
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
                  Text('New Deterministic Export', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f24_title_input'),
                    controller: _titleController,
                    decoration: const InputDecoration(
                      labelText: 'Report Title',
                      hintText: 'Q4 Security Audit Summary',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: DropdownButtonFormField<String>(
                          key: const Key('f24_brand_dropdown'),
                          value: _brandProfile,
                          decoration: const InputDecoration(labelText: 'Brand Profile', border: OutlineInputBorder()),
                          items: const [
                            DropdownMenuItem(value: 'default', child: Text('Default')),
                            DropdownMenuItem(value: 'enterprise', child: Text('Enterprise')),
                            DropdownMenuItem(value: 'audit', child: Text('Audit')),
                          ],
                          onChanged: (value) {
                            if (value != null) setState(() => _brandProfile = value);
                          },
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: DropdownButtonFormField<String>(
                          key: const Key('f24_orientation_dropdown'),
                          value: _orientation,
                          decoration: const InputDecoration(labelText: 'Orientation', border: OutlineInputBorder()),
                          items: const [
                            DropdownMenuItem(value: 'portrait', child: Text('Portrait')),
                            DropdownMenuItem(value: 'landscape', child: Text('Landscape')),
                          ],
                          onChanged: (value) {
                            if (value != null) setState(() => _orientation = value);
                          },
                        ),
                      ),
                    ],
                  ),
                  SwitchListTile(
                    key: const Key('f24_watermark_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Include integrity watermark'),
                    value: _includeWatermark,
                    onChanged: (value) => setState(() => _includeWatermark = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f24_export_button'),
                    onPressed: _isSubmitting ? null : _exportReport,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.picture_as_pdf),
                    label: Text(_isSubmitting ? 'Exporting...' : 'Export PDF'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f24_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Text('Recent Exports', style: theme.textTheme.titleMedium),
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
            child: CircularProgressIndicator(key: Key('f24_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f24_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load exports: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f24_retry_button'),
                  onPressed: _loadReports,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f24_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No PDF exports yet. Generate your first deterministic report above.')),
          ),
        );
      case _ViewState.success:
        return Column(
          children: _reports.map((report) {
            final title = report['title']?.toString() ?? 'Untitled Report';
            final profile = report['brand_profile']?.toString() ?? 'default';
            final status = report['status']?.toString() ?? 'ready';
            final checksum = report['checksum']?.toString() ?? 'n/a';
            return Card(
              key: ValueKey('f24_report_${report['id'] ?? title}'),
              child: ListTile(
                leading: const Icon(Icons.description_outlined),
                title: Text(title),
                subtitle: Text('Profile: $profile | Checksum: $checksum'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
