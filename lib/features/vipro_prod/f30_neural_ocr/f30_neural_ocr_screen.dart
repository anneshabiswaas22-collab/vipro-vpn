// Part of #2 (R28-F30), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF30NeuralOcrSlug = 'r34-neural-ocr-r43-attachment-ingestion';
const String kF30NeuralOcrRoute = '/vipro-prod/f30-neural-ocr';
const String kF30NeuralOcrEndpoint = '/api/v2/vipro_vpn/r34-neural-ocr-r43-attachment-ingestion';
const String kF30ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF30NeuralOcrFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF30NeuralOcrSlug,
      title: 'R34 Neural OCR & R43 Attachment Ingestion',
      endpoint: kF30NeuralOcrEndpoint,
      builder: (_) => const F30NeuralOcrScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F30NeuralOcrScreen extends StatefulWidget {
  const F30NeuralOcrScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F30NeuralOcrScreen> createState() => _F30NeuralOcrScreenState();
}

class _F30NeuralOcrScreenState extends State<F30NeuralOcrScreen> {
  late final ViproProdClient _client;
  final TextEditingController _filenameController = TextEditingController();
  final TextEditingController _sourceRefController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _extractTables = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _pipelineMode = 'neural_ocr';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _ingestions = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadIngestions();
  }

  @override
  void dispose() {
    _filenameController.dispose();
    _sourceRefController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF30ProviderUnavailableCode ||
        providerCode == kF30ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadIngestions() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF30NeuralOcrEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['attachments'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'OCR engine unavailable ($kF30ProviderUnavailableCode). Attachments are spooled for ingestion.')
            : null;
        _ingestions = items;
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

  Future<void> _submitIngestion() async {
    final filename = _filenameController.text.trim();
    final sourceRef = _sourceRefController.text.trim();
    if (filename.isEmpty) {
      setState(() {
        _statusMessage = 'Enter an attachment filename before starting OCR ingestion.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f30-ocr-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF30NeuralOcrEndpoint, {
        'filename': filename,
        'source_ref': sourceRef,
        'pipeline': _pipelineMode,
        'extract_tables': _extractTables,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'filename': filename,
        'pipeline': _pipelineMode,
        'status': response['status'] ?? (degraded ? 'queued' : 'indexed'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'OCR worker unavailable ($kF30ProviderUnavailableCode). Attachment queued.')
            : _degradedMessage;
        _ingestions = [created, ..._ingestions];
        _viewState = _ViewState.ready;
        _filenameController.clear();
        _sourceRefController.clear();
        _statusMessage = degraded
            ? 'Attachment queued in degraded mode ($kF30ProviderUnavailableCode).'
            : 'Queued OCR ingestion for "$filename".';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Ingestion failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredIngestions {
    if (_statusFilter == 'all') return _ingestions;
    return _ingestions.where((item) {
      final status = item['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Neural OCR & Attachments'),
        actions: [
          IconButton(
            key: const Key('f30_refresh_button'),
            tooltip: 'Refresh ingestion queue',
            onPressed: _viewState == _ViewState.loading ? null : _loadIngestions,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f30_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF30ProviderUnavailableCode',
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
                  Text('Ingest Attachment via Neural OCR', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f30_pipeline_dropdown'),
                    value: _pipelineMode,
                    decoration: const InputDecoration(labelText: 'Extraction Pipeline', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'neural_ocr', child: Text('R34 Neural OCR (Layout-Aware)')),
                      DropdownMenuItem(value: 'fast_text', child: Text('Fast Embedded Text Layer')),
                      DropdownMenuItem(value: 'attachment_parse', child: Text('R43 Structured Attachment Parse')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _pipelineMode = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f30_filename_input'),
                    controller: _filenameController,
                    decoration: const InputDecoration(
                      labelText: 'Attachment Filename',
                      hintText: 'network-compliance-scan.pdf',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f30_source_ref_input'),
                    controller: _sourceRefController,
                    decoration: const InputDecoration(
                      labelText: 'Source Reference URI (Optional)',
                      hintText: 'sha256:9f86d081884c7d65',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f30_extract_tables_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Extract Tables & Key-Value Pairs'),
                    value: _extractTables,
                    onChanged: (value) => setState(() => _extractTables = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f30_ingest_button'),
                    onPressed: _isSubmitting ? null : _submitIngestion,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.document_scanner_outlined),
                    label: Text(_isSubmitting ? 'Ingesting...' : 'Ingest Attachment'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f30_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Ingestion Queue', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f30_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'indexed', child: Text('Indexed')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'failed', child: Text('Failed')),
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
            child: CircularProgressIndicator(key: Key('f30_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f30_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load OCR queue: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f30_retry_button'),
                  onPressed: _loadIngestions,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f30_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No attachments ingested yet. Submit a file for OCR above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredIngestions;
        if (items.isEmpty) {
          return const Card(
            key: Key('f30_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No attachments match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((item) {
            final filename = item['filename']?.toString() ?? '(Unnamed file)';
            final pipeline = item['pipeline']?.toString() ?? 'neural_ocr';
            final status = item['status']?.toString() ?? 'queued';
            return Card(
              key: ValueKey('f30_item_${item['id'] ?? filename}'),
              child: ListTile(
                leading: const Icon(Icons.description_outlined),
                title: Text(filename),
                subtitle: Text('Pipeline: $pipeline'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
