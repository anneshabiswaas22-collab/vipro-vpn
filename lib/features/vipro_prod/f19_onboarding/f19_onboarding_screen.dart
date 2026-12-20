// Part of #2 (R28-F19), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String f19OnboardingFeatureId = 'R28-F19';
const String f19OnboardingSlug = 'zero-friction-importer-interactive-templates';
const String f19OnboardingTitle = 'Zero-Friction Importer & Templates';
const String f19OnboardingEndpoint = '/api/v2/vipro_vpn/zero-friction-importer-interactive-templates';

/// Registers the R28-F19 onboarding feature in the Vipro production registry.
void registerF19OnboardingFeature({ViproProdClient? client}) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: f19OnboardingFeatureId,
      slug: f19OnboardingSlug,
      title: f19OnboardingTitle,
      endpoint: f19OnboardingEndpoint,
      builder: (_) => F19OnboardingScreen(client: client),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

/// Interactive importer and starter template gallery for R28-F19.
class F19OnboardingScreen extends StatefulWidget {
  const F19OnboardingScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F19OnboardingScreen> createState() => _F19OnboardingScreenState();
}

class _F19OnboardingScreenState extends State<F19OnboardingScreen> {
  late final ViproProdClient _client = widget.client ?? ViproProdClient.defaultLocal();
  final TextEditingController _importController = TextEditingController();
  final TextEditingController _searchController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isDegraded = false;
  bool _isSubmitting = false;
  String? _degradedReason;
  String? _errorMessage;
  String? _statusMessage;
  String _selectedCategory = 'all';
  List<Map<String, dynamic>> _templates = const [];

  @override
  void initState() {
    super.initState();
    _loadTemplates();
  }

  @override
  void dispose() {
    _importController.dispose();
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _loadTemplates() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
      _statusMessage = null;
    });

    try {
      final response = await _client.getJson(f19OnboardingEndpoint);
      final rawTemplates = response['templates'] ?? response['items'];
      final parsed = <Map<String, dynamic>>[];
      if (rawTemplates is List) {
        for (final item in rawTemplates) {
          if (item is Map) {
            parsed.add(Map<String, dynamic>.from(item));
          }
        }
      }

      final degraded = response['degraded'] == true || response['status'] == 'degraded';
      final reason = response['reason']?.toString() ?? response['warning']?.toString();

      if (!mounted) return;
      setState(() {
        _templates = parsed;
        _isDegraded = degraded;
        _degradedReason = degraded ? (reason ?? 'Template sync is operating in degraded mode.') : null;
        _viewState = parsed.isEmpty ? _ViewState.empty : _ViewState.ready;
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _errorMessage = err.toString();
        _viewState = _ViewState.error;
      });
    }
  }

  Future<void> _applyImport({String? templateId}) async {
    final payload = _importController.text.trim();
    if (templateId == null && payload.isEmpty) {
      setState(() {
        _statusMessage = 'Paste a configuration URI or select a template first.';
      });
      return;
    }

    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });

    try {
      final body = <String, dynamic>{
        'action': templateId != null ? 'apply_template' : 'import_config',
        if (templateId != null) 'template_id': templateId,
        if (payload.isNotEmpty) 'payload': payload,
      };
      final key = 'f19-${templateId ?? 'import'}-${DateTime.now().millisecondsSinceEpoch}';
      final result = await _client.postJson(f19OnboardingEndpoint, body, idempotencyKey: key);

      if (!mounted) return;
      final message = result['message']?.toString() ?? 'Import applied successfully.';
      setState(() {
        _statusMessage = message;
        if (templateId == null) {
          _importController.clear();
        }
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Import failed: $err';
      });
    } finally {
      if (mounted) {
        setState(() => _isSubmitting = false);
      }
    }
  }

  List<Map<String, dynamic>> get _filteredTemplates {
    final query = _searchController.text.trim().toLowerCase();
    return _templates.where((item) {
      final category = (item['category'] ?? 'general').toString().toLowerCase();
      if (_selectedCategory != 'all' && category != _selectedCategory) {
        return false;
      }
      if (query.isEmpty) return true;
      final name = (item['name'] ?? '').toString().toLowerCase();
      final desc = (item['description'] ?? '').toString().toLowerCase();
      return name.contains(query) || desc.contains(query);
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text(f19OnboardingTitle),
        actions: [
          IconButton(
            key: const Key('f19_refresh_button'),
            tooltip: 'Refresh templates',
            icon: const Icon(Icons.refresh),
            onPressed: _loadTemplates,
          ),
        ],
      ),
      body: _buildBody(context),
    );
  }

  Widget _buildBody(BuildContext context) {
    switch (_viewState) {
      case _ViewState.loading:
        return const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(key: Key('f19_loading_indicator')),
              SizedBox(height: 12),
              Text('Loading importer templates...'),
            ],
          ),
        );
      case _ViewState.error:
        return Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline, size: 48, color: Colors.redAccent),
                const SizedBox(height: 12),
                Text('Failed to load onboarding templates.', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                Text(_errorMessage ?? 'Unknown error', textAlign: TextAlign.center),
                const SizedBox(height: 16),
                ElevatedButton.icon(
                  key: const Key('f19_retry_button'),
                  onPressed: _loadTemplates,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_isDegraded) _buildDegradedBanner(),
            _buildQuickImportCard(),
            const SizedBox(height: 24),
            const Center(
              child: Column(
                children: [
                  Icon(Icons.inbox_outlined, size: 48, color: Colors.grey),
                  SizedBox(height: 8),
                  Text('No interactive templates available yet.', key: Key('f19_empty_text')),
                ],
              ),
            ),
          ],
        );
      case _ViewState.ready:
        final items = _filteredTemplates;
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_isDegraded) _buildDegradedBanner(),
            if (_statusMessage != null) _buildStatusBanner(_statusMessage!),
            _buildQuickImportCard(),
            const SizedBox(height: 16),
            _buildFilterRow(),
            const SizedBox(height: 12),
            if (items.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 24),
                child: Center(child: Text('No templates match the current filter.')),
              )
            else
              ...items.map(_buildTemplateCard),
          ],
        );
    }
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f19_degraded_banner'),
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
            child: Text(_degradedReason ?? 'Degraded mode active.', style: TextStyle(color: Colors.amber.shade900)),
          ),
        ],
      ),
    );
  }

  Widget _buildStatusBanner(String message) {
    return Container(
      key: const Key('f19_status_banner'),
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

  Widget _buildQuickImportCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('Quick Import', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            TextField(
              key: const Key('f19_import_input'),
              controller: _importController,
              maxLines: 2,
              decoration: const InputDecoration(
                labelText: 'Subscription URL or Config URI',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            ElevatedButton.icon(
              key: const Key('f19_import_submit_button'),
              onPressed: _isSubmitting ? null : () => _applyImport(),
              icon: _isSubmitting
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.download_done),
              label: const Text('Import Configuration'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildFilterRow() {
    const categories = ['all', 'streaming', 'gaming', 'privacy'];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        TextField(
          key: const Key('f19_search_input'),
          controller: _searchController,
          decoration: const InputDecoration(
            prefixIcon: Icon(Icons.search),
            hintText: 'Search templates',
            border: OutlineInputBorder(),
            isDense: true,
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          children: categories.map((cat) {
            return ChoiceChip(
              key: Key('f19_chip_$cat'),
              label: Text(cat.toUpperCase()),
              selected: _selectedCategory == cat,
              onSelected: (_) => setState(() => _selectedCategory = cat),
            );
          }).toList(),
        ),
      ],
    );
  }

  Widget _buildTemplateCard(Map<String, dynamic> template) {
    final id = (template['id'] ?? '').toString();
    final name = (template['name'] ?? 'Untitled Template').toString();
    final description = (template['description'] ?? '').toString();
    final category = (template['category'] ?? 'general').toString();
    return Card(
      margin: const EdgeInsets.only(bottom: 10),
      child: ListTile(
        title: Text(name),
        subtitle: Text(description.isEmpty ? category : '$category — $description'),
        trailing: ElevatedButton(
          key: Key('f19_apply_$id'),
          onPressed: _isSubmitting ? null : () => _applyImport(templateId: id),
          child: const Text('Apply'),
        ),
      ),
    );
  }
}
