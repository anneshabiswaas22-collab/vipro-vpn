import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

void registerF13CloudEventsFeature(ViproProdClient client) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: F13CloudEventsScreen.featureId,
      slug: F13CloudEventsScreen.slug,
      title: 'R03 CloudEvents & Durable Workflow Bridge',
      endpoint: F13CloudEventsScreen.endpoint,
      builder: (_) => F13CloudEventsScreen(client: client),
    ),
  );
}

class F13CloudEventsScreen extends StatefulWidget {
  const F13CloudEventsScreen({super.key, required this.client});

  static const String featureId = 'R28-F13';
  static const String slug = 'r03-cloudevents-durable-workflow-bridge';
  static const String endpoint = '/api/v2/vipro_vpn/r03-cloudevents-durable-workflow-bridge';

  final ViproProdClient client;

  @override
  State<F13CloudEventsScreen> createState() => _F13CloudEventsScreenState();
}

class _F13CloudEventsScreenState extends State<F13CloudEventsScreen> {
  final TextEditingController _urlController = TextEditingController();
  ViproScreenPhase _phase = ViproScreenPhase.loading;
  List<Map<String, dynamic>> _items = const <Map<String, dynamic>>[];
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _phase = ViproScreenPhase.loading;
      _errorMessage = null;
    });
    try {
      final res = await widget.client.getJson(F13CloudEventsScreen.endpoint);
      final items = (res['items'] as List<dynamic>? ?? const <dynamic>[]).whereType<Map<String, dynamic>>().toList();
      if (!mounted) return;
      final degraded = items.any((e) => e['status'] == 'degraded');
      setState(() {
        _items = items;
        _phase = degraded
            ? ViproScreenPhase.degraded
            : (items.isEmpty ? ViproScreenPhase.empty : ViproScreenPhase.success);
      });
    } on ViproProdApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _phase = e.isDegraded ? ViproScreenPhase.degraded : ViproScreenPhase.error;
      });
    }
  }

  Future<void> _enqueue() async {
    await widget.client.postJson(F13CloudEventsScreen.endpoint, <String, dynamic>{
      'target_url': _urlController.text.trim(),
      'data': <String, dynamic>{'triggered_from': 'flutter_ui'},
    }, idempotencyKey: 'ui-f13-${DateTime.now().millisecondsSinceEpoch}');
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F13: CloudEvents Outbox')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            TextField(
              controller: _urlController,
              decoration: const InputDecoration(labelText: 'Webhook Target URL'),
            ),
            const SizedBox(height: 8),
            ElevatedButton(onPressed: _enqueue, child: const Text('Enqueue CloudEvent')),
            const SizedBox(height: 16),
            Expanded(child: _buildBody()),
          ],
        ),
      ),
    );
  }

  Widget _buildBody() {
    switch (_phase) {
      case ViproScreenPhase.loading:
        return const Center(child: CircularProgressIndicator());
      case ViproScreenPhase.error:
        return Center(child: Text('Error: ${_errorMessage ?? "Failed to load outbox"}'));
      case ViproScreenPhase.empty:
        return const Center(child: Text('No CloudEvents in outbox.'));
      case ViproScreenPhase.degraded:
      case ViproScreenPhase.success:
        return ListView.builder(
          itemCount: _items.length,
          itemBuilder: (_, idx) {
            final rec = _items[idx];
            return ListTile(
              title: Text('${rec['id']} (${rec['status']})'),
              subtitle: Text('${rec['target_url']} • Attempts: ${rec['attempts']}'),
            );
          },
        );
    }
  }
}
