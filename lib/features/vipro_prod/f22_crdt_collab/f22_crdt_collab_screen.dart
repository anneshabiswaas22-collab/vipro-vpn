import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F22: R11 CRDT Multiplayer Co-Editing & Presence.
/// Part of #2 (R28-F22), Refs #18.
void registerF22CrdtCollabFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F22',
      slug: 'r11-crdt-multiplayer-co-editing-presence',
      title: 'CRDT Multiplayer Co-Editing',
      endpoint: '/api/v2/vipro_vpn/r11-crdt-multiplayer-co-editing-presence',
      builder: (_) => const F22CrdtCollabScreen(),
    ),
  );
}

class F22CrdtCollabScreen extends StatefulWidget {
  const F22CrdtCollabScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F22CrdtCollabScreen> createState() => _F22CrdtCollabScreenState();
}

class _F22CrdtCollabScreenState extends State<F22CrdtCollabScreen> {
  final TextEditingController _docIdController = TextEditingController(text: 'vpn-policy-shared');
  final TextEditingController _keyController = TextEditingController(text: 'exit_region');
  final TextEditingController _valController = TextEditingController(text: 'eu-central-1');

  bool _loading = false;
  bool _degraded = false;
  String? _error;
  String? _status;
  int _lamport = 1;

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _docIdController.dispose();
    _keyController.dispose();
    _valController.dispose();
    super.dispose();
  }

  Future<void> _pushDelta() async {
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    try {
      final resp = await _client.postJson(
        '/api/v2/vipro_vpn/r11-crdt-multiplayer-co-editing-presence/deltas',
        <String, dynamic>{
          'doc_id': _docIdController.text.trim(),
          'replica_id': 'flutter-client',
          'delta_entries': <String, dynamic>{
            _keyController.text.trim(): <String, dynamic>{
              'value': _valController.text.trim(),
              'lamport': _lamport,
              'replica_id': 'flutter-client',
            },
          },
        },
      );
      setState(() {
        _lamport++;
        _degraded = (resp['degraded'] ?? false) as bool;
        _status = 'Merged CRDT delta (${resp['elapsed_ms'] ?? 0}ms, SLA <40ms P95).';
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'CRDT delta sync failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F22 CRDT Multiplayer Co-Editing')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_degraded)
              const Card(
                color: Colors.amberAccent,
                child: Padding(
                  padding: EdgeInsets.all(12),
                  child: Text('Degraded mode: OWN06_PROVIDER_UNAVAILABLE (local CRDT state persisted).'),
                ),
              ),
            if (_error != null) Text(_error!, style: const TextStyle(color: Colors.red)),
            if (_status != null) Text(_status!, style: const TextStyle(color: Colors.green)),
            TextField(
              key: const Key('f22_doc_id_input'),
              controller: _docIdController,
              decoration: const InputDecoration(labelText: 'Shared Document ID'),
            ),
            TextField(
              key: const Key('f22_key_input'),
              controller: _keyController,
              decoration: const InputDecoration(labelText: 'CRDT Register Key'),
            ),
            TextField(
              key: const Key('f22_val_input'),
              controller: _valController,
              decoration: const InputDecoration(labelText: 'CRDT Register Value'),
            ),
            const SizedBox(height: 12),
            ElevatedButton(
              key: const Key('f22_sync_button'),
              onPressed: _loading ? null : _pushDelta,
              child: const Text('Apply CRDT Delta'),
            ),
            if (_loading)
              const Padding(
                padding: EdgeInsets.all(12),
                child: Center(child: CircularProgressIndicator()),
              ),
          ],
        ),
      ),
    );
  }
}
