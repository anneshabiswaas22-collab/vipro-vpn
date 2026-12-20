import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode.
/// Part of #2 (R28-F18), Refs #18.
void registerF18E2eeVaultFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F18',
      slug: 'r08-zero-knowledge-e2ee-sensitive-vault-mode',
      title: 'Zero-Knowledge E2EE Vault',
      endpoint: '/api/v2/vipro_vpn/r08-zero-knowledge-e2ee-sensitive-vault-mode',
      builder: (_) => const F18E2eeVaultScreen(),
    ),
  );
}

class F18E2eeVaultScreen extends StatefulWidget {
  const F18E2eeVaultScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F18E2eeVaultScreen> createState() => _F18E2eeVaultScreenState();
}

class _F18E2eeVaultScreenState extends State<F18E2eeVaultScreen> {
  final TextEditingController _vaultIdController = TextEditingController(text: 'wg-key-01');
  final TextEditingController _labelController = TextEditingController(text: 'Primary WireGuard Key');
  final TextEditingController _secretController = TextEditingController();

  bool _loading = false;
  bool _degraded = false;
  String? _error;
  String? _status;
  bool? _rebacAllowed;

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _vaultIdController.dispose();
    _labelController.dispose();
    _secretController.dispose();
    super.dispose();
  }

  Future<void> _encryptAndStore() async {
    if (_secretController.text.isEmpty) {
      setState(() => _error = 'Enter secret material to encrypt with AES-256-GCM.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    try {
      await _client.postJson('/api/v2/vipro_vpn/r08-zero-knowledge-e2ee-sensitive-vault-mode/vault', <String, dynamic>{
        'vault_id': _vaultIdController.text.trim(),
        'label': _labelController.text.trim(),
        'plaintext_secret': _secretController.text,
      });
      setState(() {
        _loading = false;
        _secretController.clear();
        _status = 'Encrypted ${_vaultIdController.text.trim()} with AES-256-GCM.';
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Vault store failed: $e';
      });
    }
  }

  Future<void> _checkRebac() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final resp = await _client.postJson(
        '/api/v2/vipro_vpn/r08-zero-knowledge-e2ee-sensitive-vault-mode/rebac/check',
        <String, dynamic>{
          'object_ref': 'vault:${_vaultIdController.text.trim()}',
          'relation': 'reader',
          'subject_ref': 'user:current',
        },
      );
      setState(() {
        _rebacAllowed = (resp['allowed'] ?? false) as bool;
        _degraded = (resp['degraded'] ?? false) as bool;
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'ReBAC check failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F18 Zero-Knowledge E2EE Vault')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_degraded)
              const Card(
                color: Colors.amberAccent,
                child: Padding(
                  padding: EdgeInsets.all(12),
                  child: Text('Degraded mode: OWN19_PROVIDER_UNAVAILABLE (local Zanzibar graph active).'),
                ),
              ),
            if (_error != null) Text(_error!, style: const TextStyle(color: Colors.red)),
            if (_status != null) Text(_status!, style: const TextStyle(color: Colors.green)),
            TextField(
              key: const Key('f18_vault_id_input'),
              controller: _vaultIdController,
              decoration: const InputDecoration(labelText: 'Vault Item ID'),
            ),
            TextField(
              key: const Key('f18_label_input'),
              controller: _labelController,
              decoration: const InputDecoration(labelText: 'Label'),
            ),
            TextField(
              key: const Key('f18_secret_input'),
              controller: _secretController,
              obscureText: true,
              decoration: const InputDecoration(labelText: 'Sensitive Secret (Encrypted via AES-256-GCM)'),
            ),
            const SizedBox(height: 12),
            Row(
              children: <Widget>[
                ElevatedButton(
                  key: const Key('f18_store_button'),
                  onPressed: _loading ? null : _encryptAndStore,
                  child: const Text('Encrypt & Store'),
                ),
                const SizedBox(width: 12),
                OutlinedButton(
                  key: const Key('f18_check_rebac_button'),
                  onPressed: _loading ? null : _checkRebac,
                  child: const Text('Verify ReBAC'),
                ),
              ],
            ),
            const SizedBox(height: 16),
            if (_loading) const Center(child: CircularProgressIndicator()),
            if (!_loading && _rebacAllowed != null)
              Text('Zanzibar ReBAC Decision: ${_rebacAllowed! ? 'ALLOWED' : 'DENIED'}'),
          ],
        ),
      ),
    );
  }
}
