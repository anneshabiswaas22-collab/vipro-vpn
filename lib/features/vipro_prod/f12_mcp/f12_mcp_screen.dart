import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// Registers R28-F12 in the pluggable ViproProdFeatureRegistry.
void registerF12McpFeature(ViproProdClient client) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: F12McpScreen.featureId,
      slug: F12McpScreen.slug,
      title: 'Typed MCP Server & Tool-Schema Contract',
      endpoint: F12McpScreen.endpoint,
      builder: (_) => F12McpScreen(client: client),
    ),
  );
}

class McpToolInvocation {
  const McpToolInvocation({
    required this.invocationId,
    required this.toolName,
    required this.approvalState,
    required this.version,
    required this.degraded,
    required this.params,
  });

  final String invocationId;
  final String toolName;
  final String approvalState;
  final int version;
  final bool degraded;
  final Map<String, dynamic> params;

  bool get isPendingApproval => approvalState == 'pending_approval';

  factory McpToolInvocation.fromJson(Map<String, dynamic> json) {
    final rawParams = json['params'];
    return McpToolInvocation(
      invocationId: (json['invocation_id'] ?? '').toString(),
      toolName: (json['tool_name'] ?? '').toString(),
      approvalState: (json['approval_state'] ?? 'pending_approval').toString(),
      version: (json['version'] is int) ? json['version'] as int : 1,
      degraded: json['degraded'] == true,
      params: rawParams is Map<String, dynamic> ? rawParams : <String, dynamic>{},
    );
  }
}

/// Interactive Flutter screen for R28-F12: Typed MCP Server & Tool-Schema Contract.
class F12McpScreen extends StatefulWidget {
  const F12McpScreen({super.key, required this.client});

  static const String featureId = 'R28-F12';
  static const String slug = 'typed-mcp-server-tool-schema-contract';
  static const String endpoint = '/api/v2/vipro_vpn/typed-mcp-server-tool-schema-contract';

  final ViproProdClient client;

  @override
  State<F12McpScreen> createState() => _F12McpScreenState();
}

class _F12McpScreenState extends State<F12McpScreen> {
  final TextEditingController _toolController = TextEditingController(text: 'vpn.tunnel.rotate_keys');
  final TextEditingController _capController = TextEditingController();
  final TextEditingController _paramsController = TextEditingController(
    text: '{"node_id":"edge-1","reason":"rotation"}',
  );

  ViproScreenPhase _phase = ViproScreenPhase.loading;
  List<McpToolInvocation> _items = const <McpToolInvocation>[];
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _toolController.dispose();
    _capController.dispose();
    _paramsController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _phase = ViproScreenPhase.loading;
      _errorMessage = null;
    });
    try {
      final res = await widget.client.getJson(F12McpScreen.endpoint);
      final raw = (res['items'] as List<dynamic>? ?? const <dynamic>[])
          .whereType<Map<String, dynamic>>()
          .map(McpToolInvocation.fromJson)
          .toList();
      if (!mounted) return;
      final hasDegraded = raw.any((e) => e.degraded);
      setState(() {
        _items = raw;
        _phase = hasDegraded
            ? ViproScreenPhase.degraded
            : (raw.isEmpty ? ViproScreenPhase.empty : ViproScreenPhase.success);
      });
    } on ViproProdApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _phase = e.isDegraded ? ViproScreenPhase.degraded : ViproScreenPhase.error;
      });
    }
  }

  Future<void> _submit() async {
    final decoded = jsonDecode(_paramsController.text);
    final params = decoded is Map<String, dynamic> ? decoded : <String, dynamic>{};
    await widget.client.postJson(F12McpScreen.endpoint, <String, dynamic>{
      'tool_name': _toolController.text.trim(),
      'capability_token': _capController.text.trim(),
      'params': params,
    }, idempotencyKey: 'ui-f12-${DateTime.now().millisecondsSinceEpoch}');
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('R28-F12: Typed MCP Server'),
        actions: <Widget>[IconButton(icon: const Icon(Icons.refresh), onPressed: _load)],
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            TextField(
              controller: _toolController,
              decoration: const InputDecoration(labelText: 'Tool Name'),
            ),
            TextField(
              controller: _capController,
              decoration: const InputDecoration(labelText: 'Capability Token'),
            ),
            TextField(
              controller: _paramsController,
              decoration: const InputDecoration(labelText: 'Params JSON'),
            ),
            const SizedBox(height: 8),
            ElevatedButton(onPressed: _submit, child: const Text('Invoke Tool')),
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
        return Center(child: Text('Error: ${_errorMessage ?? "Failed to load"}'));
      case ViproScreenPhase.empty:
        return const Center(child: Text('No MCP invocations recorded yet.'));
      case ViproScreenPhase.degraded:
      case ViproScreenPhase.success:
        return Column(
          children: <Widget>[
            if (_phase == ViproScreenPhase.degraded)
              const MaterialBanner(
                content: Text('Degraded mode: OWN-20 MCP gateway unavailable; operating with local policy validation.'),
                actions: <Widget>[SizedBox.shrink()],
              ),
            Expanded(
              child: ListView.builder(
                itemCount: _items.length,
                itemBuilder: (_, idx) {
                  final item = _items[idx];
                  return ListTile(
                    title: Text('${item.toolName} (${item.approvalState})'),
                    subtitle: Text('ID: ${item.invocationId} • v${item.version}'),
                  );
                },
              ),
            ),
          ],
        );
    }
  }
}
