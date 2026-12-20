// Part of #2 (R28-F26), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF26EmailEdgeSlug = 'r25-branded-email-edge-inbound-reply-pipe';
const String kF26EmailEdgeEndpoint = '/api/v2/vipro_vpn/r25-branded-email-edge-inbound-reply-pipe';
const String kF26ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF26EmailEdgeFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF26EmailEdgeSlug,
      title: 'Branded Email Edge & Inbound Reply Pipe',
      endpoint: kF26EmailEdgeEndpoint,
      builder: (_) => const F26EmailEdgeScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, success }

class F26EmailEdgeScreen extends StatefulWidget {
  const F26EmailEdgeScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F26EmailEdgeScreen> createState() => _F26EmailEdgeScreenState();
}

class _F26EmailEdgeScreenState extends State<F26EmailEdgeScreen> {
  late final ViproProdClient _client;
  final TextEditingController _recipientController = TextEditingController();
  final TextEditingController _subjectController = TextEditingController();
  final TextEditingController _bodyController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _brandAlias = 'support@vipro.vpn';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _messages = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadMessages();
  }

  @override
  void dispose() {
    _recipientController.dispose();
    _subjectController.dispose();
    _bodyController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF26ProviderUnavailableCode ||
        providerCode == kF26ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadMessages() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF26EmailEdgeEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['messages'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Email edge provider unavailable ($kF26ProviderUnavailableCode). Inbound replies are spooled.')
            : null;
        _messages = items;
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

  Future<void> _sendMessage() async {
    final recipient = _recipientController.text.trim();
    final subject = _subjectController.text.trim();
    final body = _bodyController.text.trim();
    if (recipient.isEmpty || subject.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both recipient and subject before sending.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f26-email-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF26EmailEdgeEndpoint, {
        'from_alias': _brandAlias,
        'to': recipient,
        'subject': subject,
        'body': body,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'from_alias': _brandAlias,
        'to': recipient,
        'subject': subject,
        'status': response['status'] ?? (degraded ? 'queued' : 'delivered'),
        'direction': 'outbound',
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'Provider unavailable ($kF26ProviderUnavailableCode). Message queued for retry.')
            : _degradedMessage;
        _messages = [created, ..._messages];
        _viewState = _ViewState.success;
        _recipientController.clear();
        _subjectController.clear();
        _bodyController.clear();
        _statusMessage = degraded
            ? 'Email queued in degraded mode ($kF26ProviderUnavailableCode).'
            : 'Sent "$subject" to $recipient.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Send failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredMessages {
    if (_statusFilter == 'all') return _messages;
    return _messages.where((msg) {
      final status = msg['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Branded Email Edge'),
        actions: [
          IconButton(
            key: const Key('f26_refresh_button'),
            tooltip: 'Refresh email pipe',
            onPressed: _viewState == _ViewState.loading ? null : _loadMessages,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f26_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF26ProviderUnavailableCode',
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
                  Text('Send Branded Message', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f26_alias_dropdown'),
                    value: _brandAlias,
                    decoration: const InputDecoration(labelText: 'Sender Alias', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'support@vipro.vpn', child: Text('support@vipro.vpn')),
                      DropdownMenuItem(value: 'security@vipro.vpn', child: Text('security@vipro.vpn')),
                      DropdownMenuItem(value: 'billing@vipro.vpn', child: Text('billing@vipro.vpn')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _brandAlias = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f26_recipient_input'),
                    controller: _recipientController,
                    decoration: const InputDecoration(
                      labelText: 'Recipient Email',
                      hintText: 'customer@example.com',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f26_subject_input'),
                    controller: _subjectController,
                    decoration: const InputDecoration(
                      labelText: 'Subject',
                      hintText: 'VPN Tunnel Diagnostics',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f26_body_input'),
                    controller: _bodyController,
                    minLines: 2,
                    maxLines: 4,
                    decoration: const InputDecoration(labelText: 'Message Body', border: OutlineInputBorder()),
                  ),
                  const SizedBox(height: 12),
                  FilledButton.icon(
                    key: const Key('f26_send_button'),
                    onPressed: _isSubmitting ? null : _sendMessage,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.send),
                    label: Text(_isSubmitting ? 'Sending...' : 'Send Email'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f26_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Inbound & Outbound Pipe', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f26_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  DropdownMenuItem(value: 'delivered', child: Text('Delivered')),
                  DropdownMenuItem(value: 'inbound_reply', child: Text('Inbound Reply')),
                  DropdownMenuItem(value: 'bounced', child: Text('Bounced')),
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
            child: CircularProgressIndicator(key: Key('f26_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f26_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load email pipe: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f26_retry_button'),
                  onPressed: _loadMessages,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f26_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No email edge messages yet. Send a branded message above.')),
          ),
        );
      case _ViewState.success:
        final items = _filteredMessages;
        if (items.isEmpty) {
          return const Card(
            key: Key('f26_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No messages match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((msg) {
            final subject = msg['subject']?.toString() ?? '(No subject)';
            final to = msg['to']?.toString() ?? msg['from']?.toString() ?? 'unknown';
            final alias = msg['from_alias']?.toString() ?? 'support@vipro.vpn';
            final status = msg['status']?.toString() ?? 'queued';
            return Card(
              key: ValueKey('f26_msg_${msg['id'] ?? subject}'),
              child: ListTile(
                leading: const Icon(Icons.mail_outline),
                title: Text(subject),
                subtitle: Text('Alias: $alias | Party: $to'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
