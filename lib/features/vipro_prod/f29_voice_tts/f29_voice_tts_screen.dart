// Part of #2 (R28-F29), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String kF29VoiceTtsSlug = 'r02-multilingual-tts-r10-voice-command-mode';
const String kF29VoiceTtsRoute = '/vipro-prod/f29-voice-tts';
const String kF29VoiceTtsEndpoint = '/api/v2/vipro_vpn/r02-multilingual-tts-r10-voice-command-mode';
const String kF29ProviderUnavailableCode = 'OWN18_PROVIDER_UNAVAILABLE';

void registerF29VoiceTtsFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      slug: kF29VoiceTtsSlug,
      title: 'R02 Multilingual TTS & R10 Voice Command Mode',
      endpoint: kF29VoiceTtsEndpoint,
      builder: (_) => const F29VoiceTtsScreen(),
    ),
  );
}

enum _ViewState { loading, empty, error, ready }

class F29VoiceTtsScreen extends StatefulWidget {
  const F29VoiceTtsScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F29VoiceTtsScreen> createState() => _F29VoiceTtsScreenState();
}

class _F29VoiceTtsScreenState extends State<F29VoiceTtsScreen> {
  late final ViproProdClient _client;
  final TextEditingController _utteranceController = TextEditingController();
  final TextEditingController _voiceProfileController = TextEditingController();

  _ViewState _viewState = _ViewState.loading;
  bool _isSubmitting = false;
  bool _isDegraded = false;
  bool _voiceCommandEnabled = true;
  String? _degradedMessage;
  String? _errorMessage;
  String? _statusMessage;
  String _locale = 'en-US';
  String _statusFilter = 'all';
  int _submissionSeq = 1;
  List<Map<String, dynamic>> _jobs = const [];

  @override
  void initState() {
    super.initState();
    _client = widget.client ?? ViproProdClient.defaultLocal();
    _loadVoiceJobs();
  }

  @override
  void dispose() {
    _utteranceController.dispose();
    _voiceProfileController.dispose();
    super.dispose();
  }

  bool _containsDegradedCode(Map<String, dynamic> payload) {
    final code = payload['error_code']?.toString() ?? payload['code']?.toString() ?? '';
    final status = payload['status']?.toString() ?? '';
    final providerCode = payload['provider_status']?.toString() ?? '';
    return code == kF29ProviderUnavailableCode ||
        providerCode == kF29ProviderUnavailableCode ||
        status.toLowerCase() == 'degraded';
  }

  Future<void> _loadVoiceJobs() async {
    setState(() {
      _viewState = _ViewState.loading;
      _errorMessage = null;
    });
    try {
      final response = await _client.getJson(kF29VoiceTtsEndpoint);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final rawItems = response['items'] ?? response['voice_jobs'] ?? const [];
      final items = rawItems is List
          ? rawItems.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
          : <Map<String, dynamic>>[];
      setState(() {
        _isDegraded = degraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'TTS synthesizer unavailable ($kF29ProviderUnavailableCode). Falling back to text output.')
            : null;
        _jobs = items;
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

  Future<void> _synthesizeSpeech() async {
    final utterance = _utteranceController.text.trim();
    final voiceProfile = _voiceProfileController.text.trim();
    if (utterance.isEmpty) {
      setState(() {
        _statusMessage = 'Enter text or a voice command transcript before synthesizing.';
      });
      return;
    }
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });
    final idempotencyKey = 'f29-tts-${_submissionSeq++}';
    try {
      final response = await _client.postJson(kF29VoiceTtsEndpoint, {
        'locale': _locale,
        'text': utterance,
        'voice_profile': voiceProfile.isEmpty ? 'default' : voiceProfile,
        'command_mode': _voiceCommandEnabled,
      }, idempotencyKey: idempotencyKey);
      if (!mounted) return;
      final degraded = _containsDegradedCode(response);
      final created = <String, dynamic>{
        'id': response['id'] ?? idempotencyKey,
        'text': utterance,
        'locale': _locale,
        'mode': _voiceCommandEnabled ? 'command' : 'tts_only',
        'status': response['status'] ?? (degraded ? 'queued' : 'synthesized'),
      };
      setState(() {
        _isDegraded = degraded || _isDegraded;
        _degradedMessage = degraded
            ? (response['message']?.toString() ??
                  'TTS backend unavailable ($kF29ProviderUnavailableCode). Job queued for retry.')
            : _degradedMessage;
        _jobs = [created, ..._jobs];
        _viewState = _ViewState.ready;
        _utteranceController.clear();
        _voiceProfileController.clear();
        _statusMessage = degraded
            ? 'Voice job queued in degraded mode ($kF29ProviderUnavailableCode).'
            : 'Synthesized "$_locale" utterance.';
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Synthesis failed: $error';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isSubmitting = false;
        });
      }
    }
  }

  List<Map<String, dynamic>> get _filteredJobs {
    if (_statusFilter == 'all') return _jobs;
    return _jobs.where((job) {
      final status = job['status']?.toString().toLowerCase() ?? '';
      return status == _statusFilter;
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Multilingual TTS & Voice'),
        actions: [
          IconButton(
            key: const Key('f29_refresh_button'),
            tooltip: 'Refresh voice jobs',
            onPressed: _viewState == _ViewState.loading ? null : _loadVoiceJobs,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_isDegraded)
            Container(
              key: const Key('f29_degraded_banner'),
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
                      _degradedMessage ?? 'Degraded mode: $kF29ProviderUnavailableCode',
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
                  Text('Synthesize & Command Dispatch', style: theme.textTheme.titleMedium),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    key: const Key('f29_locale_dropdown'),
                    value: _locale,
                    decoration: const InputDecoration(labelText: 'Language / Locale', border: OutlineInputBorder()),
                    items: const [
                      DropdownMenuItem(value: 'en-US', child: Text('English (en-US)')),
                      DropdownMenuItem(value: 'hi-IN', child: Text('Hindi (hi-IN)')),
                      DropdownMenuItem(value: 'fa-IR', child: Text('Persian (fa-IR)')),
                      DropdownMenuItem(value: 'zh-CN', child: Text('Chinese (zh-CN)')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _locale = value);
                    },
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f29_utterance_input'),
                    controller: _utteranceController,
                    minLines: 2,
                    maxLines: 4,
                    decoration: const InputDecoration(
                      labelText: 'Utterance / Command Text',
                      hintText: 'Connect to fastest sovereign tunnel',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('f29_voice_profile_input'),
                    controller: _voiceProfileController,
                    decoration: const InputDecoration(
                      labelText: 'Voice Profile (Optional)',
                      hintText: 'neural-neutral-v1',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  SwitchListTile(
                    key: const Key('f29_command_mode_switch'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Enable R10 Voice Command Mode'),
                    value: _voiceCommandEnabled,
                    onChanged: (value) => setState(() => _voiceCommandEnabled = value),
                  ),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    key: const Key('f29_synthesize_button'),
                    onPressed: _isSubmitting ? null : _synthesizeSpeech,
                    icon: _isSubmitting
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.record_voice_over_outlined),
                    label: Text(_isSubmitting ? 'Synthesizing...' : 'Synthesize & Dispatch'),
                  ),
                  if (_statusMessage != null) ...[
                    const SizedBox(height: 8),
                    Text(_statusMessage!, key: const Key('f29_status_message')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: Text('Voice & TTS Queue', style: theme.textTheme.titleMedium)),
              DropdownButton<String>(
                key: const Key('f29_filter_dropdown'),
                value: _statusFilter,
                items: const [
                  DropdownMenuItem(value: 'all', child: Text('All')),
                  DropdownMenuItem(value: 'synthesized', child: Text('Synthesized')),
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
            child: CircularProgressIndicator(key: Key('f29_loading_indicator')),
          ),
        );
      case _ViewState.error:
        return Card(
          key: const Key('f29_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load voice queue: ${_errorMessage ?? 'Unknown error'}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f29_retry_button'),
                  onPressed: _loadVoiceJobs,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _ViewState.empty:
        return const Card(
          key: Key('f29_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No TTS or voice command jobs yet. Enter an utterance above.')),
          ),
        );
      case _ViewState.ready:
        final items = _filteredJobs;
        if (items.isEmpty) {
          return const Card(
            key: Key('f29_filter_empty_state'),
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No voice jobs match the selected status filter.')),
            ),
          );
        }
        return Column(
          children: items.map((job) {
            final text = job['text']?.toString() ?? '(Empty utterance)';
            final locale = job['locale']?.toString() ?? 'en-US';
            final mode = job['mode']?.toString() ?? 'command';
            final status = job['status']?.toString() ?? 'synthesized';
            return Card(
              key: ValueKey('f29_job_${job['id'] ?? text}'),
              child: ListTile(
                leading: const Icon(Icons.graphic_eq),
                title: Text(text),
                subtitle: Text('Locale: $locale | Mode: $mode'),
                trailing: Chip(label: Text(status)),
              ),
            );
          }).toList(),
        );
    }
  }
}
