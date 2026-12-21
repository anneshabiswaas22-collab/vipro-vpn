// Part of #3 (R28-F68)
import 'package:flutter/material.dart';

const String kF68SecretVaultRoute = '/vipro-prod/f68-secret-vault';
const String kF68ProviderUnavailableCode = 'CORE68_PROVIDER_UNAVAILABLE';

enum F68ViewState { loading, empty, error, degraded, ready }

class F68SecretRecord {
  const F68SecretRecord({
    required this.id,
    required this.scopeName,
    required this.cipherSpec,
    required this.rotationDays,
    required this.rotated,
  });

  final String id;
  final String scopeName;
  final String cipherSpec;
  final int rotationDays;
  final bool rotated;

  F68SecretRecord copyWith({String? scopeName, String? cipherSpec, int? rotationDays, bool? rotated}) {
    return F68SecretRecord(
      id: id,
      scopeName: scopeName ?? this.scopeName,
      cipherSpec: cipherSpec ?? this.cipherSpec,
      rotationDays: rotationDays ?? this.rotationDays,
      rotated: rotated ?? this.rotated,
    );
  }
}

class F68SecretVaultScreen extends StatefulWidget {
  const F68SecretVaultScreen({
    super.key,
    this.initialState = F68ViewState.ready,
    this.initialSecrets = defaultSecrets,
    this.initialAutoRotate = true,
    this.initialRotationCadenceDays = 30,
    this.errorMessage = 'Encrypted team secret vault failed to respond.',
    this.degradedMessage = 'Secret vault provider offline ($kF68ProviderUnavailableCode). Showing cached metadata.',
    this.onRetry,
  });

  static const String routePath = kF68SecretVaultRoute;

  static const List<F68SecretRecord> defaultSecrets = [
    F68SecretRecord(
      id: 'sec-01',
      scopeName: 'team/prod-gateway',
      cipherSpec: 'AES-256-GCM',
      rotationDays: 30,
      rotated: false,
    ),
    F68SecretRecord(
      id: 'sec-02',
      scopeName: 'team/relay-signing',
      cipherSpec: 'AES-256-GCM',
      rotationDays: 14,
      rotated: false,
    ),
    F68SecretRecord(
      id: 'sec-03',
      scopeName: 'team/audit-export',
      cipherSpec: 'AES-256-GCM',
      rotationDays: 7,
      rotated: true,
    ),
  ];

  final F68ViewState initialState;
  final List<F68SecretRecord> initialSecrets;
  final bool initialAutoRotate;
  final int initialRotationCadenceDays;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F68SecretVaultScreen> createState() => _F68SecretVaultScreenState();
}

class _F68SecretVaultScreenState extends State<F68SecretVaultScreen> {
  late F68ViewState _viewState;
  late List<F68SecretRecord> _secrets;
  late bool _autoRotate;
  late int _rotationCadenceDays;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _secrets = List<F68SecretRecord>.from(widget.initialSecrets);
    _autoRotate = widget.initialAutoRotate;
    _rotationCadenceDays = widget.initialRotationCadenceDays;
  }

  void _toggleAutoRotate(bool enabled) {
    setState(() {
      _autoRotate = enabled;
      _statusMessage = enabled
          ? 'Automatic AES-256-GCM key rotation enabled.'
          : 'Automatic AES-256-GCM key rotation disabled.';
    });
  }

  void _tightenCadence() {
    final nextDays = _rotationCadenceDays > 7 ? _rotationCadenceDays - 7 : 7;
    setState(() {
      _rotationCadenceDays = nextDays;
      _statusMessage = _viewState == F68ViewState.degraded
          ? 'Queued rotation cadence update locally ($kF68ProviderUnavailableCode).'
          : 'Rotation cadence set to every $nextDays days.';
    });
  }

  void _rotateSecret(String secretId) {
    setState(() {
      _secrets = _secrets.map((secret) {
        if (secret.id != secretId) return secret;
        _statusMessage = 'Rotated key material for ${secret.scopeName}.';
        return secret.copyWith(rotated: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _secrets.isEmpty ? F68ViewState.empty : F68ViewState.ready;
      _statusMessage = 'Encrypted team secret vault refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Encrypted Team Secret Vault'),
        actions: [
          IconButton(
            key: const Key('f68_refresh_button'),
            tooltip: 'Refresh secret scopes',
            onPressed: _viewState == F68ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F68ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildControlCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f68_degraded_banner'),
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
            child: Text(widget.degradedMessage, style: TextStyle(color: Colors.amber.shade900)),
          ),
        ],
      ),
    );
  }

  Widget _buildSummaryCard(ThemeData theme) {
    return Card(
      key: const Key('f68_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Team Secret Scope Status', style: theme.textTheme.titleMedium),
            const Chip(avatar: Icon(Icons.enhanced_encryption_outlined, size: 18), label: Text('Cipher: AES-256-GCM')),
            Chip(
              key: const Key('f68_cadence_chip'),
              avatar: const Icon(Icons.schedule_outlined, size: 18),
              label: Text('Cadence: ${_rotationCadenceDays}d'),
            ),
            Chip(
              key: const Key('f68_autorotate_chip'),
              avatar: Icon(_autoRotate ? Icons.autorenew : Icons.pause_circle_outline, size: 18),
              label: Text(_autoRotate ? 'Auto-Rotate On' : 'Auto-Rotate Off'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildControlCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Vault Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f68_autorotate_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Rotate Team Secrets'),
              subtitle: const Text('Rotate AES-256-GCM data encryption keys on schedule'),
              value: _autoRotate,
              onChanged: _toggleAutoRotate,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f68_cadence_button'),
              onPressed: _tightenCadence,
              icon: const Icon(Icons.update_outlined),
              label: const Text('Tighten Cadence (-7d)'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f68_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F68ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f68_loading_indicator')),
          ),
        );
      case F68ViewState.error:
        return Card(
          key: const Key('f68_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load secret vault: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f68_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F68ViewState.empty:
        return const Card(
          key: Key('f68_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No encrypted team secrets found.')),
          ),
        );
      case F68ViewState.degraded:
      case F68ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Secret Scopes', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._secrets.map((secret) {
              return Card(
                key: ValueKey('f68_secret_${secret.id}'),
                child: ListTile(
                  leading: Icon(secret.rotated ? Icons.verified_user : Icons.key_outlined),
                  title: Text('${secret.scopeName} - ${secret.cipherSpec}'),
                  subtitle: Text('Rotation cadence: ${secret.rotationDays}d'),
                  trailing: OutlinedButton(
                    key: Key('f68_rotate_${secret.id}'),
                    onPressed: secret.rotated ? null : () => _rotateSecret(secret.id),
                    child: Text(secret.rotated ? 'Rotated' : 'Rotate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
