// Part of #3 (R28-F54)
import 'package:flutter/material.dart';

const String kF54Fido2MfaRoute = '/vipro-prod/f54-fido2-mfa';
const String kF54ProviderUnavailableCode = 'CORE54_PROVIDER_UNAVAILABLE';

enum F54ViewState { loading, empty, error, degraded, ready }

class F54Authenticator {
  const F54Authenticator({
    required this.id,
    required this.label,
    required this.kind,
    required this.bound,
    required this.lastVerified,
  });

  final String id;
  final String label;
  final String kind;
  final bool bound;
  final String lastVerified;

  F54Authenticator copyWith({bool? bound, String? lastVerified}) {
    return F54Authenticator(
      id: id,
      label: label,
      kind: kind,
      bound: bound ?? this.bound,
      lastVerified: lastVerified ?? this.lastVerified,
    );
  }
}

class F54Fido2MfaScreen extends StatefulWidget {
  const F54Fido2MfaScreen({
    super.key,
    this.initialState = F54ViewState.ready,
    this.initialAuthenticators = defaultAuthenticators,
    this.initialCadence = '8h',
    this.errorMessage = 'FIDO2 relying-party attestation service unreachable.',
    this.degradedMessage = 'WebAuthn verifier offline ($kF54ProviderUnavailableCode). Cached passkey policy enforced.',
    this.onRetry,
  });

  static const String routePath = kF54Fido2MfaRoute;

  static const List<F54Authenticator> defaultAuthenticators = [
    F54Authenticator(id: 'auth-1', label: 'YubiKey 5C NFC', kind: 'YubiKey', bound: true, lastVerified: '2h ago'),
    F54Authenticator(id: 'auth-2', label: 'Platform Passkey', kind: 'Passkey', bound: true, lastVerified: '1d ago'),
    F54Authenticator(id: 'auth-3', label: 'Backup Security Key', kind: 'YubiKey', bound: false, lastVerified: 'never'),
  ];

  final F54ViewState initialState;
  final List<F54Authenticator> initialAuthenticators;
  final String initialCadence;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F54Fido2MfaScreen> createState() => _F54Fido2MfaScreenState();
}

class _F54Fido2MfaScreenState extends State<F54Fido2MfaScreen> {
  late F54ViewState _viewState;
  late List<F54Authenticator> _authenticators;
  late String _reauthCadence;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _authenticators = List<F54Authenticator>.from(widget.initialAuthenticators);
    _reauthCadence = widget.initialCadence;
  }

  int get _boundCount => _authenticators.where((item) => item.bound).length;

  void _toggleBinding(String authId) {
    setState(() {
      _authenticators = _authenticators.map((item) {
        if (item.id != authId) return item;
        final next = !item.bound;
        _statusMessage = next ? '${item.label} bound to tunnel MFA.' : '${item.label} revoked from tunnel MFA.';
        return item.copyWith(bound: next, lastVerified: next ? 'just now' : item.lastVerified);
      }).toList();
    });
  }

  void _updateCadence(String? value) {
    if (value == null) return;
    setState(() {
      _reauthCadence = value;
      _statusMessage = _viewState == F54ViewState.degraded
          ? 'Re-auth cadence queued at $value ($kF54ProviderUnavailableCode).'
          : 'Re-auth cadence updated to $value.';
    });
  }

  void _verifySession() {
    setState(() {
      _authenticators = _authenticators.map((item) {
        if (!item.bound) return item;
        return item.copyWith(lastVerified: 'just now');
      }).toList();
      _statusMessage = _boundCount > 0
          ? 'Hardware MFA assertion verified for $_boundCount bound key(s).'
          : 'No bound FIDO2 keys available for verification.';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _authenticators.isEmpty ? F54ViewState.empty : F54ViewState.ready;
      _statusMessage = 'FIDO2 authenticator directory refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Hardware FIDO2 / Passkey MFA'),
        actions: [
          IconButton(
            key: const Key('f54_refresh_button'),
            tooltip: 'Refresh MFA keys',
            onPressed: _viewState == F54ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F54ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f54_degraded_banner'),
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
      key: const Key('f54_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Tunnel MFA Policy', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f54_bound_chip'),
              avatar: const Icon(Icons.key_outlined, size: 18),
              label: Text('$_boundCount/${_authenticators.length} Bound'),
            ),
            Chip(
              key: const Key('f54_cadence_chip'),
              avatar: const Icon(Icons.schedule, size: 18),
              label: Text('Re-auth: $_reauthCadence'),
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
            Text('Re-auth & Verification', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Row(
              children: [
                const Text('Re-auth Cadence: '),
                const SizedBox(width: 8),
                DropdownButton<String>(
                  key: const Key('f54_cadence_dropdown'),
                  value: _reauthCadence,
                  items: const [
                    DropdownMenuItem(value: '1h', child: Text('1h')),
                    DropdownMenuItem(value: '8h', child: Text('8h')),
                    DropdownMenuItem(value: '24h', child: Text('24h')),
                    DropdownMenuItem(value: '7d', child: Text('7d')),
                  ],
                  onChanged: _updateCadence,
                ),
              ],
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f54_verify_button'),
              onPressed: _verifySession,
              icon: const Icon(Icons.fingerprint),
              label: const Text('Verify Hardware MFA'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f54_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F54ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f54_loading_indicator')),
          ),
        );
      case F54ViewState.error:
        return Card(
          key: const Key('f54_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load FIDO2 keys: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f54_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F54ViewState.empty:
        return const Card(
          key: Key('f54_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No YubiKey or passkey authenticators registered.')),
          ),
        );
      case F54ViewState.degraded:
      case F54ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Bound Authenticators', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._authenticators.map((item) {
              return Card(
                key: ValueKey('f54_auth_${item.id}'),
                child: ListTile(
                  leading: Icon(item.bound ? Icons.verified_user : Icons.key_off_outlined),
                  title: Text(item.label),
                  subtitle: Text('Type: ${item.kind} | Verified: ${item.lastVerified}'),
                  trailing: OutlinedButton(
                    key: Key('f54_toggle_${item.id}'),
                    onPressed: () => _toggleBinding(item.id),
                    child: Text(item.bound ? 'Revoke' : 'Bind'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
