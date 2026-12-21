// Part of #3 (R28-F48)
import 'package:flutter/material.dart';

const String kF48EphemeralPamRoute = '/vipro-prod/f48-ephemeral-pam';
const String kF48ProviderUnavailableCode = 'CORE48_PROVIDER_UNAVAILABLE';

enum F48ViewState { loading, empty, error, degraded, ready }

class F48PamSession {
  const F48PamSession({
    required this.id,
    required this.target,
    required this.protocol,
    required this.principal,
    required this.ttlMinutes,
    required this.auditStatus,
    required this.active,
  });

  final String id;
  final String target;
  final String protocol;
  final String principal;
  final int ttlMinutes;
  final String auditStatus;
  final bool active;

  F48PamSession copyWith({int? ttlMinutes, String? auditStatus, bool? active}) {
    return F48PamSession(
      id: id,
      target: target,
      protocol: protocol,
      principal: principal,
      ttlMinutes: ttlMinutes ?? this.ttlMinutes,
      auditStatus: auditStatus ?? this.auditStatus,
      active: active ?? this.active,
    );
  }
}

class F48EphemeralPamScreen extends StatefulWidget {
  const F48EphemeralPamScreen({
    super.key,
    this.initialState = F48ViewState.ready,
    this.initialSessions = defaultSessions,
    this.initialCertTtlMinutes = 30,
    this.errorMessage = 'Ephemeral SSH/K8s CA signer unavailable.',
    this.degradedMessage = 'PAM signer offline ($kF48ProviderUnavailableCode). Active certs continue until TTL expiry.',
    this.onRetry,
  });

  static const String routePath = kF48EphemeralPamRoute;

  static const List<F48PamSession> defaultSessions = [
    F48PamSession(
      id: 'pam-1',
      target: 'prod-bastion-eu-01',
      protocol: 'ssh',
      principal: 'sre-oncall',
      ttlMinutes: 28,
      auditStatus: 'recording',
      active: true,
    ),
    F48PamSession(
      id: 'pam-2',
      target: 'k8s-core-fra-01',
      protocol: 'k8s',
      principal: 'cluster-auditor',
      ttlMinutes: 19,
      auditStatus: 'recording',
      active: true,
    ),
    F48PamSession(
      id: 'pam-3',
      target: 'db-gateway-sgp-02',
      protocol: 'ssh',
      principal: 'dba-breakglass',
      ttlMinutes: 0,
      auditStatus: 'sealed',
      active: false,
    ),
  ];

  final F48ViewState initialState;
  final List<F48PamSession> initialSessions;
  final int initialCertTtlMinutes;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F48EphemeralPamScreen> createState() => _F48EphemeralPamScreenState();
}

class _F48EphemeralPamScreenState extends State<F48EphemeralPamScreen> {
  late F48ViewState _viewState;
  late List<F48PamSession> _sessions;
  late int _certTtlMinutes;
  String _protocolFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _sessions = List<F48PamSession>.from(widget.initialSessions);
    _certTtlMinutes = widget.initialCertTtlMinutes;
  }

  List<F48PamSession> get _filteredSessions {
    if (_protocolFilter == 'all') return _sessions;
    return _sessions.where((s) => s.protocol == _protocolFilter).toList();
  }

  int get _activeCount => _sessions.where((s) => s.active).length;

  int get _recordingCount => _sessions.where((s) => s.auditStatus == 'recording').length;

  void _issueEphemeralCert() {
    final nextIndex = _sessions.length + 1;
    final newSession = F48PamSession(
      id: 'pam-$nextIndex',
      target: 'k8s-edge-zrh-0$nextIndex',
      protocol: 'k8s',
      principal: 'operator-jit',
      ttlMinutes: _certTtlMinutes,
      auditStatus: 'recording',
      active: true,
    );
    setState(() {
      _sessions = [newSession, ..._sessions];
      _statusMessage = _viewState == F48ViewState.degraded
          ? 'Cert request queued ($kF48ProviderUnavailableCode).'
          : 'Issued ${_certTtlMinutes}m ephemeral cert for ${newSession.target}.';
    });
  }

  void _revokeSession(String sessionId) {
    setState(() {
      _sessions = _sessions.map((session) {
        if (session.id != sessionId) return session;
        final next = !session.active;
        _statusMessage = next
            ? 'Renewed cert for ${session.target} (${_certTtlMinutes}m TTL).'
            : 'Revoked cert and sealed asciicast for ${session.target}.';
        return session.copyWith(
          active: next,
          ttlMinutes: next ? _certTtlMinutes : 0,
          auditStatus: next ? 'recording' : 'sealed',
        );
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _sessions.isEmpty ? F48ViewState.empty : F48ViewState.ready;
      _statusMessage = 'PAM certificate signer state refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Zero-Trust Ephemeral PAM'),
        actions: [
          IconButton(
            key: const Key('f48_refresh_button'),
            tooltip: 'Refresh PAM sessions',
            onPressed: _viewState == F48ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F48ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f48_degraded_banner'),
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
      key: const Key('f48_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('SSH & K8s Ephemeral CA', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f48_ttl_chip'),
              avatar: const Icon(Icons.timer_outlined, size: 18),
              label: Text('Default TTL ${_certTtlMinutes}m'),
            ),
            Chip(avatar: const Icon(Icons.terminal, size: 18), label: Text('$_activeCount Active')),
            Chip(
              avatar: const Icon(Icons.fiber_manual_record, size: 16),
              label: Text('$_recordingCount Asciicast Live'),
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
            Text('Certificate Issuance', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Wrap(
              spacing: 12,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                FilledButton.icon(
                  key: const Key('f48_issue_cert_button'),
                  onPressed: _issueEphemeralCert,
                  icon: const Icon(Icons.verified_user),
                  label: const Text('Issue Ephemeral Cert'),
                ),
                DropdownButton<int>(
                  key: const Key('f48_ttl_dropdown'),
                  value: _certTtlMinutes,
                  items: const [
                    DropdownMenuItem(value: 15, child: Text('TTL: 15m')),
                    DropdownMenuItem(value: 30, child: Text('TTL: 30m')),
                    DropdownMenuItem(value: 60, child: Text('TTL: 60m')),
                  ],
                  onChanged: (value) {
                    if (value != null) {
                      setState(() => _certTtlMinutes = value);
                    }
                  },
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f48_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F48ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f48_loading_indicator')),
          ),
        );
      case F48ViewState.error:
        return Card(
          key: const Key('f48_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load PAM state: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f48_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F48ViewState.empty:
        return const Card(
          key: Key('f48_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No active ephemeral SSH or Kubernetes sessions.')),
          ),
        );
      case F48ViewState.degraded:
      case F48ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Audit Sessions', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f48_protocol_filter'),
                  value: _protocolFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'ssh', child: Text('SSH')),
                    DropdownMenuItem(value: 'k8s', child: Text('K8s')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _protocolFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredSessions.map((session) {
              return Card(
                key: ValueKey('f48_session_${session.id}'),
                child: ListTile(
                  leading: Icon(session.protocol == 'ssh' ? Icons.terminal : Icons.hub_outlined),
                  title: Text(session.target),
                  subtitle: Text(
                    'Principal: ${session.principal} | TTL: ${session.ttlMinutes}m | '
                    'Asciicast: ${session.auditStatus}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f48_toggle_${session.id}'),
                    onPressed: () => _revokeSession(session.id),
                    child: Text(session.active ? 'Revoke' : 'Renew'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
