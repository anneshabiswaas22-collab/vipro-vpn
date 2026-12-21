// Part of #3 (R28-F53)
import 'package:flutter/material.dart';

const String kF53KillSwitchRoute = '/vipro-prod/f53-kill-switch';
const String kF53ProviderUnavailableCode = 'CORE53_PROVIDER_UNAVAILABLE';

enum F53ViewState { loading, empty, error, degraded, ready }

class F53SealRule {
  const F53SealRule({
    required this.id,
    required this.backend,
    required this.interfaceName,
    required this.sealed,
    required this.lastAuditStatus,
  });

  final String id;
  final String backend;
  final String interfaceName;
  final bool sealed;
  final String lastAuditStatus;

  F53SealRule copyWith({bool? sealed, String? lastAuditStatus}) {
    return F53SealRule(
      id: id,
      backend: backend,
      interfaceName: interfaceName,
      sealed: sealed ?? this.sealed,
      lastAuditStatus: lastAuditStatus ?? this.lastAuditStatus,
    );
  }
}

class F53KillSwitchScreen extends StatefulWidget {
  const F53KillSwitchScreen({
    super.key,
    this.initialState = F53ViewState.ready,
    this.initialRules = defaultRules,
    this.initialLeakAudit = 'Clean (0 IPv6 / 0 DNS leaks)',
    this.errorMessage = 'Kernel firewall hook query failed.',
    this.degradedMessage =
        'Firewall telemetry offline ($kF53ProviderUnavailableCode). Showing last verified seal state.',
    this.onRetry,
  });

  static const String routePath = kF53KillSwitchRoute;

  static const List<F53SealRule> defaultRules = [
    F53SealRule(id: 'rule-1', backend: 'nftables', interfaceName: 'wg0', sealed: true, lastAuditStatus: 'pass'),
    F53SealRule(id: 'rule-2', backend: 'pf', interfaceName: 'utun4', sealed: true, lastAuditStatus: 'pass'),
    F53SealRule(id: 'rule-3', backend: 'wfp', interfaceName: 'ViproTun', sealed: true, lastAuditStatus: 'pass'),
  ];

  final F53ViewState initialState;
  final List<F53SealRule> initialRules;
  final String initialLeakAudit;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F53KillSwitchScreen> createState() => _F53KillSwitchScreenState();
}

class _F53KillSwitchScreenState extends State<F53KillSwitchScreen> {
  late F53ViewState _viewState;
  late List<F53SealRule> _rules;
  late String _leakAuditStatus;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _rules = List<F53SealRule>.from(widget.initialRules);
    _leakAuditStatus = widget.initialLeakAudit;
  }

  int get _sealedCount => _rules.where((rule) => rule.sealed).length;

  bool get _allSealed => _rules.isNotEmpty && _sealedCount == _rules.length;

  void _runLeakAudit() {
    setState(() {
      if (_allSealed) {
        _leakAuditStatus = 'Passed: 0 IPv6 / 0 DNS leaks';
        _statusMessage = _viewState == F53ViewState.degraded
            ? 'Local leak probe passed ($kF53ProviderUnavailableCode).'
            : 'IPv6 and DNS leak audit passed.';
      } else {
        _leakAuditStatus = 'Warning: unsealed interface detected';
        _statusMessage = 'Seal all kernel rules before relying on leak audit.';
      }
      _rules = _rules.map((rule) {
        return rule.copyWith(lastAuditStatus: rule.sealed ? 'pass' : 'warn');
      }).toList();
    });
  }

  void _toggleRuleSeal(String ruleId) {
    setState(() {
      _rules = _rules.map((rule) {
        if (rule.id != ruleId) return rule;
        final next = !rule.sealed;
        _statusMessage = next
            ? '${rule.backend} (${rule.interfaceName}) sealed.'
            : '${rule.backend} (${rule.interfaceName}) unsealed.';
        return rule.copyWith(sealed: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _rules.isEmpty ? F53ViewState.empty : F53ViewState.ready;
      _statusMessage = 'Kernel kill switch state refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Kernel Kill Switch & Leak Audit'),
        actions: [
          IconButton(
            key: const Key('f53_refresh_button'),
            tooltip: 'Refresh kill switch rules',
            onPressed: _viewState == F53ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F53ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f53_degraded_banner'),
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
      key: const Key('f53_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Kernel Seal Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f53_seal_chip'),
              avatar: Icon(_allSealed ? Icons.verified_user : Icons.gpp_maybe_outlined, size: 18),
              label: Text('$_sealedCount/${_rules.length} Sealed'),
            ),
            Chip(
              key: const Key('f53_audit_chip'),
              avatar: const Icon(Icons.radar, size: 18),
              label: Text(_leakAuditStatus),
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
            Text('Leak Verification', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f53_leak_test_button'),
              onPressed: _runLeakAudit,
              icon: const Icon(Icons.security),
              label: const Text('Run IPv6/DNS Leak Test'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f53_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F53ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f53_loading_indicator')),
          ),
        );
      case F53ViewState.error:
        return Card(
          key: const Key('f53_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load kill switch state: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f53_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F53ViewState.empty:
        return const Card(
          key: Key('f53_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No kernel firewall seal rules registered.')),
          ),
        );
      case F53ViewState.degraded:
      case F53ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Firewall Backends', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._rules.map((rule) {
              return Card(
                key: ValueKey('f53_rule_${rule.id}'),
                child: ListTile(
                  leading: Icon(rule.sealed ? Icons.lock : Icons.lock_open_outlined),
                  title: Text('${rule.backend} (${rule.interfaceName})'),
                  subtitle: Text(
                    'Seal: ${rule.sealed ? 'sealed' : 'open'} | '
                    'Audit: ${rule.lastAuditStatus}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f53_toggle_${rule.id}'),
                    onPressed: () => _toggleRuleSeal(rule.id),
                    child: Text(rule.sealed ? 'Unseal' : 'Seal'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
