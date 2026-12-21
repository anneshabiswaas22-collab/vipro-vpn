// Part of #3 (R28-F80)
import 'package:flutter/material.dart';

const String kF80AutonomousNlEngineRoute = '/vipro-prod/f80-autonomous-nl-engine';
const String kF80ProviderUnavailableCode = 'CORE80_PROVIDER_UNAVAILABLE';

enum F80ViewState { loading, empty, error, degraded, ready }

class F80ExecutionEntry {
  const F80ExecutionEntry({
    required this.id,
    required this.commandIntent,
    required this.executionMode,
    required this.approvalPolicy,
    required this.executed,
  });

  final String id;
  final String commandIntent;
  final String executionMode;
  final String approvalPolicy;
  final bool executed;

  F80ExecutionEntry copyWith({String? commandIntent, String? executionMode, String? approvalPolicy, bool? executed}) {
    return F80ExecutionEntry(
      id: id,
      commandIntent: commandIntent ?? this.commandIntent,
      executionMode: executionMode ?? this.executionMode,
      approvalPolicy: approvalPolicy ?? this.approvalPolicy,
      executed: executed ?? this.executed,
    );
  }
}

class F80AutonomousNlEngineScreen extends StatefulWidget {
  const F80AutonomousNlEngineScreen({
    super.key,
    this.initialState = F80ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialExecutionMode = 'shadow',
    this.initialApprovalPolicy = 'human-in-loop',
    this.initialApprovalRequired = true,
    this.initialAuditLedgerCount = 14,
    this.errorMessage = 'Autonomous NL execution engine did not respond.',
    this.degradedMessage = 'NL engine offline ($kF80ProviderUnavailableCode). Showing cached audit ledger entries.',
    this.onRetry,
  });

  static const String routePath = kF80AutonomousNlEngineRoute;

  static const List<String> availableModes = ['shadow', 'supervised', 'autonomous'];

  static const List<F80ExecutionEntry> defaultEntries = [
    F80ExecutionEntry(
      id: 'exec-01',
      commandIntent: 'Drain degraded exit node eu-west-2',
      executionMode: 'shadow',
      approvalPolicy: 'human-in-loop',
      executed: true,
    ),
    F80ExecutionEntry(
      id: 'exec-02',
      commandIntent: 'Rotate ephemeral peer keys for staging',
      executionMode: 'supervised',
      approvalPolicy: 'dual-control',
      executed: false,
    ),
    F80ExecutionEntry(
      id: 'exec-03',
      commandIntent: 'Throttle egress on suspicious relay',
      executionMode: 'autonomous',
      approvalPolicy: 'auto-guardrail',
      executed: false,
    ),
  ];

  final F80ViewState initialState;
  final List<F80ExecutionEntry> initialEntries;
  final String initialExecutionMode;
  final String initialApprovalPolicy;
  final bool initialApprovalRequired;
  final int initialAuditLedgerCount;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F80AutonomousNlEngineScreen> createState() => _F80AutonomousNlEngineScreenState();
}

class _F80AutonomousNlEngineScreenState extends State<F80AutonomousNlEngineScreen> {
  late F80ViewState _viewState;
  late List<F80ExecutionEntry> _entries;
  late String _activeMode;
  late String _activeApprovalPolicy;
  late bool _approvalRequired;
  late int _auditLedgerCount;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F80ExecutionEntry>.from(widget.initialEntries);
    _activeMode = widget.initialExecutionMode;
    _activeApprovalPolicy = widget.initialApprovalPolicy;
    _approvalRequired = widget.initialApprovalRequired;
    _auditLedgerCount = widget.initialAuditLedgerCount;
  }

  void _toggleApprovalPolicy(bool required) {
    setState(() {
      _approvalRequired = required;
      _activeApprovalPolicy = required ? 'human-in-loop' : 'auto-guardrail';
      _statusMessage = required
          ? 'Human-in-the-loop approval policy enforced.'
          : 'Auto-guardrail approval policy active.';
    });
  }

  void _cycleExecutionMode() {
    final currentIndex = F80AutonomousNlEngineScreen.availableModes.indexOf(_activeMode);
    final nextIndex = (currentIndex + 1) % F80AutonomousNlEngineScreen.availableModes.length;
    final nextMode = F80AutonomousNlEngineScreen.availableModes[nextIndex];
    setState(() {
      _activeMode = nextMode;
      _statusMessage = _viewState == F80ViewState.degraded
          ? 'Queued execution mode change locally ($kF80ProviderUnavailableCode).'
          : 'Execution mode set to $nextMode.';
    });
  }

  void _executeIntent(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _auditLedgerCount += 1;
        _statusMessage = 'Executed intent: ${entry.commandIntent}.';
        return entry.copyWith(executed: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F80ViewState.empty : F80ViewState.ready;
      _statusMessage = 'Autonomous execution ledger refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Autonomous NL AI Execution Engine'),
        actions: [
          IconButton(
            key: const Key('f80_refresh_button'),
            tooltip: 'Refresh execution ledger',
            onPressed: _viewState == F80ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F80ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f80_degraded_banner'),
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
      key: const Key('f80_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Execution Engine Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f80_mode_chip'),
              avatar: const Icon(Icons.play_circle_outline, size: 18),
              label: Text('Mode: $_activeMode'),
            ),
            Chip(
              key: const Key('f80_policy_chip'),
              avatar: Icon(_approvalRequired ? Icons.lock_outline : Icons.lock_open_outlined, size: 18),
              label: Text('Policy: $_activeApprovalPolicy'),
            ),
            Chip(
              key: const Key('f80_ledger_count_chip'),
              avatar: const Icon(Icons.receipt_long_outlined, size: 18),
              label: Text('Audit Ledger: $_auditLedgerCount'),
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
            Text('Execution Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f80_approval_policy_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Require Human-in-the-Loop Approval'),
              subtitle: const Text('Hold autonomous natural-language actions until approved'),
              value: _approvalRequired,
              onChanged: _toggleApprovalPolicy,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f80_cycle_mode_button'),
              onPressed: _cycleExecutionMode,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle Execution Mode'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f80_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F80ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f80_loading_indicator')),
          ),
        );
      case F80ViewState.error:
        return Card(
          key: const Key('f80_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load execution ledger: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f80_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F80ViewState.empty:
        return const Card(
          key: Key('f80_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No autonomous NL execution entries queued.')),
          ),
        );
      case F80ViewState.degraded:
      case F80ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Pending & Audited Intents', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f80_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.executed ? Icons.task_alt_outlined : Icons.terminal_outlined),
                  title: Text('${entry.commandIntent} (${entry.executionMode})'),
                  subtitle: Text('Policy: ${entry.approvalPolicy}'),
                  trailing: OutlinedButton(
                    key: Key('f80_execute_${entry.id}'),
                    onPressed: entry.executed ? null : () => _executeIntent(entry.id),
                    child: Text(entry.executed ? 'Executed' : 'Execute'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
