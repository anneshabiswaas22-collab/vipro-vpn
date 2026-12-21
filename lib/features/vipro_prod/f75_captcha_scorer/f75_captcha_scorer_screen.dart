// Part of #3 (R28-F75)
import 'package:flutter/material.dart';

const String kF75CaptchaScorerRoute = '/vipro-prod/f75-captcha-scorer';
const String kF75ProviderUnavailableCode = 'CORE75_PROVIDER_UNAVAILABLE';

enum F75ViewState { loading, empty, error, degraded, ready }

class F75ExitScoreEntry {
  const F75ExitScoreEntry({
    required this.id,
    required this.exitNode,
    required this.cleanlinessScore,
    required this.challengeRate,
    required this.quarantined,
  });

  final String id;
  final String exitNode;
  final int cleanlinessScore;
  final String challengeRate;
  final bool quarantined;

  F75ExitScoreEntry copyWith({String? exitNode, int? cleanlinessScore, String? challengeRate, bool? quarantined}) {
    return F75ExitScoreEntry(
      id: id,
      exitNode: exitNode ?? this.exitNode,
      cleanlinessScore: cleanlinessScore ?? this.cleanlinessScore,
      challengeRate: challengeRate ?? this.challengeRate,
      quarantined: quarantined ?? this.quarantined,
    );
  }
}

class F75CaptchaScorerScreen extends StatefulWidget {
  const F75CaptchaScorerScreen({
    super.key,
    this.initialState = F75ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialQuarantineThreshold = 70,
    this.initialAutoQuarantine = true,
    this.errorMessage = 'Exit-node captcha scoring feed did not respond.',
    this.degradedMessage = 'Captcha scorer offline ($kF75ProviderUnavailableCode). Showing cached cleanliness scores.',
    this.onRetry,
  });

  static const String routePath = kF75CaptchaScorerRoute;

  static const List<F75ExitScoreEntry> defaultEntries = [
    F75ExitScoreEntry(
      id: 'exit-01',
      exitNode: 'sgp-exit-01',
      cleanlinessScore: 92,
      challengeRate: '0.8%',
      quarantined: false,
    ),
    F75ExitScoreEntry(
      id: 'exit-02',
      exitNode: 'fra-exit-04',
      cleanlinessScore: 76,
      challengeRate: '3.4%',
      quarantined: false,
    ),
    F75ExitScoreEntry(
      id: 'exit-03',
      exitNode: 'iad-exit-09',
      cleanlinessScore: 54,
      challengeRate: '14.2%',
      quarantined: true,
    ),
  ];

  final F75ViewState initialState;
  final List<F75ExitScoreEntry> initialEntries;
  final int initialQuarantineThreshold;
  final bool initialAutoQuarantine;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F75CaptchaScorerScreen> createState() => _F75CaptchaScorerScreenState();
}

class _F75CaptchaScorerScreenState extends State<F75CaptchaScorerScreen> {
  late F75ViewState _viewState;
  late List<F75ExitScoreEntry> _entries;
  late int _quarantineThreshold;
  late bool _autoQuarantine;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F75ExitScoreEntry>.from(widget.initialEntries);
    _quarantineThreshold = widget.initialQuarantineThreshold;
    _autoQuarantine = widget.initialAutoQuarantine;
  }

  int get _averageCleanlinessScore {
    if (_entries.isEmpty) return 0;
    final total = _entries.fold<int>(0, (sum, entry) => sum + entry.cleanlinessScore);
    return (total / _entries.length).round();
  }

  void _toggleAutoQuarantine(bool enabled) {
    setState(() {
      _autoQuarantine = enabled;
      _statusMessage = enabled
          ? 'Automatic quarantine enabled below threshold $_quarantineThreshold.'
          : 'Automatic exit-node quarantine paused.';
    });
  }

  void _raiseThreshold() {
    final nextThreshold = (_quarantineThreshold + 5).clamp(0, 100);
    setState(() {
      _quarantineThreshold = nextThreshold;
      _statusMessage = _viewState == F75ViewState.degraded
          ? 'Queued threshold update locally ($kF75ProviderUnavailableCode).'
          : 'Quarantine threshold raised to $nextThreshold.';
    });
  }

  void _quarantineExit(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Quarantined exit node ${entry.exitNode}.';
        return entry.copyWith(quarantined: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F75ViewState.empty : F75ViewState.ready;
      _statusMessage = 'Exit-node captcha scores refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Automated Exit-Node Captcha Scorer'),
        actions: [
          IconButton(
            key: const Key('f75_refresh_button'),
            tooltip: 'Refresh captcha scores',
            onPressed: _viewState == F75ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F75ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f75_degraded_banner'),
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
      key: const Key('f75_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Exit Cleanliness Summary', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f75_score_chip'),
              avatar: const Icon(Icons.verified_outlined, size: 18),
              label: Text('Avg Cleanliness: $_averageCleanlinessScore'),
            ),
            Chip(
              key: const Key('f75_threshold_chip'),
              avatar: const Icon(Icons.tune_outlined, size: 18),
              label: Text('Threshold: $_quarantineThreshold'),
            ),
            Chip(
              key: const Key('f75_auto_quarantine_chip'),
              avatar: Icon(_autoQuarantine ? Icons.gpp_good_outlined : Icons.gpp_maybe_outlined, size: 18),
              label: Text(_autoQuarantine ? 'Auto-Quarantine On' : 'Auto-Quarantine Off'),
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
            Text('Quarantine Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f75_auto_quarantine_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Quarantine Low-Score Exits'),
              subtitle: const Text('Remove exit nodes from rotation below the cleanliness limit'),
              value: _autoQuarantine,
              onChanged: _toggleAutoQuarantine,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f75_raise_threshold_button'),
              onPressed: _raiseThreshold,
              icon: const Icon(Icons.trending_up),
              label: const Text('Raise Quarantine Threshold (+5)'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f75_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F75ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f75_loading_indicator')),
          ),
        );
      case F75ViewState.error:
        return Card(
          key: const Key('f75_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load captcha scores: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f75_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F75ViewState.empty:
        return const Card(
          key: Key('f75_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No exit-node captcha scores available.')),
          ),
        );
      case F75ViewState.degraded:
      case F75ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Scored Exit Nodes', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f75_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.quarantined ? Icons.block : Icons.health_and_safety_outlined),
                  title: Text('${entry.exitNode} - Score ${entry.cleanlinessScore}'),
                  subtitle: Text('Challenge rate: ${entry.challengeRate}'),
                  trailing: OutlinedButton(
                    key: Key('f75_quarantine_${entry.id}'),
                    onPressed: entry.quarantined ? null : () => _quarantineExit(entry.id),
                    child: Text(entry.quarantined ? 'Quarantined' : 'Quarantine'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
