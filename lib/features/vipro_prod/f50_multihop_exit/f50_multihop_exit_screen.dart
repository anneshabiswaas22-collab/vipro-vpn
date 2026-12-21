// Part of #3 (R28-F50)
import 'package:flutter/material.dart';

const String kF50MultihopExitRoute = '/vipro-prod/f50-multihop-exit';
const String kF50ProviderUnavailableCode = 'CORE50_PROVIDER_UNAVAILABLE';

enum F50ViewState { loading, empty, error, degraded, ready }

class F50HopChain {
  const F50HopChain({
    required this.id,
    required this.name,
    required this.entryCountry,
    required this.exitCountry,
    required this.ramOnly,
    required this.active,
    required this.latencyMs,
  });

  final String id;
  final String name;
  final String entryCountry;
  final String exitCountry;
  final bool ramOnly;
  final bool active;
  final int latencyMs;

  F50HopChain copyWith({bool? active, int? latencyMs}) {
    return F50HopChain(
      id: id,
      name: name,
      entryCountry: entryCountry,
      exitCountry: exitCountry,
      ramOnly: ramOnly,
      active: active ?? this.active,
      latencyMs: latencyMs ?? this.latencyMs,
    );
  }
}

class F50MultihopExitScreen extends StatefulWidget {
  const F50MultihopExitScreen({
    super.key,
    this.initialState = F50ViewState.ready,
    this.initialChains = defaultChains,
    this.errorMessage = 'Multi-hop exit orchestrator timed out.',
    this.degradedMessage = 'Exit failover active ($kF50ProviderUnavailableCode). Routing via backup RAM-only chain.',
    this.onRetry,
  });

  static const String routePath = kF50MultihopExitRoute;

  static const List<F50HopChain> defaultChains = [
    F50HopChain(
      id: 'hop-1',
      name: 'nordic-shield',
      entryCountry: 'SE',
      exitCountry: 'CH',
      ramOnly: true,
      active: true,
      latencyMs: 42,
    ),
    F50HopChain(
      id: 'hop-2',
      name: 'alpine-bridge',
      entryCountry: 'CH',
      exitCountry: 'IS',
      ramOnly: true,
      active: false,
      latencyMs: 58,
    ),
    F50HopChain(
      id: 'hop-3',
      name: 'apac-relay',
      entryCountry: 'SG',
      exitCountry: 'JP',
      ramOnly: false,
      active: false,
      latencyMs: 79,
    ),
  ];

  final F50ViewState initialState;
  final List<F50HopChain> initialChains;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F50MultihopExitScreen> createState() => _F50MultihopExitScreenState();
}

class _F50MultihopExitScreenState extends State<F50MultihopExitScreen> {
  late F50ViewState _viewState;
  late List<F50HopChain> _chains;
  bool _ramOnlyFilter = false;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _chains = List<F50HopChain>.from(widget.initialChains);
  }

  List<F50HopChain> get _filteredChains {
    if (!_ramOnlyFilter) return _chains;
    return _chains.where((c) => c.ramOnly).toList();
  }

  F50HopChain? get _activeChain {
    for (final chain in _chains) {
      if (chain.active) return chain;
    }
    return null;
  }

  void _activateChain(String chainId) {
    setState(() {
      _chains = _chains.map((chain) {
        final isSelected = chain.id == chainId;
        if (isSelected) {
          _statusMessage =
              'Active chain switched to ${chain.entryCountry} -> ${chain.exitCountry} '
              '(${chain.name}).';
        }
        return chain.copyWith(active: isSelected);
      }).toList();
    });
  }

  void _triggerFailover() {
    if (_chains.isEmpty) {
      setState(() {
        _statusMessage = 'No multi-hop chains configured for failover.';
      });
      return;
    }
    final nextChain = _chains.firstWhere(
      (c) => !c.active && c.ramOnly,
      orElse: () => _chains.firstWhere((c) => !c.active, orElse: () => _chains.first),
    );
    _activateChain(nextChain.id);
    if (_viewState == F50ViewState.degraded) {
      setState(() {
        _statusMessage =
            'Failover to ${nextChain.entryCountry} -> ${nextChain.exitCountry} '
            'queued ($kF50ProviderUnavailableCode).';
      });
    }
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _chains.isEmpty ? F50ViewState.empty : F50ViewState.ready;
      _statusMessage = 'Multi-hop exit orchestrator refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Multi-Hop Privacy Exit'),
        actions: [
          IconButton(
            key: const Key('f50_refresh_button'),
            tooltip: 'Refresh exit chains',
            onPressed: _viewState == F50ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F50ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f50_degraded_banner'),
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
    final active = _activeChain;
    return Card(
      key: const Key('f50_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Entry -> Exit Orchestrator', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f50_active_route_chip'),
              avatar: const Icon(Icons.route, size: 18),
              label: Text(active != null ? '${active.entryCountry} -> ${active.exitCountry}' : 'No Active Chain'),
            ),
            if (active != null && active.ramOnly)
              const Chip(key: Key('f50_ram_only_badge'), avatar: Icon(Icons.memory, size: 18), label: Text('RAM-Only')),
            if (active != null) Chip(avatar: const Icon(Icons.speed, size: 18), label: Text('${active.latencyMs}ms')),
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
            Text('Failover Controls', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Wrap(
              spacing: 12,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                FilledButton.icon(
                  key: const Key('f50_failover_button'),
                  onPressed: _triggerFailover,
                  icon: const Icon(Icons.alt_route),
                  label: const Text('Failover Exit Chain'),
                ),
                FilterChip(
                  key: const Key('f50_ram_filter_chip'),
                  label: const Text('RAM-Only Only'),
                  selected: _ramOnlyFilter,
                  onSelected: (selected) {
                    setState(() => _ramOnlyFilter = selected);
                  },
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f50_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F50ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f50_loading_indicator')),
          ),
        );
      case F50ViewState.error:
        return Card(
          key: const Key('f50_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load exit chains: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f50_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F50ViewState.empty:
        return const Card(
          key: Key('f50_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No multi-hop privacy exit chains configured.')),
          ),
        );
      case F50ViewState.degraded:
      case F50ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Available Chains', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._filteredChains.map((chain) {
              return Card(
                key: ValueKey('f50_chain_${chain.id}'),
                child: ListTile(
                  leading: Icon(chain.active ? Icons.public : Icons.public_off_outlined),
                  title: Text('${chain.entryCountry} -> ${chain.exitCountry} (${chain.name})'),
                  subtitle: Text(
                    'Mode: ${chain.ramOnly ? 'RAM-Only' : 'Standard'} | '
                    'Latency: ${chain.latencyMs}ms',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f50_activate_${chain.id}'),
                    onPressed: chain.active ? null : () => _activateChain(chain.id),
                    child: Text(chain.active ? 'Active' : 'Activate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
