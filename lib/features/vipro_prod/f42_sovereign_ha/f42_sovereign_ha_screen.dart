// Part of #3 (R28-F42)
import 'package:flutter/material.dart';

const String kF42SovereignHaRoute = '/vipro-prod/f42-sovereign-ha';
const String kF42ProviderUnavailableCode = 'CORE42_PROVIDER_UNAVAILABLE';

enum F42ViewState { loading, empty, error, degraded, ready }

class F42RaftPeer {
  const F42RaftPeer({
    required this.id,
    required this.nodeId,
    required this.region,
    required this.role,
    required this.term,
    required this.healthy,
    required this.lagMs,
  });

  final String id;
  final String nodeId;
  final String region;
  final String role;
  final int term;
  final bool healthy;
  final int lagMs;

  F42RaftPeer copyWith({String? role, int? term, bool? healthy, int? lagMs}) {
    return F42RaftPeer(
      id: id,
      nodeId: nodeId,
      region: region,
      role: role ?? this.role,
      term: term ?? this.term,
      healthy: healthy ?? this.healthy,
      lagMs: lagMs ?? this.lagMs,
    );
  }
}

class F42SovereignHaScreen extends StatefulWidget {
  const F42SovereignHaScreen({
    super.key,
    this.initialState = F42ViewState.ready,
    this.initialPeers = defaultPeers,
    this.initialLeaderTerm = 42,
    this.errorMessage = 'Headscale+ Raft control plane timed out.',
    this.degradedMessage =
        'Raft quorum broker offline ($kF42ProviderUnavailableCode). Showing last committed peer snapshot.',
    this.onRetry,
  });

  static const String routePath = kF42SovereignHaRoute;

  static const List<F42RaftPeer> defaultPeers = [
    F42RaftPeer(
      id: 'peer-1',
      nodeId: 'hs-eu-fra-01',
      region: 'eu-central-1',
      role: 'leader',
      term: 42,
      healthy: true,
      lagMs: 0,
    ),
    F42RaftPeer(
      id: 'peer-2',
      nodeId: 'hs-eu-ams-02',
      region: 'eu-west-1',
      role: 'follower',
      term: 42,
      healthy: true,
      lagMs: 11,
    ),
    F42RaftPeer(
      id: 'peer-3',
      nodeId: 'hs-ap-sgp-03',
      region: 'ap-southeast-1',
      role: 'witness',
      term: 42,
      healthy: true,
      lagMs: 48,
    ),
  ];

  final F42ViewState initialState;
  final List<F42RaftPeer> initialPeers;
  final int initialLeaderTerm;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F42SovereignHaScreen> createState() => _F42SovereignHaScreenState();
}

class _F42SovereignHaScreenState extends State<F42SovereignHaScreen> {
  late F42ViewState _viewState;
  late List<F42RaftPeer> _peers;
  late int _leaderTerm;
  String _roleFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _peers = List<F42RaftPeer>.from(widget.initialPeers);
    _leaderTerm = widget.initialLeaderTerm;
  }

  List<F42RaftPeer> get _filteredPeers {
    if (_roleFilter == 'all') return _peers;
    return _peers.where((peer) => peer.role == _roleFilter).toList();
  }

  int get _healthyCount => _peers.where((peer) => peer.healthy).length;

  bool get _hasQuorum => _peers.isNotEmpty && _healthyCount >= (_peers.length ~/ 2) + 1;

  void _triggerElection() {
    if (_peers.isEmpty) {
      setState(() {
        _statusMessage = 'No Raft peers registered to hold an election.';
      });
      return;
    }
    final healthyFollowers = _peers.where((p) => p.healthy && p.role != 'leader').toList();
    final nextLeaderId = healthyFollowers.isNotEmpty ? healthyFollowers.first.id : _peers.first.id;
    final nextTerm = _leaderTerm + 1;
    setState(() {
      _leaderTerm = nextTerm;
      _peers = _peers.map((peer) {
        if (peer.id == nextLeaderId) {
          return peer.copyWith(role: 'leader', term: nextTerm, lagMs: 0);
        }
        return peer.copyWith(role: peer.role == 'leader' ? 'follower' : peer.role, term: nextTerm);
      }).toList();
      _statusMessage = _viewState == F42ViewState.degraded
          ? 'Step-down queued locally ($kF42ProviderUnavailableCode).'
          : 'Leader election completed for Term $nextTerm.';
    });
  }

  void _togglePeerHealth(String peerId) {
    setState(() {
      _peers = _peers.map((peer) {
        if (peer.id != peerId) return peer;
        final next = !peer.healthy;
        _statusMessage = next ? '${peer.nodeId} rejoined Raft quorum.' : '${peer.nodeId} marked drained from quorum.';
        return peer.copyWith(healthy: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _peers.isEmpty ? F42ViewState.empty : F42ViewState.ready;
      _statusMessage = 'Raft quorum state refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Sovereign HA Control Plane'),
        actions: [
          IconButton(
            key: const Key('f42_refresh_button'),
            tooltip: 'Refresh Raft quorum',
            onPressed: _viewState == F42ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F42ViewState.degraded) _buildDegradedBanner(),
          _buildQuorumSummaryCard(theme),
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
      key: const Key('f42_degraded_banner'),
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

  Widget _buildQuorumSummaryCard(ThemeData theme) {
    return Card(
      key: const Key('f42_quorum_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Headscale+ Raft Quorum', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f42_quorum_chip'),
              avatar: Icon(_hasQuorum ? Icons.verified_outlined : Icons.error_outline, size: 18),
              label: Text(_hasQuorum ? 'Quorum Healthy' : 'Quorum Degraded'),
            ),
            Chip(
              key: const Key('f42_term_chip'),
              avatar: const Icon(Icons.tag, size: 18),
              label: Text('Term $_leaderTerm'),
            ),
            Chip(
              avatar: const Icon(Icons.dns_outlined, size: 18),
              label: Text('$_healthyCount/${_peers.length} Online'),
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
            Text('Quorum Operations', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f42_step_down_button'),
              onPressed: _triggerElection,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Step Down Leader'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f42_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F42ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f42_loading_indicator')),
          ),
        );
      case F42ViewState.error:
        return Card(
          key: const Key('f42_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load Raft state: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f42_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F42ViewState.empty:
        return const Card(
          key: Key('f42_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No Raft peer nodes enrolled in this control plane.')),
          ),
        );
      case F42ViewState.degraded:
      case F42ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Peer Nodes', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f42_role_filter'),
                  value: _roleFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'leader', child: Text('Leader')),
                    DropdownMenuItem(value: 'follower', child: Text('Follower')),
                    DropdownMenuItem(value: 'witness', child: Text('Witness')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _roleFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredPeers.map((peer) {
              return Card(
                key: ValueKey('f42_peer_${peer.id}'),
                child: ListTile(
                  leading: Icon(peer.healthy ? Icons.cloud_done_outlined : Icons.cloud_off_outlined),
                  title: Text(peer.nodeId),
                  subtitle: Text('Region: ${peer.region} | Role: ${peer.role} | Lag: ${peer.lagMs}ms'),
                  trailing: OutlinedButton(
                    key: Key('f42_toggle_${peer.id}'),
                    onPressed: () => _togglePeerHealth(peer.id),
                    child: Text(peer.healthy ? 'Drain' : 'Restore'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
