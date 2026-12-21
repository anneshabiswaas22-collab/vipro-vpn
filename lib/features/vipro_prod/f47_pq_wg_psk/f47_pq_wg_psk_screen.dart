// Part of #3 (R28-F47)
import 'package:flutter/material.dart';

const String kF47PqWgPskRoute = '/vipro-prod/f47-pq-wg-psk';
const String kF47ProviderUnavailableCode = 'CORE47_PROVIDER_UNAVAILABLE';

enum F47ViewState { loading, empty, error, degraded, ready }

class F47PqTunnel {
  const F47PqTunnel({
    required this.id,
    required this.peerName,
    required this.region,
    required this.suite,
    required this.epoch,
    required this.cadenceMinutes,
    required this.verified,
    required this.lastRotatedAgo,
  });

  final String id;
  final String peerName;
  final String region;
  final String suite;
  final int epoch;
  final int cadenceMinutes;
  final bool verified;
  final String lastRotatedAgo;

  F47PqTunnel copyWith({int? epoch, int? cadenceMinutes, bool? verified, String? lastRotatedAgo}) {
    return F47PqTunnel(
      id: id,
      peerName: peerName,
      region: region,
      suite: suite,
      epoch: epoch ?? this.epoch,
      cadenceMinutes: cadenceMinutes ?? this.cadenceMinutes,
      verified: verified ?? this.verified,
      lastRotatedAgo: lastRotatedAgo ?? this.lastRotatedAgo,
    );
  }
}

class F47PqWgPskScreen extends StatefulWidget {
  const F47PqWgPskScreen({
    super.key,
    this.initialState = F47ViewState.ready,
    this.initialTunnels = defaultTunnels,
    this.initialEpoch = 128,
    this.initialCadenceMinutes = 5,
    this.errorMessage = 'Rosenpass ML-KEM-768 key broker timed out.',
    this.degradedMessage = 'PQ PSK broker offline ($kF47ProviderUnavailableCode). Retaining last verified hybrid keys.',
    this.onRetry,
  });

  static const String routePath = kF47PqWgPskRoute;

  static const List<F47PqTunnel> defaultTunnels = [
    F47PqTunnel(
      id: 'tun-1',
      peerName: 'wg-eu-zrh-01',
      region: 'eu-central-ch',
      suite: 'ML-KEM-768+Rosenpass',
      epoch: 128,
      cadenceMinutes: 5,
      verified: true,
      lastRotatedAgo: '2m ago',
    ),
    F47PqTunnel(
      id: 'tun-2',
      peerName: 'wg-eu-fra-02',
      region: 'eu-central-1',
      suite: 'ML-KEM-768+Rosenpass',
      epoch: 128,
      cadenceMinutes: 5,
      verified: true,
      lastRotatedAgo: '2m ago',
    ),
    F47PqTunnel(
      id: 'tun-3',
      peerName: 'wg-ap-sin-03',
      region: 'ap-southeast-1',
      suite: 'ML-KEM-768+X25519',
      epoch: 127,
      cadenceMinutes: 15,
      verified: false,
      lastRotatedAgo: '14m ago',
    ),
  ];

  final F47ViewState initialState;
  final List<F47PqTunnel> initialTunnels;
  final int initialEpoch;
  final int initialCadenceMinutes;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F47PqWgPskScreen> createState() => _F47PqWgPskScreenState();
}

class _F47PqWgPskScreenState extends State<F47PqWgPskScreen> {
  late F47ViewState _viewState;
  late List<F47PqTunnel> _tunnels;
  late int _epoch;
  late int _cadenceMinutes;
  String _suiteFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _tunnels = List<F47PqTunnel>.from(widget.initialTunnels);
    _epoch = widget.initialEpoch;
    _cadenceMinutes = widget.initialCadenceMinutes;
  }

  List<F47PqTunnel> get _filteredTunnels {
    if (_suiteFilter == 'all') return _tunnels;
    return _tunnels.where((t) => t.suite == _suiteFilter).toList();
  }

  int get _verifiedCount => _tunnels.where((t) => t.verified).length;

  void _rotatePskEpoch() {
    if (_tunnels.isEmpty) {
      setState(() {
        _statusMessage = 'No WireGuard tunnels available for PSK rotation.';
      });
      return;
    }
    final nextEpoch = _epoch + 1;
    setState(() {
      _epoch = nextEpoch;
      _tunnels = _tunnels.map((tunnel) {
        return tunnel.copyWith(
          epoch: nextEpoch,
          cadenceMinutes: _cadenceMinutes,
          verified: true,
          lastRotatedAgo: 'just now',
        );
      }).toList();
      _statusMessage = _viewState == F47ViewState.degraded
          ? 'Rotation queued locally ($kF47ProviderUnavailableCode).'
          : 'ML-KEM-768 PSK rotated to Epoch $nextEpoch.';
    });
  }

  void _toggleTunnelVerification(String tunnelId) {
    setState(() {
      _tunnels = _tunnels.map((tunnel) {
        if (tunnel.id != tunnelId) return tunnel;
        final next = !tunnel.verified;
        _statusMessage = next ? '${tunnel.peerName} marked PQ-verified.' : '${tunnel.peerName} flagged for re-keying.';
        return tunnel.copyWith(verified: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _tunnels.isEmpty ? F47ViewState.empty : F47ViewState.ready;
      _statusMessage = 'Rosenpass key broker state refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Post-Quantum Hybrid WG PSK'),
        actions: [
          IconButton(
            key: const Key('f47_refresh_button'),
            tooltip: 'Refresh PQ PSK state',
            onPressed: _viewState == F47ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F47ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f47_degraded_banner'),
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
      key: const Key('f47_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('ML-KEM-768 / Rosenpass', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f47_epoch_chip'),
              avatar: const Icon(Icons.tag, size: 18),
              label: Text('Epoch $_epoch'),
            ),
            Chip(
              key: const Key('f47_cadence_chip'),
              avatar: const Icon(Icons.schedule, size: 18),
              label: Text('Every ${_cadenceMinutes}m'),
            ),
            Chip(
              avatar: Icon(
                _verifiedCount == _tunnels.length && _tunnels.isNotEmpty
                    ? Icons.verified_user_outlined
                    : Icons.shield_outlined,
                size: 18,
              ),
              label: Text('$_verifiedCount/${_tunnels.length} Verified'),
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
            Text('PSK Rotation Controls', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Wrap(
              spacing: 12,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                FilledButton.icon(
                  key: const Key('f47_rotate_button'),
                  onPressed: _rotatePskEpoch,
                  icon: const Icon(Icons.key),
                  label: const Text('Rotate PSK Now'),
                ),
                DropdownButton<int>(
                  key: const Key('f47_cadence_dropdown'),
                  value: _cadenceMinutes,
                  items: const [
                    DropdownMenuItem(value: 2, child: Text('Cadence: 2m')),
                    DropdownMenuItem(value: 5, child: Text('Cadence: 5m')),
                    DropdownMenuItem(value: 15, child: Text('Cadence: 15m')),
                    DropdownMenuItem(value: 60, child: Text('Cadence: 60m')),
                  ],
                  onChanged: (value) {
                    if (value != null) {
                      setState(() {
                        _cadenceMinutes = value;
                        _statusMessage = 'Rotation cadence set to ${value}m.';
                      });
                    }
                  },
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f47_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F47ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f47_loading_indicator')),
          ),
        );
      case F47ViewState.error:
        return Card(
          key: const Key('f47_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load PQ PSK state: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f47_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F47ViewState.empty:
        return const Card(
          key: Key('f47_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No post-quantum WireGuard tunnels configured.')),
          ),
        );
      case F47ViewState.degraded:
      case F47ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Hybrid Tunnels', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f47_suite_filter'),
                  value: _suiteFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All Suites')),
                    DropdownMenuItem(value: 'ML-KEM-768+Rosenpass', child: Text('ML-KEM-768+Rosenpass')),
                    DropdownMenuItem(value: 'ML-KEM-768+X25519', child: Text('ML-KEM-768+X25519')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _suiteFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredTunnels.map((tunnel) {
              return Card(
                key: ValueKey('f47_tunnel_${tunnel.id}'),
                child: ListTile(
                  leading: Icon(tunnel.verified ? Icons.enhanced_encryption_outlined : Icons.no_encryption_outlined),
                  title: Text(tunnel.peerName),
                  subtitle: Text(
                    'Suite: ${tunnel.suite} | Epoch: ${tunnel.epoch} | '
                    'Rotated: ${tunnel.lastRotatedAgo}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f47_toggle_${tunnel.id}'),
                    onPressed: () => _toggleTunnelVerification(tunnel.id),
                    child: Text(tunnel.verified ? 'Re-key' : 'Verify'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
