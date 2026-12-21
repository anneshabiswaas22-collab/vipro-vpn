// Part of #3 (R28-F52)
import 'package:flutter/material.dart';

const String kF52StealthAmneziaWgRoute = '/vipro-prod/f52-stealth-amneziawg';
const String kF52ProviderUnavailableCode = 'CORE52_PROVIDER_UNAVAILABLE';

enum F52ViewState { loading, empty, error, degraded, ready }

class F52StealthProfile {
  const F52StealthProfile({
    required this.id,
    required this.name,
    required this.junkPacketCount,
    required this.minPaddingBytes,
    required this.maxPaddingBytes,
    required this.wsTlsFallback,
    required this.active,
  });

  final String id;
  final String name;
  final int junkPacketCount;
  final int minPaddingBytes;
  final int maxPaddingBytes;
  final bool wsTlsFallback;
  final bool active;

  F52StealthProfile copyWith({
    int? junkPacketCount,
    int? minPaddingBytes,
    int? maxPaddingBytes,
    bool? wsTlsFallback,
    bool? active,
  }) {
    return F52StealthProfile(
      id: id,
      name: name,
      junkPacketCount: junkPacketCount ?? this.junkPacketCount,
      minPaddingBytes: minPaddingBytes ?? this.minPaddingBytes,
      maxPaddingBytes: maxPaddingBytes ?? this.maxPaddingBytes,
      wsTlsFallback: wsTlsFallback ?? this.wsTlsFallback,
      active: active ?? this.active,
    );
  }
}

class F52StealthAmneziaWgScreen extends StatefulWidget {
  const F52StealthAmneziaWgScreen({
    super.key,
    this.initialState = F52ViewState.ready,
    this.initialProfiles = defaultProfiles,
    this.initialWsTlsFallback = true,
    this.initialJunkPackets = 4,
    this.errorMessage = 'AmneziaWG obfuscation daemon did not respond.',
    this.degradedMessage =
        'Stealth transport provider offline ($kF52ProviderUnavailableCode). Using cached padding parameters.',
    this.onRetry,
  });

  static const String routePath = kF52StealthAmneziaWgRoute;

  static const List<F52StealthProfile> defaultProfiles = [
    F52StealthProfile(
      id: 'prof-1',
      name: 'awg-strict-dpi',
      junkPacketCount: 4,
      minPaddingBytes: 40,
      maxPaddingBytes: 120,
      wsTlsFallback: true,
      active: true,
    ),
    F52StealthProfile(
      id: 'prof-2',
      name: 'awg-balanced-mobile',
      junkPacketCount: 3,
      minPaddingBytes: 24,
      maxPaddingBytes: 80,
      wsTlsFallback: true,
      active: false,
    ),
    F52StealthProfile(
      id: 'prof-3',
      name: 'awg-ws-tls-relay',
      junkPacketCount: 6,
      minPaddingBytes: 64,
      maxPaddingBytes: 192,
      wsTlsFallback: true,
      active: false,
    ),
  ];

  final F52ViewState initialState;
  final List<F52StealthProfile> initialProfiles;
  final bool initialWsTlsFallback;
  final int initialJunkPackets;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F52StealthAmneziaWgScreen> createState() => _F52StealthAmneziaWgScreenState();
}

class _F52StealthAmneziaWgScreenState extends State<F52StealthAmneziaWgScreen> {
  late F52ViewState _viewState;
  late List<F52StealthProfile> _profiles;
  late bool _wsTlsFallback;
  late int _junkPackets;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _profiles = List<F52StealthProfile>.from(widget.initialProfiles);
    _wsTlsFallback = widget.initialWsTlsFallback;
    _junkPackets = widget.initialJunkPackets;
  }

  F52StealthProfile? get _activeProfile {
    for (final profile in _profiles) {
      if (profile.active) return profile;
    }
    return _profiles.isNotEmpty ? _profiles.first : null;
  }

  void _cycleJunkPadding() {
    final nextCount = _junkPackets >= 8 ? 2 : _junkPackets + 2;
    setState(() {
      _junkPackets = nextCount;
      _profiles = _profiles.map((profile) {
        if (!profile.active) return profile;
        return profile.copyWith(junkPacketCount: nextCount);
      }).toList();
      _statusMessage = _viewState == F52ViewState.degraded
          ? 'Junk packet count set to $nextCount locally ($kF52ProviderUnavailableCode).'
          : 'Junk packet padding updated to $nextCount packets.';
    });
  }

  void _toggleWsTlsFallback(bool enabled) {
    setState(() {
      _wsTlsFallback = enabled;
      _statusMessage = enabled ? 'WebSocket/TLS fallback enabled.' : 'WebSocket/TLS fallback disabled.';
    });
  }

  void _activateProfile(String profileId) {
    setState(() {
      _profiles = _profiles.map((profile) {
        final isTarget = profile.id == profileId;
        if (isTarget) {
          _junkPackets = profile.junkPacketCount;
          _statusMessage = 'Activated stealth profile ${profile.name}.';
        }
        return profile.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _profiles.isEmpty ? F52ViewState.empty : F52ViewState.ready;
      _statusMessage = 'AmneziaWG stealth configuration refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Stealth Transport (AmneziaWG)'),
        actions: [
          IconButton(
            key: const Key('f52_refresh_button'),
            tooltip: 'Refresh stealth profiles',
            onPressed: _viewState == F52ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F52ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f52_degraded_banner'),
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
    final active = _activeProfile;
    return Card(
      key: const Key('f52_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('AmneziaWG DPI Obfuscation', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f52_junk_packets_chip'),
              avatar: const Icon(Icons.layers_outlined, size: 18),
              label: Text('Junk Packets: $_junkPackets'),
            ),
            Chip(
              key: const Key('f52_ws_tls_chip'),
              avatar: Icon(_wsTlsFallback ? Icons.lock_outline : Icons.lock_open_outlined, size: 18),
              label: Text(_wsTlsFallback ? 'WS/TLS Fallback On' : 'WS/TLS Off'),
            ),
            if (active != null)
              Chip(
                avatar: const Icon(Icons.tune, size: 18),
                label: Text('${active.minPaddingBytes}-${active.maxPaddingBytes}B'),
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
            Text('Obfuscation Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f52_ws_tls_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('WebSocket/TLS Fallback'),
              subtitle: const Text('Route handshake over TLS 443 when UDP is blocked'),
              value: _wsTlsFallback,
              onChanged: _toggleWsTlsFallback,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f52_padding_button'),
              onPressed: _cycleJunkPadding,
              icon: const Icon(Icons.shuffle),
              label: const Text('Adjust Junk Padding'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f52_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F52ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f52_loading_indicator')),
          ),
        );
      case F52ViewState.error:
        return Card(
          key: const Key('f52_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load stealth profiles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f52_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F52ViewState.empty:
        return const Card(
          key: Key('f52_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No AmneziaWG stealth profiles configured.')),
          ),
        );
      case F52ViewState.degraded:
      case F52ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Stealth Profiles', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._profiles.map((profile) {
              return Card(
                key: ValueKey('f52_profile_${profile.id}'),
                child: ListTile(
                  leading: Icon(profile.active ? Icons.shield : Icons.shield_outlined),
                  title: Text(profile.name),
                  subtitle: Text(
                    'Junk: ${profile.junkPacketCount} | '
                    'Pad: ${profile.minPaddingBytes}-${profile.maxPaddingBytes}B',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f52_activate_${profile.id}'),
                    onPressed: profile.active ? null : () => _activateProfile(profile.id),
                    child: Text(profile.active ? 'Active' : 'Activate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
