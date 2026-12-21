// Part of #3 (R28-F64)
import 'package:flutter/material.dart';

const String kF64BatteryWgRoute = '/vipro-prod/f64-battery-wg';
const String kF64ProviderUnavailableCode = 'CORE64_PROVIDER_UNAVAILABLE';

enum F64ViewState { loading, empty, error, degraded, ready }

class F64PowerProfile {
  const F64PowerProfile({
    required this.id,
    required this.powerMode,
    required this.keepaliveSeconds,
    required this.idleSleepSeconds,
    required this.active,
  });

  final String id;
  final String powerMode;
  final int keepaliveSeconds;
  final int idleSleepSeconds;
  final bool active;

  F64PowerProfile copyWith({String? powerMode, int? keepaliveSeconds, int? idleSleepSeconds, bool? active}) {
    return F64PowerProfile(
      id: id,
      powerMode: powerMode ?? this.powerMode,
      keepaliveSeconds: keepaliveSeconds ?? this.keepaliveSeconds,
      idleSleepSeconds: idleSleepSeconds ?? this.idleSleepSeconds,
      active: active ?? this.active,
    );
  }
}

class F64BatteryWgScreen extends StatefulWidget {
  const F64BatteryWgScreen({
    super.key,
    this.initialState = F64ViewState.ready,
    this.initialProfiles = defaultProfiles,
    this.initialAdaptiveSleep = true,
    this.initialPowerMode = 'Balanced',
    this.initialKeepaliveSeconds = 45,
    this.initialIdleSleepSeconds = 180,
    this.errorMessage = 'Battery-adaptive WireGuard scheduler failed.',
    this.degradedMessage = 'Battery telemetry offline ($kF64ProviderUnavailableCode). Using static keepalive timers.',
    this.onRetry,
  });

  static const String routePath = kF64BatteryWgRoute;

  static const List<F64PowerProfile> defaultProfiles = [
    F64PowerProfile(
      id: 'mode-balanced',
      powerMode: 'Balanced',
      keepaliveSeconds: 45,
      idleSleepSeconds: 180,
      active: true,
    ),
    F64PowerProfile(id: 'mode-eco', powerMode: 'Eco', keepaliveSeconds: 120, idleSleepSeconds: 60, active: false),
    F64PowerProfile(
      id: 'mode-performance',
      powerMode: 'Performance',
      keepaliveSeconds: 25,
      idleSleepSeconds: 600,
      active: false,
    ),
  ];

  final F64ViewState initialState;
  final List<F64PowerProfile> initialProfiles;
  final bool initialAdaptiveSleep;
  final String initialPowerMode;
  final int initialKeepaliveSeconds;
  final int initialIdleSleepSeconds;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F64BatteryWgScreen> createState() => _F64BatteryWgScreenState();
}

class _F64BatteryWgScreenState extends State<F64BatteryWgScreen> {
  static const List<(String, int, int)> _modeCycle = [
    ('Balanced', 45, 180),
    ('Eco', 120, 60),
    ('Performance', 25, 600),
  ];

  late F64ViewState _viewState;
  late List<F64PowerProfile> _profiles;
  late bool _adaptiveSleep;
  late String _powerMode;
  late int _keepaliveSeconds;
  late int _idleSleepSeconds;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _profiles = List<F64PowerProfile>.from(widget.initialProfiles);
    _adaptiveSleep = widget.initialAdaptiveSleep;
    _powerMode = widget.initialPowerMode;
    _keepaliveSeconds = widget.initialKeepaliveSeconds;
    _idleSleepSeconds = widget.initialIdleSleepSeconds;
  }

  void _toggleAdaptiveSleep(bool enabled) {
    setState(() {
      _adaptiveSleep = enabled;
      _statusMessage = enabled ? 'Adaptive idle sleep timer enabled.' : 'Adaptive idle sleep timer disabled.';
    });
  }

  void _cyclePowerMode() {
    final idx = _modeCycle.indexWhere((entry) => entry.$1 == _powerMode);
    final next = _modeCycle[(idx + 1) % _modeCycle.length];
    setState(() {
      _powerMode = next.$1;
      _keepaliveSeconds = next.$2;
      _idleSleepSeconds = next.$3;
      _profiles = _profiles.map((profile) {
        return profile.copyWith(active: profile.powerMode == next.$1);
      }).toList();
      _statusMessage = _viewState == F64ViewState.degraded
          ? 'Switched to ${next.$1} mode locally ($kF64ProviderUnavailableCode).'
          : 'WireGuard power mode updated to ${next.$1}.';
    });
  }

  void _applyProfile(String profileId) {
    setState(() {
      _profiles = _profiles.map((profile) {
        final isTarget = profile.id == profileId;
        if (isTarget) {
          _powerMode = profile.powerMode;
          _keepaliveSeconds = profile.keepaliveSeconds;
          _idleSleepSeconds = profile.idleSleepSeconds;
          _statusMessage = 'Applied ${profile.powerMode} power profile.';
        }
        return profile.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _profiles.isEmpty ? F64ViewState.empty : F64ViewState.ready;
      _statusMessage = 'Battery-adaptive WireGuard profiles refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Battery-Adaptive WireGuard'),
        actions: [
          IconButton(
            key: const Key('f64_refresh_button'),
            tooltip: 'Refresh power profiles',
            onPressed: _viewState == F64ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F64ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f64_degraded_banner'),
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
      key: const Key('f64_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Tunnel Power Tuning', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f64_mode_chip'),
              avatar: const Icon(Icons.battery_saver_outlined, size: 18),
              label: Text('Mode: $_powerMode'),
            ),
            Chip(
              key: const Key('f64_keepalive_chip'),
              avatar: const Icon(Icons.timer_outlined, size: 18),
              label: Text('Keepalive: ${_keepaliveSeconds}s'),
            ),
            Chip(
              key: const Key('f64_sleep_chip'),
              avatar: Icon(_adaptiveSleep ? Icons.bedtime : Icons.bedtime_off_outlined, size: 18),
              label: Text(_adaptiveSleep ? 'Idle Sleep: ${_idleSleepSeconds}s' : 'Idle Sleep Off'),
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
            Text('Battery Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f64_adaptive_sleep_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Adaptive Idle Sleep'),
              subtitle: const Text('Pause handshake retries while the screen is locked'),
              value: _adaptiveSleep,
              onChanged: _toggleAdaptiveSleep,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f64_cycle_mode_button'),
              onPressed: _cyclePowerMode,
              icon: const Icon(Icons.bolt_outlined),
              label: const Text('Cycle Power Mode'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f64_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F64ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f64_loading_indicator')),
          ),
        );
      case F64ViewState.error:
        return Card(
          key: const Key('f64_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load power profiles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f64_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F64ViewState.empty:
        return const Card(
          key: Key('f64_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No battery-adaptive WireGuard profiles available.')),
          ),
        );
      case F64ViewState.degraded:
      case F64ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Power Profiles', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._profiles.map((profile) {
              return Card(
                key: ValueKey('f64_profile_${profile.id}'),
                child: ListTile(
                  leading: Icon(profile.active ? Icons.battery_charging_full : Icons.battery_std),
                  title: Text(profile.powerMode),
                  subtitle: Text(
                    'Keepalive: ${profile.keepaliveSeconds}s - '
                    'Idle sleep: ${profile.idleSleepSeconds}s',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f64_apply_${profile.id}'),
                    onPressed: profile.active ? null : () => _applyProfile(profile.id),
                    child: Text(profile.active ? 'Active' : 'Apply'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
