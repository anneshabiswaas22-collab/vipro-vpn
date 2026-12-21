// Part of #3 (R28-F59)
import 'package:flutter/material.dart';

const String kF59WebRtcQosRoute = '/vipro-prod/f59-webrtc-qos';
const String kF59ProviderUnavailableCode = 'CORE59_PROVIDER_UNAVAILABLE';

enum F59ViewState { loading, empty, error, degraded, ready }

class F59QosProfile {
  const F59QosProfile({
    required this.id,
    required this.name,
    required this.dscpClass,
    required this.maxJitterMs,
    required this.fecPercent,
    required this.active,
  });

  final String id;
  final String name;
  final String dscpClass;
  final int maxJitterMs;
  final int fecPercent;
  final bool active;

  F59QosProfile copyWith({String? dscpClass, int? maxJitterMs, int? fecPercent, bool? active}) {
    return F59QosProfile(
      id: id,
      name: name,
      dscpClass: dscpClass ?? this.dscpClass,
      maxJitterMs: maxJitterMs ?? this.maxJitterMs,
      fecPercent: fecPercent ?? this.fecPercent,
      active: active ?? this.active,
    );
  }
}

class F59WebRtcQosScreen extends StatefulWidget {
  const F59WebRtcQosScreen({
    super.key,
    this.initialState = F59ViewState.ready,
    this.initialProfiles = defaultProfiles,
    this.initialFastPathEnabled = true,
    this.initialFecPercent = 15,
    this.errorMessage = 'WebRTC QoS scheduler daemon did not respond.',
    this.degradedMessage = 'QoS fast-path provider offline ($kF59ProviderUnavailableCode). Using local DSCP policy.',
    this.onRetry,
  });

  static const String routePath = kF59WebRtcQosRoute;

  static const List<F59QosProfile> defaultProfiles = [
    F59QosProfile(
      id: 'qos-voice',
      name: 'voice-ef-ultra',
      dscpClass: 'EF',
      maxJitterMs: 12,
      fecPercent: 15,
      active: true,
    ),
    F59QosProfile(
      id: 'qos-video',
      name: 'video-af41-hd',
      dscpClass: 'AF41',
      maxJitterMs: 25,
      fecPercent: 10,
      active: false,
    ),
    F59QosProfile(
      id: 'qos-lossy',
      name: 'mobile-ef-resilient',
      dscpClass: 'EF',
      maxJitterMs: 20,
      fecPercent: 25,
      active: false,
    ),
  ];

  final F59ViewState initialState;
  final List<F59QosProfile> initialProfiles;
  final bool initialFastPathEnabled;
  final int initialFecPercent;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F59WebRtcQosScreen> createState() => _F59WebRtcQosScreenState();
}

class _F59WebRtcQosScreenState extends State<F59WebRtcQosScreen> {
  late F59ViewState _viewState;
  late List<F59QosProfile> _profiles;
  late bool _fastPathEnabled;
  late int _fecPercent;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _profiles = List<F59QosProfile>.from(widget.initialProfiles);
    _fastPathEnabled = widget.initialFastPathEnabled;
    _fecPercent = widget.initialFecPercent;
  }

  F59QosProfile? get _activeProfile {
    for (final profile in _profiles) {
      if (profile.active) return profile;
    }
    return _profiles.isNotEmpty ? _profiles.first : null;
  }

  void _cycleFecPercent() {
    final nextFec = _fecPercent >= 30 ? 5 : _fecPercent + 5;
    setState(() {
      _fecPercent = nextFec;
      _profiles = _profiles.map((profile) {
        if (!profile.active) return profile;
        return profile.copyWith(fecPercent: nextFec);
      }).toList();
      _statusMessage = _viewState == F59ViewState.degraded
          ? 'FEC set to $nextFec% locally ($kF59ProviderUnavailableCode).'
          : 'Forward error correction updated to $nextFec%.';
    });
  }

  void _toggleFastPath(bool enabled) {
    setState(() {
      _fastPathEnabled = enabled;
      _statusMessage = enabled ? 'DSCP EF/AF41 fast-path enabled.' : 'DSCP EF/AF41 fast-path disabled.';
    });
  }

  void _activateProfile(String profileId) {
    setState(() {
      _profiles = _profiles.map((profile) {
        final isTarget = profile.id == profileId;
        if (isTarget) {
          _fecPercent = profile.fecPercent;
          _statusMessage = 'Activated QoS profile ${profile.name}.';
        }
        return profile.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _profiles.isEmpty ? F59ViewState.empty : F59ViewState.ready;
      _statusMessage = 'WebRTC QoS fast-path profiles refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Voice/WebRTC QoS Fast-Path'),
        actions: [
          IconButton(
            key: const Key('f59_refresh_button'),
            tooltip: 'Refresh QoS profiles',
            onPressed: _viewState == F59ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F59ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f59_degraded_banner'),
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
      key: const Key('f59_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Low-Jitter QoS Fast-Path', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f59_fec_chip'),
              avatar: const Icon(Icons.healing_outlined, size: 18),
              label: Text('FEC: $_fecPercent%'),
            ),
            Chip(
              key: const Key('f59_fast_path_chip'),
              avatar: Icon(_fastPathEnabled ? Icons.bolt : Icons.bolt_outlined, size: 18),
              label: Text(_fastPathEnabled ? 'Fast-Path On' : 'Fast-Path Off'),
            ),
            if (active != null)
              Chip(
                avatar: const Icon(Icons.speed, size: 18),
                label: Text('DSCP ${active.dscpClass} | <=${active.maxJitterMs}ms'),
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
            Text('QoS Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f59_fast_path_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('DSCP EF/AF41 Fast-Path'),
              subtitle: const Text('Prioritize real-time voice and WebRTC media frames'),
              value: _fastPathEnabled,
              onChanged: _toggleFastPath,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f59_fec_button'),
              onPressed: _cycleFecPercent,
              icon: const Icon(Icons.tune),
              label: const Text('Adjust FEC Ratio'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f59_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F59ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f59_loading_indicator')),
          ),
        );
      case F59ViewState.error:
        return Card(
          key: const Key('f59_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load QoS profiles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f59_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F59ViewState.empty:
        return const Card(
          key: Key('f59_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No WebRTC QoS fast-path profiles configured.')),
          ),
        );
      case F59ViewState.degraded:
      case F59ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('QoS Profiles', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._profiles.map((profile) {
              return Card(
                key: ValueKey('f59_profile_${profile.id}'),
                child: ListTile(
                  leading: Icon(profile.active ? Icons.graphic_eq : Icons.hearing_outlined),
                  title: Text(profile.name),
                  subtitle: Text(
                    'DSCP ${profile.dscpClass} | '
                    'Max Jitter: ${profile.maxJitterMs}ms | '
                    'FEC: ${profile.fecPercent}%',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f59_activate_${profile.id}'),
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
