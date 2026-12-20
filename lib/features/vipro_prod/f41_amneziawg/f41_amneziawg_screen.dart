// Part of #2 (R28-F41), Refs #18
import 'package:flutter/material.dart';

const String kF41AmneziaWgRoute = '/vipro-prod/f41-amneziawg';
const String kF41ProviderUnavailableCode = 'CORE41_PROVIDER_UNAVAILABLE';

enum F41ViewState { loading, empty, error, degraded, ready }

class F41TransportProfile {
  const F41TransportProfile({
    required this.id,
    required this.name,
    required this.jc,
    required this.jmin,
    required this.jmax,
    required this.s1,
    required this.s2,
    required this.adaptivePmtu,
    required this.dpiBypassRate,
  });

  final String id;
  final String name;
  final int jc;
  final int jmin;
  final int jmax;
  final int s1;
  final int s2;
  final int adaptivePmtu;
  final double dpiBypassRate;
}

class F41AmneziaWgScreen extends StatefulWidget {
  const F41AmneziaWgScreen({
    super.key,
    this.initialState = F41ViewState.ready,
    this.initialProfiles = defaultProfiles,
    this.errorMessage = 'AmneziaWG 2.0 transport engine did not respond.',
    this.degradedMessage = 'Anti-DPI optimizer unavailable ($kF41ProviderUnavailableCode). Using safe defaults.',
    this.onRetry,
  });

  static const String routePath = kF41AmneziaWgRoute;

  static const List<F41TransportProfile> defaultProfiles = [
    F41TransportProfile(
      id: 'awg-1',
      name: 'Stealth Default',
      jc: 4,
      jmin: 40,
      jmax: 70,
      s1: 32,
      s2: 48,
      adaptivePmtu: 1420,
      dpiBypassRate: 99.4,
    ),
    F41TransportProfile(
      id: 'awg-2',
      name: 'High Entropy Mobile',
      jc: 8,
      jmin: 64,
      jmax: 128,
      s1: 56,
      s2: 84,
      adaptivePmtu: 1380,
      dpiBypassRate: 99.8,
    ),
  ];

  final F41ViewState initialState;
  final List<F41TransportProfile> initialProfiles;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F41AmneziaWgScreen> createState() => _F41AmneziaWgScreenState();
}

class _F41AmneziaWgScreenState extends State<F41AmneziaWgScreen> {
  final TextEditingController _jcController = TextEditingController(text: '4');
  final TextEditingController _jminController = TextEditingController(text: '40');
  final TextEditingController _jmaxController = TextEditingController(text: '70');
  final TextEditingController _s1Controller = TextEditingController(text: '32');
  final TextEditingController _s2Controller = TextEditingController(text: '48');

  late F41ViewState _viewState;
  late List<F41TransportProfile> _profiles;
  int _adaptivePmtu = 1420;
  double _dpiBypassRate = 99.4;
  String? _statusMessage;
  int _profileSeq = 1;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _profiles = List<F41TransportProfile>.from(widget.initialProfiles);
    if (_profiles.isNotEmpty) {
      final first = _profiles.first;
      _jcController.text = '${first.jc}';
      _jminController.text = '${first.jmin}';
      _jmaxController.text = '${first.jmax}';
      _s1Controller.text = '${first.s1}';
      _s2Controller.text = '${first.s2}';
      _adaptivePmtu = first.adaptivePmtu;
      _dpiBypassRate = first.dpiBypassRate;
    }
  }

  @override
  void dispose() {
    _jcController.dispose();
    _jminController.dispose();
    _jmaxController.dispose();
    _s1Controller.dispose();
    _s2Controller.dispose();
    super.dispose();
  }

  void _applyParams() {
    final jc = int.tryParse(_jcController.text.trim()) ?? 4;
    final jmin = int.tryParse(_jminController.text.trim()) ?? 40;
    final jmax = int.tryParse(_jmaxController.text.trim()) ?? 70;
    final s1 = int.tryParse(_s1Controller.text.trim()) ?? 32;
    final s2 = int.tryParse(_s2Controller.text.trim()) ?? 48;
    final profile = F41TransportProfile(
      id: 'awg-custom-${_profileSeq++}',
      name: 'Custom Profile #${_profileSeq - 1}',
      jc: jc,
      jmin: jmin,
      jmax: jmax,
      s1: s1,
      s2: s2,
      adaptivePmtu: _adaptivePmtu,
      dpiBypassRate: _dpiBypassRate,
    );
    setState(() {
      _profiles = [profile, ..._profiles];
      if (_viewState == F41ViewState.empty) {
        _viewState = F41ViewState.ready;
      }
      _statusMessage = 'Applied Jc=$jc Jmin=$jmin Jmax=$jmax S1=$s1 S2=$s2.';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _profiles.isEmpty ? F41ViewState.empty : F41ViewState.ready;
      _statusMessage = 'AmneziaWG transport telemetry refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('AmneziaWG 2.0 Anti-DPI'),
        actions: [
          IconButton(
            key: const Key('f41_refresh_button'),
            tooltip: 'Refresh transport telemetry',
            onPressed: _viewState == F41ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F41ViewState.degraded) _buildDegradedBanner(),
          _buildTelemetryCard(theme),
          const SizedBox(height: 12),
          _buildJunkPacketCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f41_degraded_banner'),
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

  Widget _buildTelemetryCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Anti-DPI Telemetry', style: theme.textTheme.titleMedium)),
                Chip(
                  key: const Key('f41_pmtu_badge'),
                  avatar: const Icon(Icons.speed_outlined, size: 18),
                  label: Text('Adaptive PMTU: $_adaptivePmtu B'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text('DPI Bypass Rate: ${_dpiBypassRate.toStringAsFixed(1)}%', key: const Key('f41_bypass_rate')),
            const SizedBox(height: 6),
            LinearProgressIndicator(value: (_dpiBypassRate / 100).clamp(0.0, 1.0)),
          ],
        ),
      ),
    );
  }

  Widget _buildJunkPacketCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Junk-Packet Parameters', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('f41_jc_input'),
                    controller: _jcController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'Jc', border: OutlineInputBorder()),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    key: const Key('f41_jmin_input'),
                    controller: _jminController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'Jmin', border: OutlineInputBorder()),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    key: const Key('f41_jmax_input'),
                    controller: _jmaxController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'Jmax', border: OutlineInputBorder()),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('f41_s1_input'),
                    controller: _s1Controller,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'S1', border: OutlineInputBorder()),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    key: const Key('f41_s2_input'),
                    controller: _s2Controller,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'S2', border: OutlineInputBorder()),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f41_apply_button'),
              onPressed: _applyParams,
              icon: const Icon(Icons.shield_outlined),
              label: const Text('Apply Junk-Packet Profile'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f41_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F41ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f41_loading_indicator')),
          ),
        );
      case F41ViewState.error:
        return Card(
          key: const Key('f41_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load transport profiles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f41_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F41ViewState.empty:
        return const Card(
          key: Key('f41_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No AmneziaWG 2.0 transport profiles configured yet.')),
          ),
        );
      case F41ViewState.degraded:
      case F41ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Transport Profiles', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._profiles.map((profile) {
              return Card(
                key: ValueKey('f41_profile_${profile.id}'),
                child: ListTile(
                  leading: const Icon(Icons.vpn_lock_outlined),
                  title: Text(profile.name),
                  subtitle: Text(
                    'Jc=${profile.jc} Jmin=${profile.jmin} Jmax=${profile.jmax} '
                    'S1=${profile.s1} S2=${profile.s2}',
                  ),
                  trailing: Chip(label: Text('${profile.dpiBypassRate.toStringAsFixed(1)}%')),
                ),
              );
            }),
          ],
        );
    }
  }
}
