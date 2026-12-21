// Part of #3 (R28-F44)
import 'package:flutter/material.dart';

const String kF44DevicePostureRoute = '/vipro-prod/f44-device-posture';
const String kF44ProviderUnavailableCode = 'CORE44_PROVIDER_UNAVAILABLE';

enum F44ViewState { loading, empty, error, degraded, ready }

class F44DevicePosture {
  const F44DevicePosture({
    required this.id,
    required this.deviceName,
    required this.ownerEmail,
    required this.tpmAttested,
    required this.edrStatus,
    required this.enforcement,
    required this.graceHoursRemaining,
  });

  final String id;
  final String deviceName;
  final String ownerEmail;
  final bool tpmAttested;
  final String edrStatus;
  final String enforcement;
  final int graceHoursRemaining;

  F44DevicePosture copyWith({String? enforcement, int? graceHoursRemaining}) {
    return F44DevicePosture(
      id: id,
      deviceName: deviceName,
      ownerEmail: ownerEmail,
      tpmAttested: tpmAttested,
      edrStatus: edrStatus,
      enforcement: enforcement ?? this.enforcement,
      graceHoursRemaining: graceHoursRemaining ?? this.graceHoursRemaining,
    );
  }
}

class F44DevicePostureScreen extends StatefulWidget {
  const F44DevicePostureScreen({
    super.key,
    this.initialState = F44ViewState.ready,
    this.initialDevices = defaultDevices,
    this.errorMessage = 'Device posture & EDR gate request timed out.',
    this.degradedMessage =
        'EDR telemetry broker offline ($kF44ProviderUnavailableCode). Showing cached attestation verdicts.',
    this.onRetry,
  });

  static const String routePath = kF44DevicePostureRoute;

  static const List<F44DevicePosture> defaultDevices = [
    F44DevicePosture(
      id: 'dev-1',
      deviceName: 'laptop-fra-01',
      ownerEmail: 'ops-eu@vipro.internal',
      tpmAttested: true,
      edrStatus: 'healthy',
      enforcement: 'compliant',
      graceHoursRemaining: 0,
    ),
    F44DevicePosture(
      id: 'dev-2',
      deviceName: 'workstation-ams-04',
      ownerEmail: 'dev-ams@vipro.internal',
      tpmAttested: true,
      edrStatus: 'stale',
      enforcement: 'grace_warn',
      graceHoursRemaining: 12,
    ),
    F44DevicePosture(
      id: 'dev-3',
      deviceName: 'edge-sgp-09',
      ownerEmail: 'net-apac@vipro.internal',
      tpmAttested: false,
      edrStatus: 'missing',
      enforcement: 'quarantined',
      graceHoursRemaining: 0,
    ),
  ];

  final F44ViewState initialState;
  final List<F44DevicePosture> initialDevices;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F44DevicePostureScreen> createState() => _F44DevicePostureScreenState();
}

class _F44DevicePostureScreenState extends State<F44DevicePostureScreen> {
  late F44ViewState _viewState;
  late List<F44DevicePosture> _devices;
  String _enforcementFilter = 'all';
  bool _graceWarnMode = true;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _devices = List<F44DevicePosture>.from(widget.initialDevices);
  }

  List<F44DevicePosture> get _filteredDevices {
    if (_enforcementFilter == 'all') return _devices;
    return _devices.where((d) => d.enforcement == _enforcementFilter).toList();
  }

  void _toggleQuarantine(String deviceId) {
    setState(() {
      _devices = _devices.map((device) {
        if (device.id != deviceId) return device;
        final next = device.enforcement == 'quarantined'
            ? (_graceWarnMode ? 'grace_warn' : 'compliant')
            : 'quarantined';
        _statusMessage = next == 'quarantined'
            ? '${device.deviceName} moved to quarantine.'
            : '${device.deviceName} released to $next.';
        return device.copyWith(enforcement: next, graceHoursRemaining: next == 'grace_warn' ? 24 : 0);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _devices.isEmpty ? F44ViewState.empty : F44ViewState.ready;
      _statusMessage = 'Device posture gate refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Device Posture & EDR Gate'),
        actions: [
          IconButton(
            key: const Key('f44_refresh_button'),
            tooltip: 'Refresh device posture',
            onPressed: _viewState == F44ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F44ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildPolicyCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f44_degraded_banner'),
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
    final compliantCount = _devices.where((d) => d.enforcement == 'compliant').length;
    final graceCount = _devices.where((d) => d.enforcement == 'grace_warn').length;
    final quarantinedCount = _devices.where((d) => d.enforcement == 'quarantined').length;
    final tpmCount = _devices.where((d) => d.tpmAttested).length;
    return Card(
      key: const Key('f44_posture_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('TPM / EDR Compliance', style: theme.textTheme.titleMedium),
            Chip(avatar: const Icon(Icons.security_outlined, size: 18), label: Text('$tpmCount TPM Attested')),
            Chip(avatar: const Icon(Icons.check_circle_outline, size: 18), label: Text('$compliantCount Compliant')),
            Chip(avatar: const Icon(Icons.schedule_outlined, size: 18), label: Text('$graceCount Grace Warn')),
            Chip(avatar: const Icon(Icons.block, size: 18), label: Text('$quarantinedCount Quarantined')),
          ],
        ),
      ),
    );
  }

  Widget _buildPolicyCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SwitchListTile(
              key: const Key('f44_grace_warn_switch'),
              contentPadding: EdgeInsets.zero,
              title: Text('Grace-Period Warn Mode', style: theme.textTheme.titleMedium),
              subtitle: const Text('Warn stale EDR devices for 24h before automatic quarantine.'),
              value: _graceWarnMode,
              onChanged: (value) {
                setState(() {
                  _graceWarnMode = value;
                  _statusMessage = value
                      ? 'Grace-period warn enabled.'
                      : 'Immediate quarantine enforced for non-compliant devices.';
                });
              },
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 4),
              Text(_statusMessage!, key: const Key('f44_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F44ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f44_loading_indicator')),
          ),
        );
      case F44ViewState.error:
        return Card(
          key: const Key('f44_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load device posture: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f44_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F44ViewState.empty:
        return const Card(
          key: Key('f44_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No managed devices reporting posture telemetry yet.')),
          ),
        );
      case F44ViewState.degraded:
      case F44ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Managed Devices', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f44_enforcement_filter'),
                  value: _enforcementFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'compliant', child: Text('Compliant')),
                    DropdownMenuItem(value: 'grace_warn', child: Text('Grace Warn')),
                    DropdownMenuItem(value: 'quarantined', child: Text('Quarantined')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _enforcementFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredDevices.map((device) {
              final graceText = device.enforcement == 'grace_warn' ? ' | Grace: ${device.graceHoursRemaining}h' : '';
              return Card(
                key: ValueKey('f44_device_${device.id}'),
                child: ListTile(
                  leading: Icon(device.tpmAttested ? Icons.verified_user_outlined : Icons.warning_outlined),
                  title: Text(device.deviceName),
                  subtitle: Text(
                    'TPM: ${device.tpmAttested ? 'ok' : 'unverified'}'
                    ' | EDR: ${device.edrStatus}'
                    ' | ${device.enforcement}$graceText',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f44_quarantine_${device.id}'),
                    onPressed: () => _toggleQuarantine(device.id),
                    child: Text(device.enforcement == 'quarantined' ? 'Release' : 'Quarantine'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
