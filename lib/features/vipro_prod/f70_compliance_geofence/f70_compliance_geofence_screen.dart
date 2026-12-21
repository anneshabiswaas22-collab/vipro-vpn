// Part of #3 (R28-F70)
import 'package:flutter/material.dart';

const String kF70ComplianceGeofenceRoute = '/vipro-prod/f70-compliance-geofence';
const String kF70ProviderUnavailableCode = 'CORE70_PROVIDER_UNAVAILABLE';

enum F70ViewState { loading, empty, error, degraded, ready }

class F70GeofencePolicy {
  const F70GeofencePolicy({
    required this.id,
    required this.framework,
    required this.lockedRegion,
    required this.driftDetected,
    required this.enforced,
  });

  final String id;
  final String framework;
  final String lockedRegion;
  final bool driftDetected;
  final bool enforced;

  F70GeofencePolicy copyWith({String? framework, String? lockedRegion, bool? driftDetected, bool? enforced}) {
    return F70GeofencePolicy(
      id: id,
      framework: framework ?? this.framework,
      lockedRegion: lockedRegion ?? this.lockedRegion,
      driftDetected: driftDetected ?? this.driftDetected,
      enforced: enforced ?? this.enforced,
    );
  }
}

class F70ComplianceGeofenceScreen extends StatefulWidget {
  const F70ComplianceGeofenceScreen({
    super.key,
    this.initialState = F70ViewState.ready,
    this.initialPolicies = defaultPolicies,
    this.initialDriftBlockEnabled = true,
    this.initialActiveFramework = 'GDPR',
    this.errorMessage = 'Compliance geo-fencing evaluator did not respond.',
    this.degradedMessage = 'Geofence provider offline ($kF70ProviderUnavailableCode). Showing cached region locks.',
    this.onRetry,
  });

  static const String routePath = kF70ComplianceGeofenceRoute;

  static const List<F70GeofencePolicy> defaultPolicies = [
    F70GeofencePolicy(
      id: 'geo-01',
      framework: 'GDPR',
      lockedRegion: 'EU-Central (Frankfurt)',
      driftDetected: false,
      enforced: true,
    ),
    F70GeofencePolicy(
      id: 'geo-02',
      framework: 'HIPAA',
      lockedRegion: 'US-East (Virginia)',
      driftDetected: false,
      enforced: false,
    ),
    F70GeofencePolicy(
      id: 'geo-03',
      framework: 'SOC2',
      lockedRegion: 'US-West (Oregon)',
      driftDetected: true,
      enforced: false,
    ),
    F70GeofencePolicy(
      id: 'geo-04',
      framework: 'FedRAMP',
      lockedRegion: 'US-Gov (West)',
      driftDetected: false,
      enforced: true,
    ),
  ];

  final F70ViewState initialState;
  final List<F70GeofencePolicy> initialPolicies;
  final bool initialDriftBlockEnabled;
  final String initialActiveFramework;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F70ComplianceGeofenceScreen> createState() => _F70ComplianceGeofenceScreenState();
}

class _F70ComplianceGeofenceScreenState extends State<F70ComplianceGeofenceScreen> {
  static const List<String> _frameworks = ['GDPR', 'HIPAA', 'SOC2', 'FedRAMP'];

  late F70ViewState _viewState;
  late List<F70GeofencePolicy> _policies;
  late bool _driftBlockEnabled;
  late String _activeFramework;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _policies = List<F70GeofencePolicy>.from(widget.initialPolicies);
    _driftBlockEnabled = widget.initialDriftBlockEnabled;
    _activeFramework = widget.initialActiveFramework;
  }

  void _toggleDriftBlock(bool enabled) {
    setState(() {
      _driftBlockEnabled = enabled;
      _statusMessage = enabled
          ? 'Automatic region drift blocking enabled.'
          : 'Automatic region drift blocking disabled.';
    });
  }

  void _cycleFramework() {
    final currentIndex = _frameworks.indexOf(_activeFramework);
    final nextFramework = _frameworks[(currentIndex + 1) % _frameworks.length];
    setState(() {
      _activeFramework = nextFramework;
      _statusMessage = _viewState == F70ViewState.degraded
          ? 'Queued region lock switch locally ($kF70ProviderUnavailableCode).'
          : 'Active compliance lock set to $nextFramework.';
    });
  }

  void _enforcePolicy(String policyId) {
    setState(() {
      _policies = _policies.map((policy) {
        if (policy.id != policyId) return policy;
        _statusMessage = 'Enforced ${policy.framework} lock (${policy.lockedRegion}).';
        return policy.copyWith(enforced: true, driftDetected: false);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _policies.isEmpty ? F70ViewState.empty : F70ViewState.ready;
      _statusMessage = 'Compliance geo-fencing policies refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Automated Compliance Geo-Fencing'),
        actions: [
          IconButton(
            key: const Key('f70_refresh_button'),
            tooltip: 'Refresh geofence policies',
            onPressed: _viewState == F70ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F70ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f70_degraded_banner'),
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
    final driftCount = _policies.where((p) => p.driftDetected).length;
    return Card(
      key: const Key('f70_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Jurisdiction Region Locks', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f70_framework_chip'),
              avatar: const Icon(Icons.policy_outlined, size: 18),
              label: Text('Framework: $_activeFramework'),
            ),
            Chip(
              key: const Key('f70_drift_chip'),
              avatar: Icon(_driftBlockEnabled ? Icons.gpp_good : Icons.gpp_maybe_outlined, size: 18),
              label: Text(_driftBlockEnabled ? 'Drift Block On' : 'Drift Block Off'),
            ),
            Chip(avatar: const Icon(Icons.public_off_outlined, size: 18), label: Text('Drift Alerts: $driftCount')),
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
            Text('Geo-Fence Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f70_drift_block_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Block Region Drift'),
              subtitle: const Text('Fail closed if egress exits GDPR, HIPAA, SOC2, or FedRAMP zones'),
              value: _driftBlockEnabled,
              onChanged: _toggleDriftBlock,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f70_framework_button'),
              onPressed: _cycleFramework,
              icon: const Icon(Icons.swap_horiz_outlined),
              label: const Text('Cycle Compliance Framework'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f70_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F70ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f70_loading_indicator')),
          ),
        );
      case F70ViewState.error:
        return Card(
          key: const Key('f70_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load compliance geo-fencing: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f70_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F70ViewState.empty:
        return const Card(
          key: Key('f70_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No compliance geo-fence policies configured.')),
          ),
        );
      case F70ViewState.degraded:
      case F70ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Region Lock Policies', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._policies.map((policy) {
              return Card(
                key: ValueKey('f70_policy_${policy.id}'),
                child: ListTile(
                  leading: Icon(
                    policy.driftDetected
                        ? Icons.warning_amber_rounded
                        : (policy.enforced ? Icons.verified : Icons.location_on_outlined),
                  ),
                  title: Text('${policy.framework} - ${policy.lockedRegion}'),
                  subtitle: Text(policy.driftDetected ? 'Status: Drift detected' : 'Status: Compliant'),
                  trailing: OutlinedButton(
                    key: Key('f70_enforce_${policy.id}'),
                    onPressed: policy.enforced ? null : () => _enforcePolicy(policy.id),
                    child: Text(policy.enforced ? 'Locked' : 'Enforce'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
