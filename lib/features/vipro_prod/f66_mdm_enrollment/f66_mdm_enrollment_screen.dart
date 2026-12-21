// Part of #3 (R28-F66)
import 'package:flutter/material.dart';

const String kF66MdmEnrollmentRoute = '/vipro-prod/f66-mdm-enrollment';
const String kF66ProviderUnavailableCode = 'CORE66_PROVIDER_UNAVAILABLE';

enum F66ViewState { loading, empty, error, degraded, ready }

class F66MdmProfile {
  const F66MdmProfile({
    required this.id,
    required this.vendor,
    required this.fleetPolicy,
    required this.enrolledDevices,
    required this.active,
  });

  final String id;
  final String vendor;
  final String fleetPolicy;
  final int enrolledDevices;
  final bool active;

  F66MdmProfile copyWith({String? vendor, String? fleetPolicy, int? enrolledDevices, bool? active}) {
    return F66MdmProfile(
      id: id,
      vendor: vendor ?? this.vendor,
      fleetPolicy: fleetPolicy ?? this.fleetPolicy,
      enrolledDevices: enrolledDevices ?? this.enrolledDevices,
      active: active ?? this.active,
    );
  }
}

class F66MdmEnrollmentScreen extends StatefulWidget {
  const F66MdmEnrollmentScreen({
    super.key,
    this.initialState = F66ViewState.ready,
    this.initialProfiles = defaultProfiles,
    this.initialZeroTouchEnabled = true,
    this.initialVendor = 'Jamf',
    this.errorMessage = 'MDM zero-touch enrollment API did not respond.',
    this.degradedMessage =
        'MDM enrollment provider offline ($kF66ProviderUnavailableCode). Showing cached fleet policy.',
    this.onRetry,
  });

  static const String routePath = kF66MdmEnrollmentRoute;

  static const List<F66MdmProfile> defaultProfiles = [
    F66MdmProfile(
      id: 'mdm-jamf',
      vendor: 'Jamf',
      fleetPolicy: 'corp-always-on-macos',
      enrolledDevices: 248,
      active: true,
    ),
    F66MdmProfile(
      id: 'mdm-intune',
      vendor: 'Intune',
      fleetPolicy: 'corp-zero-trust-win',
      enrolledDevices: 412,
      active: false,
    ),
    F66MdmProfile(
      id: 'mdm-kandji',
      vendor: 'Kandji',
      fleetPolicy: 'eng-strict-tunnel',
      enrolledDevices: 96,
      active: false,
    ),
    F66MdmProfile(
      id: 'mdm-mosyle',
      vendor: 'Mosyle',
      fleetPolicy: 'field-ios-ondemand',
      enrolledDevices: 134,
      active: false,
    ),
  ];

  final F66ViewState initialState;
  final List<F66MdmProfile> initialProfiles;
  final bool initialZeroTouchEnabled;
  final String initialVendor;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F66MdmEnrollmentScreen> createState() => _F66MdmEnrollmentScreenState();
}

class _F66MdmEnrollmentScreenState extends State<F66MdmEnrollmentScreen> {
  static const List<String> _vendorCycle = ['Jamf', 'Intune', 'Kandji', 'Mosyle'];

  late F66ViewState _viewState;
  late List<F66MdmProfile> _profiles;
  late bool _zeroTouchEnabled;
  late String _selectedVendor;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _profiles = List<F66MdmProfile>.from(widget.initialProfiles);
    _zeroTouchEnabled = widget.initialZeroTouchEnabled;
    _selectedVendor = widget.initialVendor;
  }

  F66MdmProfile? get _activeProfile {
    for (final profile in _profiles) {
      if (profile.active) return profile;
    }
    return _profiles.isNotEmpty ? _profiles.first : null;
  }

  void _toggleZeroTouch(bool enabled) {
    setState(() {
      _zeroTouchEnabled = enabled;
      _statusMessage = enabled
          ? 'Zero-touch MDM enrollment policy enabled.'
          : 'Zero-touch MDM enrollment policy disabled.';
    });
  }

  void _cycleVendor() {
    final idx = _vendorCycle.indexOf(_selectedVendor);
    final nextVendor = _vendorCycle[(idx + 1) % _vendorCycle.length];
    setState(() {
      _selectedVendor = nextVendor;
      _profiles = _profiles.map((profile) {
        return profile.copyWith(active: profile.vendor == nextVendor);
      }).toList();
      _statusMessage = _viewState == F66ViewState.degraded
          ? 'Switched MDM vendor to $nextVendor locally ($kF66ProviderUnavailableCode).'
          : 'MDM enrollment vendor switched to $nextVendor.';
    });
  }

  void _activateProfile(String profileId) {
    setState(() {
      _profiles = _profiles.map((profile) {
        final isTarget = profile.id == profileId;
        if (isTarget) {
          _selectedVendor = profile.vendor;
          _statusMessage = 'Activated ${profile.vendor} fleet policy.';
        }
        return profile.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _profiles.isEmpty ? F66ViewState.empty : F66ViewState.ready;
      _statusMessage = 'MDM fleet enrollment profiles refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('MDM Zero-Touch Enrollment'),
        actions: [
          IconButton(
            key: const Key('f66_refresh_button'),
            tooltip: 'Refresh MDM profiles',
            onPressed: _viewState == F66ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F66ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f66_degraded_banner'),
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
      key: const Key('f66_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Fleet Enrollment Status', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f66_vendor_chip'),
              avatar: const Icon(Icons.business_center_outlined, size: 18),
              label: Text('Vendor: $_selectedVendor'),
            ),
            Chip(
              key: const Key('f66_zero_touch_chip'),
              avatar: Icon(_zeroTouchEnabled ? Icons.verified_user : Icons.pause_circle, size: 18),
              label: Text(_zeroTouchEnabled ? 'Zero-Touch On' : 'Zero-Touch Off'),
            ),
            if (active != null)
              Chip(avatar: const Icon(Icons.policy_outlined, size: 18), label: Text(active.fleetPolicy)),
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
            Text('Enrollment Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f66_zero_touch_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Enforce Zero-Touch Policy'),
              subtitle: const Text('Auto-provision VPN tunnel profiles via Jamf, Intune, Kandji, or Mosyle'),
              value: _zeroTouchEnabled,
              onChanged: _toggleZeroTouch,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f66_cycle_vendor_button'),
              onPressed: _cycleVendor,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle MDM Vendor'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f66_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F66ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f66_loading_indicator')),
          ),
        );
      case F66ViewState.error:
        return Card(
          key: const Key('f66_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load MDM profiles: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f66_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F66ViewState.empty:
        return const Card(
          key: Key('f66_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No MDM zero-touch fleet policies configured.')),
          ),
        );
      case F66ViewState.degraded:
      case F66ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('MDM Fleet Policies', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._profiles.map((profile) {
              return Card(
                key: ValueKey('f66_profile_${profile.id}'),
                child: ListTile(
                  leading: Icon(profile.active ? Icons.devices : Icons.devices_outlined),
                  title: Text('${profile.vendor} - ${profile.fleetPolicy}'),
                  subtitle: Text('${profile.enrolledDevices} enrolled devices'),
                  trailing: OutlinedButton(
                    key: Key('f66_activate_${profile.id}'),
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
