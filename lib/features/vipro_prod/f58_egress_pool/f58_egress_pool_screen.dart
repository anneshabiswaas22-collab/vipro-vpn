// Part of #3 (R28-F58)
import 'package:flutter/material.dart';

const String kF58EgressPoolRoute = '/vipro-prod/f58-egress-pool';
const String kF58ProviderUnavailableCode = 'CORE58_PROVIDER_UNAVAILABLE';

enum F58ViewState { loading, empty, error, degraded, ready }

class F58EgressPoolLease {
  const F58EgressPoolLease({
    required this.id,
    required this.countryCode,
    required this.asn,
    required this.stickyTtlMinutes,
    required this.active,
  });

  final String id;
  final String countryCode;
  final String asn;
  final int stickyTtlMinutes;
  final bool active;

  F58EgressPoolLease copyWith({String? countryCode, String? asn, int? stickyTtlMinutes, bool? active}) {
    return F58EgressPoolLease(
      id: id,
      countryCode: countryCode ?? this.countryCode,
      asn: asn ?? this.asn,
      stickyTtlMinutes: stickyTtlMinutes ?? this.stickyTtlMinutes,
      active: active ?? this.active,
    );
  }
}

class F58EgressPoolScreen extends StatefulWidget {
  const F58EgressPoolScreen({
    super.key,
    this.initialState = F58ViewState.ready,
    this.initialLeases = defaultLeases,
    this.initialStickySession = true,
    this.initialStickyTtlMinutes = 30,
    this.errorMessage = 'Residential egress pool API did not respond.',
    this.degradedMessage = 'Egress pool provider offline ($kF58ProviderUnavailableCode). Serving cached ASN leases.',
    this.onRetry,
  });

  static const String routePath = kF58EgressPoolRoute;

  static const List<F58EgressPoolLease> defaultLeases = [
    F58EgressPoolLease(id: 'lease-us', countryCode: 'US', asn: 'AS7922', stickyTtlMinutes: 30, active: true),
    F58EgressPoolLease(id: 'lease-de', countryCode: 'DE', asn: 'AS3320', stickyTtlMinutes: 60, active: false),
    F58EgressPoolLease(id: 'lease-jp', countryCode: 'JP', asn: 'AS17676', stickyTtlMinutes: 15, active: false),
  ];

  final F58ViewState initialState;
  final List<F58EgressPoolLease> initialLeases;
  final bool initialStickySession;
  final int initialStickyTtlMinutes;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F58EgressPoolScreen> createState() => _F58EgressPoolScreenState();
}

class _F58EgressPoolScreenState extends State<F58EgressPoolScreen> {
  late F58ViewState _viewState;
  late List<F58EgressPoolLease> _leases;
  late bool _stickySession;
  late int _stickyTtlMinutes;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _leases = List<F58EgressPoolLease>.from(widget.initialLeases);
    _stickySession = widget.initialStickySession;
    _stickyTtlMinutes = widget.initialStickyTtlMinutes;
  }

  F58EgressPoolLease? get _activeLease {
    for (final lease in _leases) {
      if (lease.active) return lease;
    }
    return _leases.isNotEmpty ? _leases.first : null;
  }

  void _cycleStickyTtl() {
    final nextTtl = _stickyTtlMinutes >= 90 ? 15 : _stickyTtlMinutes + 15;
    setState(() {
      _stickyTtlMinutes = nextTtl;
      _leases = _leases.map((lease) {
        if (!lease.active) return lease;
        return lease.copyWith(stickyTtlMinutes: nextTtl);
      }).toList();
      _statusMessage = _viewState == F58ViewState.degraded
          ? 'Sticky TTL set to ${nextTtl}m locally ($kF58ProviderUnavailableCode).'
          : 'Sticky egress TTL updated to ${nextTtl}m.';
    });
  }

  void _toggleStickySession(bool enabled) {
    setState(() {
      _stickySession = enabled;
      _statusMessage = enabled
          ? 'Sticky session affinity enabled.'
          : 'Sticky session affinity disabled (rotating per request).';
    });
  }

  void _activateLease(String leaseId) {
    setState(() {
      _leases = _leases.map((lease) {
        final isTarget = lease.id == leaseId;
        if (isTarget) {
          _stickyTtlMinutes = lease.stickyTtlMinutes;
          _statusMessage = 'Switched egress pool to ${lease.countryCode} (${lease.asn}).';
        }
        return lease.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _leases.isEmpty ? F58ViewState.empty : F58ViewState.ready;
      _statusMessage = 'Residential egress pool leases refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Residential/ISP Egress Pool'),
        actions: [
          IconButton(
            key: const Key('f58_refresh_button'),
            tooltip: 'Refresh egress pool leases',
            onPressed: _viewState == F58ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F58ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f58_degraded_banner'),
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
    final active = _activeLease;
    return Card(
      key: const Key('f58_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Egress Pool API (P3)', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f58_ttl_chip'),
              avatar: const Icon(Icons.timer_outlined, size: 18),
              label: Text('Sticky TTL: ${_stickyTtlMinutes}m'),
            ),
            Chip(
              key: const Key('f58_sticky_chip'),
              avatar: Icon(_stickySession ? Icons.push_pin : Icons.push_pin_outlined, size: 18),
              label: Text(_stickySession ? 'Sticky On' : 'Rotating IP'),
            ),
            if (active != null)
              Chip(avatar: const Icon(Icons.public, size: 18), label: Text('${active.countryCode} / ${active.asn}')),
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
            Text('Pool Lease Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f58_sticky_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Sticky Session Affinity'),
              subtitle: const Text('Pin exit IP within selected country/ASN until TTL expires'),
              value: _stickySession,
              onChanged: _toggleStickySession,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f58_ttl_button'),
              onPressed: _cycleStickyTtl,
              icon: const Icon(Icons.schedule),
              label: const Text('Adjust Sticky TTL'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f58_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F58ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f58_loading_indicator')),
          ),
        );
      case F58ViewState.error:
        return Card(
          key: const Key('f58_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load egress pools: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f58_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F58ViewState.empty:
        return const Card(
          key: Key('f58_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No residential/ISP egress pool leases available.')),
          ),
        );
      case F58ViewState.degraded:
      case F58ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Country & ASN Leases', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._leases.map((lease) {
              return Card(
                key: ValueKey('f58_lease_${lease.id}'),
                child: ListTile(
                  leading: Icon(lease.active ? Icons.language : Icons.language_outlined),
                  title: Text('${lease.countryCode} - ${lease.asn}'),
                  subtitle: Text('Sticky TTL: ${lease.stickyTtlMinutes}m'),
                  trailing: OutlinedButton(
                    key: Key('f58_activate_${lease.id}'),
                    onPressed: lease.active ? null : () => _activateLease(lease.id),
                    child: Text(lease.active ? 'Active' : 'Lease'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
