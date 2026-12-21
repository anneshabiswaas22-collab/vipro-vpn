// Part of #3 (R28-F73)
import 'package:flutter/material.dart';

const String kF73MagicdnsDiscoveryRoute = '/vipro-prod/f73-magicdns-discovery';
const String kF73ProviderUnavailableCode = 'CORE73_PROVIDER_UNAVAILABLE';

enum F73ViewState { loading, empty, error, degraded, ready }

class F73DnsRecordEntry {
  const F73DnsRecordEntry({
    required this.id,
    required this.hostname,
    required this.recordType,
    required this.ttlSeconds,
    required this.target,
    required this.verified,
  });

  final String id;
  final String hostname;
  final String recordType;
  final int ttlSeconds;
  final String target;
  final bool verified;

  F73DnsRecordEntry copyWith({String? hostname, String? recordType, int? ttlSeconds, String? target, bool? verified}) {
    return F73DnsRecordEntry(
      id: id,
      hostname: hostname ?? this.hostname,
      recordType: recordType ?? this.recordType,
      ttlSeconds: ttlSeconds ?? this.ttlSeconds,
      target: target ?? this.target,
      verified: verified ?? this.verified,
    );
  }
}

class F73MagicdnsDiscoveryScreen extends StatefulWidget {
  const F73MagicdnsDiscoveryScreen({
    super.key,
    this.initialState = F73ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialZoneSuffix = 'vipro.internal',
    this.initialTtlSeconds = 60,
    this.initialAutoRegister = true,
    this.errorMessage = 'MagicDNS resolver directory did not respond.',
    this.degradedMessage = 'Discovery provider offline ($kF73ProviderUnavailableCode). Showing cached DNS records.',
    this.onRetry,
  });

  static const String routePath = kF73MagicdnsDiscoveryRoute;

  static const List<String> availableZones = ['vipro.internal', 'mesh.local', 'edge.internal'];

  static const List<F73DnsRecordEntry> defaultEntries = [
    F73DnsRecordEntry(
      id: 'dns-01',
      hostname: 'api-gw',
      recordType: 'A',
      ttlSeconds: 60,
      target: '100.64.0.10',
      verified: true,
    ),
    F73DnsRecordEntry(
      id: 'dns-02',
      hostname: 'telemetry',
      recordType: 'AAAA',
      ttlSeconds: 60,
      target: 'fd7a:115c:a1e0::21',
      verified: false,
    ),
    F73DnsRecordEntry(
      id: 'dns-03',
      hostname: '_grpc._tcp.control',
      recordType: 'SRV',
      ttlSeconds: 120,
      target: 'control.vipro.internal:8443',
      verified: false,
    ),
  ];

  final F73ViewState initialState;
  final List<F73DnsRecordEntry> initialEntries;
  final String initialZoneSuffix;
  final int initialTtlSeconds;
  final bool initialAutoRegister;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F73MagicdnsDiscoveryScreen> createState() => _F73MagicdnsDiscoveryScreenState();
}

class _F73MagicdnsDiscoveryScreenState extends State<F73MagicdnsDiscoveryScreen> {
  late F73ViewState _viewState;
  late List<F73DnsRecordEntry> _entries;
  late String _zoneSuffix;
  late int _ttlSeconds;
  late bool _autoRegister;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F73DnsRecordEntry>.from(widget.initialEntries);
    _zoneSuffix = widget.initialZoneSuffix;
    _ttlSeconds = widget.initialTtlSeconds;
    _autoRegister = widget.initialAutoRegister;
  }

  void _toggleAutoRegister(bool enabled) {
    setState(() {
      _autoRegister = enabled;
      _statusMessage = enabled ? 'Automatic MagicDNS registration enabled.' : 'Automatic MagicDNS registration paused.';
    });
  }

  void _cycleZoneSuffix() {
    final currentIndex = F73MagicdnsDiscoveryScreen.availableZones.indexOf(_zoneSuffix);
    final nextIndex = (currentIndex + 1) % F73MagicdnsDiscoveryScreen.availableZones.length;
    final nextZone = F73MagicdnsDiscoveryScreen.availableZones[nextIndex];
    setState(() {
      _zoneSuffix = nextZone;
      _statusMessage = _viewState == F73ViewState.degraded
          ? 'Queued zone suffix update locally ($kF73ProviderUnavailableCode).'
          : 'Zone suffix switched to $nextZone.';
    });
  }

  void _bumpTtl() {
    final nextTtl = _ttlSeconds + 30;
    setState(() {
      _ttlSeconds = nextTtl;
      _statusMessage = 'Default record TTL updated to ${nextTtl}s.';
    });
  }

  void _verifyRecord(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Verified record ${entry.hostname}.$_zoneSuffix.';
        return entry.copyWith(verified: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F73ViewState.empty : F73ViewState.ready;
      _statusMessage = 'MagicDNS service records refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('MagicDNS Internal Service Discovery'),
        actions: [
          IconButton(
            key: const Key('f73_refresh_button'),
            tooltip: 'Refresh DNS records',
            onPressed: _viewState == F73ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F73ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f73_degraded_banner'),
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
      key: const Key('f73_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Zone & Resolver Summary', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f73_zone_chip'),
              avatar: const Icon(Icons.dns_outlined, size: 18),
              label: Text('Zone: $_zoneSuffix'),
            ),
            Chip(
              key: const Key('f73_ttl_chip'),
              avatar: const Icon(Icons.timer_outlined, size: 18),
              label: Text('TTL: ${_ttlSeconds}s'),
            ),
            Chip(
              key: const Key('f73_autoreg_chip'),
              avatar: Icon(_autoRegister ? Icons.check_circle_outline : Icons.pause_circle_outline, size: 18),
              label: Text(_autoRegister ? 'Auto-Reg On' : 'Auto-Reg Off'),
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
            Text('MagicDNS Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f73_auto_register_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Register Service Records'),
              subtitle: const Text('Publish internal A, AAAA, and SRV records on peer join'),
              value: _autoRegister,
              onChanged: _toggleAutoRegister,
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.icon(
                  key: const Key('f73_cycle_zone_button'),
                  onPressed: _cycleZoneSuffix,
                  icon: const Icon(Icons.language_outlined),
                  label: const Text('Cycle Zone Suffix'),
                ),
                OutlinedButton.icon(
                  key: const Key('f73_bump_ttl_button'),
                  onPressed: _bumpTtl,
                  icon: const Icon(Icons.add_alarm_outlined),
                  label: const Text('Increase TTL (+30s)'),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f73_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F73ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f73_loading_indicator')),
          ),
        );
      case F73ViewState.error:
        return Card(
          key: const Key('f73_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load DNS records: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f73_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F73ViewState.empty:
        return const Card(
          key: Key('f73_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No MagicDNS service records found.')),
          ),
        );
      case F73ViewState.degraded:
      case F73ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Service Records', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              return Card(
                key: ValueKey('f73_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.verified ? Icons.verified_outlined : Icons.help_outline),
                  title: Text('${entry.hostname}.$_zoneSuffix'),
                  subtitle: Text(
                    'Type: ${entry.recordType} | TTL: ${entry.ttlSeconds}s | '
                    'Target: ${entry.target}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f73_verify_${entry.id}'),
                    onPressed: entry.verified ? null : () => _verifyRecord(entry.id),
                    child: Text(entry.verified ? 'Verified' : 'Verify'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
