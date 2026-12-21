// Part of #3 (R28-F60)
import 'package:flutter/material.dart';

const String kF60ByoCloudRelayRoute = '/vipro-prod/f60-byo-cloud-relay';
const String kF60ProviderUnavailableCode = 'CORE60_PROVIDER_UNAVAILABLE';

enum F60ViewState { loading, empty, error, degraded, ready }

class F60CloudRelayTarget {
  const F60CloudRelayTarget({
    required this.id,
    required this.provider,
    required this.region,
    required this.instanceType,
    required this.deployed,
  });

  final String id;
  final String provider;
  final String region;
  final String instanceType;
  final bool deployed;

  F60CloudRelayTarget copyWith({String? provider, String? region, String? instanceType, bool? deployed}) {
    return F60CloudRelayTarget(
      id: id,
      provider: provider ?? this.provider,
      region: region ?? this.region,
      instanceType: instanceType ?? this.instanceType,
      deployed: deployed ?? this.deployed,
    );
  }
}

class F60ByoCloudRelayScreen extends StatefulWidget {
  const F60ByoCloudRelayScreen({
    super.key,
    this.initialState = F60ViewState.ready,
    this.initialTargets = defaultTargets,
    this.initialAutoDestroyIdle = true,
    this.errorMessage = 'Cloud relay provisioner API did not respond.',
    this.degradedMessage =
        'BYO-Cloud provisioner offline ($kF60ProviderUnavailableCode). Showing last known relay state.',
    this.onRetry,
  });

  static const String routePath = kF60ByoCloudRelayRoute;

  static const List<F60CloudRelayTarget> defaultTargets = [
    F60CloudRelayTarget(
      id: 'aws-use1',
      provider: 'AWS',
      region: 'us-east-1',
      instanceType: 't4g.small',
      deployed: true,
    ),
    F60CloudRelayTarget(
      id: 'gcp-euc1',
      provider: 'GCP',
      region: 'europe-west3',
      instanceType: 'e2-small',
      deployed: false,
    ),
    F60CloudRelayTarget(
      id: 'azure-sea',
      provider: 'Azure',
      region: 'southeastasia',
      instanceType: 'B1ms',
      deployed: false,
    ),
    F60CloudRelayTarget(
      id: 'hetzner-fsn1',
      provider: 'Hetzner',
      region: 'fsn1',
      instanceType: 'cpx11',
      deployed: false,
    ),
  ];

  final F60ViewState initialState;
  final List<F60CloudRelayTarget> initialTargets;
  final bool initialAutoDestroyIdle;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F60ByoCloudRelayScreen> createState() => _F60ByoCloudRelayScreenState();
}

class _F60ByoCloudRelayScreenState extends State<F60ByoCloudRelayScreen> {
  late F60ViewState _viewState;
  late List<F60CloudRelayTarget> _targets;
  late bool _autoDestroyIdle;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _targets = List<F60CloudRelayTarget>.from(widget.initialTargets);
    _autoDestroyIdle = widget.initialAutoDestroyIdle;
  }

  F60CloudRelayTarget? get _deployedTarget {
    for (final target in _targets) {
      if (target.deployed) return target;
    }
    return _targets.isNotEmpty ? _targets.first : null;
  }

  void _deployTarget(String targetId) {
    setState(() {
      _targets = _targets.map((target) {
        final isTarget = target.id == targetId;
        if (isTarget) {
          _statusMessage = _viewState == F60ViewState.degraded
              ? 'Queued ${target.provider} (${target.region}) deploy locally ($kF60ProviderUnavailableCode).'
              : 'Deployed relay on ${target.provider} (${target.region}).';
        }
        return target.copyWith(deployed: isTarget);
      }).toList();
    });
  }

  void _toggleAutoDestroyIdle(bool enabled) {
    setState(() {
      _autoDestroyIdle = enabled;
      _statusMessage = enabled ? 'Auto-destroy idle relays enabled.' : 'Auto-destroy idle relays disabled.';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _targets.isEmpty ? F60ViewState.empty : F60ViewState.ready;
      _statusMessage = 'BYO-Cloud relay targets refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('BYO-Cloud Relay Provisioner'),
        actions: [
          IconButton(
            key: const Key('f60_refresh_button'),
            tooltip: 'Refresh cloud relays',
            onPressed: _viewState == F60ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F60ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f60_degraded_banner'),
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
    final deployed = _deployedTarget;
    return Card(
      key: const Key('f60_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('1-Click Relay Deploy', style: theme.textTheme.titleMedium),
            if (deployed != null)
              Chip(
                key: const Key('f60_active_provider_chip'),
                avatar: const Icon(Icons.cloud_done_outlined, size: 18),
                label: Text('${deployed.provider}: ${deployed.region}'),
              ),
            if (deployed != null)
              Chip(
                key: const Key('f60_instance_chip'),
                avatar: const Icon(Icons.memory, size: 18),
                label: Text(deployed.instanceType),
              ),
            Chip(
              key: const Key('f60_auto_destroy_chip'),
              avatar: Icon(_autoDestroyIdle ? Icons.auto_delete : Icons.shield_outlined, size: 18),
              label: Text(_autoDestroyIdle ? 'Auto-Destroy On' : 'Keep Alive'),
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
            Text('Provisioning Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f60_auto_destroy_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Auto-Destroy Idle Relays'),
              subtitle: const Text('Tear down ephemeral relay instances after 30 minutes idle'),
              value: _autoDestroyIdle,
              onChanged: _toggleAutoDestroyIdle,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f60_deploy_hetzner_button'),
              onPressed: _targets.any((t) => t.id == 'hetzner-fsn1') ? () => _deployTarget('hetzner-fsn1') : null,
              icon: const Icon(Icons.rocket_launch),
              label: const Text('Deploy Hetzner Relay'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f60_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F60ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f60_loading_indicator')),
          ),
        );
      case F60ViewState.error:
        return Card(
          key: const Key('f60_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load cloud targets: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f60_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F60ViewState.empty:
        return const Card(
          key: Key('f60_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No BYO-Cloud relay targets configured.')),
          ),
        );
      case F60ViewState.degraded:
      case F60ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Cloud Relay Targets', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._targets.map((target) {
              return Card(
                key: ValueKey('f60_target_${target.id}'),
                child: ListTile(
                  leading: Icon(target.deployed ? Icons.cloud_done : Icons.cloud_outlined),
                  title: Text('${target.provider} - ${target.region}'),
                  subtitle: Text('Instance: ${target.instanceType}'),
                  trailing: OutlinedButton(
                    key: Key('f60_deploy_${target.id}'),
                    onPressed: target.deployed ? null : () => _deployTarget(target.id),
                    child: Text(target.deployed ? 'Deployed' : 'Deploy'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
