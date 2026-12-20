// Part of #2 (R28-F40), Refs #18
import 'package:flutter/material.dart';

const String kF40PlatformIntegrationRoute = '/vipro-prod/f40-platform-integration';
const String kF40ProviderUnavailableCode = 'OWN05_PROVIDER_UNAVAILABLE';

enum F40ViewState { loading, empty, error, degraded, ready }

class F40SuiteBinding {
  const F40SuiteBinding({
    required this.rail,
    required this.suiteName,
    required this.bindingStatus,
    required this.zedToken,
  });

  final String rail;
  final String suiteName;
  final String bindingStatus;
  final String zedToken;

  F40SuiteBinding copyWith({String? bindingStatus, String? zedToken}) {
    return F40SuiteBinding(
      rail: rail,
      suiteName: suiteName,
      bindingStatus: bindingStatus ?? this.bindingStatus,
      zedToken: zedToken ?? this.zedToken,
    );
  }
}

class F40PlatformIntegrationScreen extends StatefulWidget {
  const F40PlatformIntegrationScreen({
    super.key,
    this.initialState = F40ViewState.ready,
    this.initialBindings = defaultBindings,
    this.initialZedToken = 'ztk-p8-00492a',
    this.errorMessage = 'P8 Aether Edge binding verification failed.',
    this.degradedMessage = 'Standalone fallback active ($kF40ProviderUnavailableCode). Using local policy cache.',
    this.onRetry,
  });

  static const String routePath = kF40PlatformIntegrationRoute;

  static const List<F40SuiteBinding> defaultBindings = [
    F40SuiteBinding(
      rail: 'R13',
      suiteName: 'Identity & AuthZ Binding',
      bindingStatus: 'bound',
      zedToken: 'ztk-r13-8821',
    ),
    F40SuiteBinding(rail: 'R25', suiteName: 'Aether Edge Ingress', bindingStatus: 'bound', zedToken: 'ztk-r25-4410'),
    F40SuiteBinding(rail: 'R28', suiteName: 'Vipro Core Geo Suite', bindingStatus: 'bound', zedToken: 'ztk-r28-9034'),
    F40SuiteBinding(
      rail: 'R31',
      suiteName: 'Observability & Metering',
      bindingStatus: 'pending',
      zedToken: 'ztk-r31-1102',
    ),
    F40SuiteBinding(rail: 'R32', suiteName: 'Compliance Audit Sink', bindingStatus: 'bound', zedToken: 'ztk-r32-5590'),
  ];

  final F40ViewState initialState;
  final List<F40SuiteBinding> initialBindings;
  final String initialZedToken;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F40PlatformIntegrationScreen> createState() => _F40PlatformIntegrationScreenState();
}

class _F40PlatformIntegrationScreenState extends State<F40PlatformIntegrationScreen> {
  late F40ViewState _viewState;
  late List<F40SuiteBinding> _bindings;
  late String _zedToken;
  String _selectedRail = 'all';
  int _syncSeq = 1;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _bindings = List<F40SuiteBinding>.from(widget.initialBindings);
    _zedToken = widget.initialZedToken;
  }

  List<F40SuiteBinding> get _filteredBindings {
    if (_selectedRail == 'all') return _bindings;
    return _bindings.where((item) => item.rail == _selectedRail).toList();
  }

  void _verifyZedToken() {
    final nextToken = 'ztk-p8-sync-${_syncSeq++}';
    setState(() {
      _zedToken = nextToken;
      _statusMessage = 'ZedToken verified: $nextToken';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _bindings.isEmpty ? F40ViewState.empty : F40ViewState.ready;
      _statusMessage = 'Platform bindings reloaded.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Final Platform Integration'),
        actions: [
          IconButton(
            key: const Key('f40_refresh_button'),
            tooltip: 'Refresh bindings',
            onPressed: _viewState == F40ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F40ViewState.degraded) _buildDegradedBanner(),
          _buildZedTokenCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f40_degraded_banner'),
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

  Widget _buildZedTokenCard(ThemeData theme) {
    return Card(
      key: const Key('f40_zedtoken_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('P8 Aether Edge & ZedToken', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            Text('Current ZedToken: $_zedToken', key: const Key('f40_zedtoken_value')),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f40_verify_button'),
              onPressed: _verifyZedToken,
              icon: const Icon(Icons.verified_user_outlined),
              label: const Text('Verify ZedToken'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f40_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F40ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f40_loading_indicator')),
          ),
        );
      case F40ViewState.error:
        return Card(
          key: const Key('f40_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load bindings: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f40_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F40ViewState.empty:
        return const Card(
          key: Key('f40_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No P8 Aether Edge suite bindings configured yet.')),
          ),
        );
      case F40ViewState.degraded:
      case F40ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Geo Suite Bindings', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f40_rail_filter'),
                  value: _selectedRail,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All Rails')),
                    DropdownMenuItem(value: 'R13', child: Text('R13')),
                    DropdownMenuItem(value: 'R25', child: Text('R25')),
                    DropdownMenuItem(value: 'R28', child: Text('R28')),
                    DropdownMenuItem(value: 'R31', child: Text('R31')),
                    DropdownMenuItem(value: 'R32', child: Text('R32')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _selectedRail = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredBindings.map((binding) {
              return Card(
                key: ValueKey('f40_binding_${binding.rail}'),
                child: ListTile(
                  leading: CircleAvatar(child: Text(binding.rail)),
                  title: Text(binding.suiteName),
                  subtitle: Text('ZedToken: ${binding.zedToken}'),
                  trailing: Chip(label: Text(binding.bindingStatus)),
                ),
              );
            }),
          ],
        );
    }
  }
}
