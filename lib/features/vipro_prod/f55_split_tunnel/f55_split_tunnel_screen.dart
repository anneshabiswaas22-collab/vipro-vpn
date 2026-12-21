// Part of #3 (R28-F55)
import 'package:flutter/material.dart';

const String kF55SplitTunnelRoute = '/vipro-prod/f55-split-tunnel';
const String kF55ProviderUnavailableCode = 'CORE55_PROVIDER_UNAVAILABLE';

enum F55ViewState { loading, empty, error, degraded, ready }

class F55TunnelApp {
  const F55TunnelApp({
    required this.id,
    required this.name,
    required this.bundleId,
    required this.platform,
    required this.selected,
  });

  final String id;
  final String name;
  final String bundleId;
  final String platform;
  final bool selected;

  F55TunnelApp copyWith({bool? selected}) {
    return F55TunnelApp(
      id: id,
      name: name,
      bundleId: bundleId,
      platform: platform,
      selected: selected ?? this.selected,
    );
  }
}

class F55SplitTunnelScreen extends StatefulWidget {
  const F55SplitTunnelScreen({
    super.key,
    this.initialState = F55ViewState.ready,
    this.initialApps = defaultApps,
    this.initialMode = 'exclude',
    this.errorMessage = 'Per-app routing table service timed out.',
    this.degradedMessage = 'Split tunnel driver offline ($kF55ProviderUnavailableCode). Showing last saved app rules.',
    this.onRetry,
  });

  static const String routePath = kF55SplitTunnelRoute;

  static const List<F55TunnelApp> defaultApps = [
    F55TunnelApp(
      id: 'app-1',
      name: 'Local LAN Printing',
      bundleId: 'org.cups.printd',
      platform: 'desktop',
      selected: true,
    ),
    F55TunnelApp(
      id: 'app-2',
      name: 'Corporate Browser',
      bundleId: 'com.vipro.browser',
      platform: 'desktop',
      selected: false,
    ),
    F55TunnelApp(id: 'app-3', name: 'Banking Mobile', bundleId: 'in.bank.mobile', platform: 'mobile', selected: true),
  ];

  final F55ViewState initialState;
  final List<F55TunnelApp> initialApps;
  final String initialMode;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F55SplitTunnelScreen> createState() => _F55SplitTunnelScreenState();
}

class _F55SplitTunnelScreenState extends State<F55SplitTunnelScreen> {
  late F55ViewState _viewState;
  late List<F55TunnelApp> _apps;
  late String _mode;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _apps = List<F55TunnelApp>.from(widget.initialApps);
    _mode = widget.initialMode;
  }

  int get _selectedCount => _apps.where((app) => app.selected).length;

  void _setMode(String mode) {
    setState(() {
      _mode = mode;
      _statusMessage = _viewState == F55ViewState.degraded
          ? 'Mode switched to $mode locally ($kF55ProviderUnavailableCode).'
          : 'Split tunnel mode set to $mode.';
    });
  }

  void _toggleApp(String appId, bool selected) {
    setState(() {
      _apps = _apps.map((app) {
        if (app.id != appId) return app;
        _statusMessage = selected ? '${app.name} added to $_mode list.' : '${app.name} removed from $_mode list.';
        return app.copyWith(selected: selected);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _apps.isEmpty ? F55ViewState.empty : F55ViewState.ready;
      _statusMessage = 'Per-app split tunnel list refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Per-App Split Tunneling'),
        actions: [
          IconButton(
            key: const Key('f55_refresh_button'),
            tooltip: 'Refresh app rules',
            onPressed: _viewState == F55ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F55ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f55_degraded_banner'),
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
      key: const Key('f55_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Routing Mode', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f55_mode_chip'),
              avatar: const Icon(Icons.call_split, size: 18),
              label: Text('Mode: $_mode'),
            ),
            Chip(
              key: const Key('f55_count_chip'),
              avatar: const Icon(Icons.apps, size: 18),
              label: Text('$_selectedCount/${_apps.length} Selected'),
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
            Text('Mode Selection', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              children: [
                ChoiceChip(
                  key: const Key('f55_mode_include'),
                  label: const Text('Include'),
                  selected: _mode == 'include',
                  onSelected: (_) => _setMode('include'),
                ),
                ChoiceChip(
                  key: const Key('f55_mode_exclude'),
                  label: const Text('Exclude'),
                  selected: _mode == 'exclude',
                  onSelected: (_) => _setMode('exclude'),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f55_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F55ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f55_loading_indicator')),
          ),
        );
      case F55ViewState.error:
        return Card(
          key: const Key('f55_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load app list: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f55_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F55ViewState.empty:
        return const Card(
          key: Key('f55_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No desktop or mobile apps configured for split routing.')),
          ),
        );
      case F55ViewState.degraded:
      case F55ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Application Rules', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._apps.map((app) {
              return Card(
                key: ValueKey('f55_app_${app.id}'),
                child: SwitchListTile(
                  key: Key('f55_toggle_${app.id}'),
                  secondary: Icon(app.platform == 'mobile' ? Icons.smartphone : Icons.laptop),
                  title: Text(app.name),
                  subtitle: Text('${app.bundleId} (${app.platform})'),
                  value: app.selected,
                  onChanged: (value) => _toggleApp(app.id, value),
                ),
              );
            }),
          ],
        );
    }
  }
}
