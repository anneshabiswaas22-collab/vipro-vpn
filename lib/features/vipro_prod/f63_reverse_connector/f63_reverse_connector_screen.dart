// Part of #3 (R28-F63)
import 'package:flutter/material.dart';

const String kF63ReverseConnectorRoute = '/vipro-prod/f63-reverse-connector';
const String kF63ProviderUnavailableCode = 'CORE63_PROVIDER_UNAVAILABLE';

enum F63ViewState { loading, empty, error, degraded, ready }

class F63InternalAppRoute {
  const F63InternalAppRoute({
    required this.id,
    required this.appName,
    required this.protocol,
    required this.port,
    required this.mtlsEnabled,
    required this.active,
  });

  final String id;
  final String appName;
  final String protocol;
  final int port;
  final bool mtlsEnabled;
  final bool active;

  F63InternalAppRoute copyWith({String? protocol, int? port, bool? mtlsEnabled, bool? active}) {
    return F63InternalAppRoute(
      id: id,
      appName: appName,
      protocol: protocol ?? this.protocol,
      port: port ?? this.port,
      mtlsEnabled: mtlsEnabled ?? this.mtlsEnabled,
      active: active ?? this.active,
    );
  }
}

class F63ReverseConnectorScreen extends StatefulWidget {
  const F63ReverseConnectorScreen({
    super.key,
    this.initialState = F63ViewState.ready,
    this.initialRoutes = defaultRoutes,
    this.initialMtlsEnabled = true,
    this.initialProtocol = 'HTTPS',
    this.initialPort = 8443,
    this.errorMessage = 'Reverse connector tunnel agent did not respond.',
    this.degradedMessage = 'Reverse connector offline ($kF63ProviderUnavailableCode). Serving cached app routes.',
    this.onRetry,
  });

  static const String routePath = kF63ReverseConnectorRoute;

  static const List<F63InternalAppRoute> defaultRoutes = [
    F63InternalAppRoute(
      id: 'app-admin',
      appName: 'Internal Admin Console',
      protocol: 'HTTPS',
      port: 8443,
      mtlsEnabled: true,
      active: true,
    ),
    F63InternalAppRoute(
      id: 'app-db',
      appName: 'Staging Postgres',
      protocol: 'TCP',
      port: 5432,
      mtlsEnabled: true,
      active: false,
    ),
    F63InternalAppRoute(
      id: 'app-bastion',
      appName: 'Ops SSH Bastion',
      protocol: 'SSH',
      port: 2222,
      mtlsEnabled: false,
      active: false,
    ),
  ];

  final F63ViewState initialState;
  final List<F63InternalAppRoute> initialRoutes;
  final bool initialMtlsEnabled;
  final String initialProtocol;
  final int initialPort;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F63ReverseConnectorScreen> createState() => _F63ReverseConnectorScreenState();
}

class _F63ReverseConnectorScreenState extends State<F63ReverseConnectorScreen> {
  static const List<(String, int)> _protocolCycle = [('HTTPS', 8443), ('TCP', 5432), ('SSH', 2222)];

  late F63ViewState _viewState;
  late List<F63InternalAppRoute> _routes;
  late bool _mtlsEnabled;
  late String _protocol;
  late int _port;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _routes = List<F63InternalAppRoute>.from(widget.initialRoutes);
    _mtlsEnabled = widget.initialMtlsEnabled;
    _protocol = widget.initialProtocol;
    _port = widget.initialPort;
  }

  void _toggleMtls(bool enabled) {
    setState(() {
      _mtlsEnabled = enabled;
      _routes = _routes.map((route) {
        if (!route.active) return route;
        return route.copyWith(mtlsEnabled: enabled);
      }).toList();
      _statusMessage = enabled
          ? 'Mutual TLS enforcement enabled for active connector.'
          : 'Mutual TLS enforcement disabled for active connector.';
    });
  }

  void _cycleProtocol() {
    final idx = _protocolCycle.indexWhere((pair) => pair.$1 == _protocol);
    final next = _protocolCycle[(idx + 1) % _protocolCycle.length];
    setState(() {
      _protocol = next.$1;
      _port = next.$2;
      _routes = _routes.map((route) {
        if (!route.active) return route;
        return route.copyWith(protocol: next.$1, port: next.$2);
      }).toList();
      _statusMessage = _viewState == F63ViewState.degraded
          ? 'Updated endpoint to ${next.$1}:${next.$2} locally ($kF63ProviderUnavailableCode).'
          : 'Connector endpoint switched to ${next.$1}:${next.$2}.';
    });
  }

  void _activateRoute(String routeId) {
    setState(() {
      _routes = _routes.map((route) {
        final isTarget = route.id == routeId;
        if (isTarget) {
          _protocol = route.protocol;
          _port = route.port;
          _mtlsEnabled = route.mtlsEnabled;
          _statusMessage = 'Activated reverse connector for ${route.appName}.';
        }
        return route.copyWith(active: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _routes.isEmpty ? F63ViewState.empty : F63ViewState.ready;
      _statusMessage = 'Internal app reverse connector routes refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Reverse App Connector'),
        actions: [
          IconButton(
            key: const Key('f63_refresh_button'),
            tooltip: 'Refresh connector routes',
            onPressed: _viewState == F63ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F63ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f63_degraded_banner'),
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
      key: const Key('f63_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Private App Tunnel', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f63_endpoint_chip'),
              avatar: const Icon(Icons.settings_input_component, size: 18),
              label: Text('$_protocol:$_port'),
            ),
            Chip(
              key: const Key('f63_mtls_chip'),
              avatar: Icon(_mtlsEnabled ? Icons.verified_user : Icons.gpp_maybe_outlined, size: 18),
              label: Text(_mtlsEnabled ? 'mTLS Required' : 'mTLS Optional'),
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
            Text('Connector Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f63_mtls_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Require Mutual TLS (mTLS)'),
              subtitle: const Text('Authenticate both reverse tunnel peer and internal service'),
              value: _mtlsEnabled,
              onChanged: _toggleMtls,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f63_cycle_protocol_button'),
              onPressed: _cycleProtocol,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle Protocol & Port'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f63_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F63ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f63_loading_indicator')),
          ),
        );
      case F63ViewState.error:
        return Card(
          key: const Key('f63_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load reverse routes: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f63_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F63ViewState.empty:
        return const Card(
          key: Key('f63_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No private internal apps registered.')),
          ),
        );
      case F63ViewState.degraded:
      case F63ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Internal Applications', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._routes.map((route) {
              return Card(
                key: ValueKey('f63_route_${route.id}'),
                child: ListTile(
                  leading: Icon(route.active ? Icons.dns : Icons.dns_outlined),
                  title: Text(route.appName),
                  subtitle: Text(
                    '${route.protocol}:${route.port} - '
                    '${route.mtlsEnabled ? 'mTLS On' : 'mTLS Off'}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f63_activate_${route.id}'),
                    onPressed: route.active ? null : () => _activateRoute(route.id),
                    child: Text(route.active ? 'Active' : 'Activate'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
