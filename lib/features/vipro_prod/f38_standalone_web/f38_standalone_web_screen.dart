// Part of #2 (R28-F38), Refs #18
import 'package:flutter/material.dart';

const String kF38StandaloneWebRoute = '/vipro-prod/f38-standalone-web';
const String kF38ProviderUnavailableCode = 'OWN13_PROVIDER_UNAVAILABLE';

enum F38ViewState { loading, empty, error, degraded, ready }

class F38WebRouteTab {
  const F38WebRouteTab({required this.path, required this.label, required this.summary, required this.icon});

  final String path;
  final String label;
  final String summary;
  final IconData icon;
}

class F38OnboardingStep {
  const F38OnboardingStep({required this.id, required this.title, required this.completed});

  final String id;
  final String title;
  final bool completed;

  F38OnboardingStep copyWith({bool? completed}) {
    return F38OnboardingStep(id: id, title: title, completed: completed ?? this.completed);
  }
}

class F38StandaloneWebScreen extends StatefulWidget {
  const F38StandaloneWebScreen({
    super.key,
    this.initialState = F38ViewState.ready,
    this.initialRouteTab = '/overview',
    this.initialSteps = defaultOnboardingSteps,
    this.errorMessage = 'Standalone web portal API failed to respond.',
    this.degradedMessage = 'Web control plane unavailable ($kF38ProviderUnavailableCode). Read-only mode active.',
    this.onRetry,
  });

  static const String routePath = kF38StandaloneWebRoute;

  static const List<F38WebRouteTab> routeTabs = [
    F38WebRouteTab(
      path: '/overview',
      label: 'Overview',
      summary: 'Active tenant KPIs, node health, and session throughput.',
      icon: Icons.dashboard_outlined,
    ),
    F38WebRouteTab(
      path: '/fleet',
      label: 'Fleet',
      summary: 'Managed gateways, OS versions, and heartbeat telemetry.',
      icon: Icons.devices_outlined,
    ),
    F38WebRouteTab(
      path: '/relays',
      label: 'Relays',
      summary: 'Regional relay pools, egress capacity, and drain controls.',
      icon: Icons.router_outlined,
    ),
    F38WebRouteTab(
      path: '/policies',
      label: 'Policies',
      summary: 'Zero-trust ACL rules, split-tunnel lists, and DNS profiles.',
      icon: Icons.policy_outlined,
    ),
    F38WebRouteTab(
      path: '/metering',
      label: 'Metering',
      summary: 'Seat quotas, bandwidth usage rollups, and billing exports.',
      icon: Icons.data_usage_outlined,
    ),
    F38WebRouteTab(
      path: '/audit',
      label: 'Audit',
      summary: 'Immutable admin actions, policy diffs, and sign-in events.',
      icon: Icons.fact_check_outlined,
    ),
  ];

  static const List<F38OnboardingStep> defaultOnboardingSteps = [
    F38OnboardingStep(id: 'ob-1', title: 'Configure identity provider (OIDC)', completed: true),
    F38OnboardingStep(id: 'ob-2', title: 'Enroll first regional relay node', completed: true),
    F38OnboardingStep(id: 'ob-3', title: 'Publish default zero-trust policy', completed: false),
    F38OnboardingStep(id: 'ob-4', title: 'Verify audit log retention sink', completed: false),
  ];

  final F38ViewState initialState;
  final String initialRouteTab;
  final List<F38OnboardingStep> initialSteps;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F38StandaloneWebScreen> createState() => _F38StandaloneWebScreenState();
}

class _F38StandaloneWebScreenState extends State<F38StandaloneWebScreen> {
  late F38ViewState _viewState;
  late String _activeRoute;
  late List<F38OnboardingStep> _steps;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _activeRoute = widget.initialRouteTab;
    _steps = List<F38OnboardingStep>.from(widget.initialSteps);
  }

  double get _onboardingProgress {
    if (_steps.isEmpty) return 0;
    final done = _steps.where((step) => step.completed).length;
    return done / _steps.length;
  }

  void _toggleStep(String stepId) {
    setState(() {
      _steps = _steps.map((step) {
        if (step.id != stepId) return step;
        return step.copyWith(completed: !step.completed);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _steps.isEmpty ? F38ViewState.empty : F38ViewState.ready;
    });
  }

  F38WebRouteTab get _currentTab {
    return F38StandaloneWebScreen.routeTabs.firstWhere(
      (tab) => tab.path == _activeRoute,
      orElse: () => F38StandaloneWebScreen.routeTabs.first,
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Standalone Web Console'),
        actions: [
          IconButton(
            key: const Key('f38_refresh_button'),
            tooltip: 'Refresh web console',
            onPressed: _viewState == F38ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F38ViewState.degraded) _buildDegradedBanner(),
          _buildRouteTabs(),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f38_degraded_banner'),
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

  Widget _buildRouteTabs() {
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: Row(
        children: F38StandaloneWebScreen.routeTabs.map((tab) {
          final selected = tab.path == _activeRoute;
          return Padding(
            padding: const EdgeInsets.only(right: 8),
            child: ChoiceChip(
              key: Key('f38_tab_${tab.path}'),
              avatar: Icon(tab.icon, size: 18),
              label: Text(tab.path),
              selected: selected,
              onSelected: (_) => setState(() => _activeRoute = tab.path),
            ),
          );
        }).toList(),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F38ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f38_loading_indicator')),
          ),
        );
      case F38ViewState.error:
        return Card(
          key: const Key('f38_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load web workspace: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f38_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F38ViewState.empty:
        return const Card(
          key: Key('f38_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No onboarding tasks or workspace modules configured yet.')),
          ),
        );
      case F38ViewState.degraded:
      case F38ViewState.ready:
        final tab = _currentTab;
        final percent = (_onboardingProgress * 100).round();
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Card(
              key: const Key('f38_active_route_card'),
              child: ListTile(
                leading: Icon(tab.icon),
                title: Text('${tab.label} (${tab.path})'),
                subtitle: Text(tab.summary),
              ),
            ),
            const SizedBox(height: 12),
            Card(
              key: const Key('f38_onboarding_card'),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Text('Onboarding Progress', style: theme.textTheme.titleMedium),
                        Text('$percent%', key: const Key('f38_onboarding_percent')),
                      ],
                    ),
                    const SizedBox(height: 8),
                    LinearProgressIndicator(value: _onboardingProgress),
                    const SizedBox(height: 8),
                    ..._steps.map((step) {
                      return CheckboxListTile(
                        key: Key('f38_step_${step.id}'),
                        contentPadding: EdgeInsets.zero,
                        title: Text(step.title),
                        value: step.completed,
                        onChanged: (_) => _toggleStep(step.id),
                      );
                    }),
                  ],
                ),
              ),
            ),
          ],
        );
    }
  }
}
