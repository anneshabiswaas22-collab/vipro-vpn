// Part of #2 (R28-F05)
import 'package:flutter/material.dart';

const String kF05Route = '/vipro-prod/f05-tenant-metering';
const String kF05ProviderUnavailableCode = 'CORE05_PROVIDER_UNAVAILABLE';

enum F05ViewState { loading, empty, error, degraded, ready }

class F05TenantMeteringScreen extends StatefulWidget {
  const F05TenantMeteringScreen({
    super.key,
    this.initialState = F05ViewState.ready,
    this.initialMode = 'soft_quota',
    this.onRetry,
  });

  static const String routePath = kF05Route;

  final F05ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F05TenantMeteringScreen> createState() => _F05TenantMeteringScreenState();
}

class _F05TenantMeteringScreenState extends State<F05TenantMeteringScreen> {
  late F05ViewState _state;
  late String _mode;

  @override
  void initState() {
    super.initState();
    _state = widget.initialState;
    _mode = widget.initialMode;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Tenant Bandwidth Metering & Signed Abuse Limits')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F05ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f05_loading_indicator')));
      case F05ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f05_empty_state')));
      case F05ViewState.error:
        return Center(
          child: Column(
            key: const Key('f05_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Tenant Bandwidth Metering & Signed Abuse Limits unavailable.'),
              ElevatedButton(
                key: const Key('f05_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F05ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F05ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f05_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF05ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F05ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f05_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f05_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'soft_quota' ? 'hard_cap' : 'soft_quota';
                });
              },
              child: const Text('Switch Mode'),
            ),
          ],
        ),
      ),
    );
  }
}
