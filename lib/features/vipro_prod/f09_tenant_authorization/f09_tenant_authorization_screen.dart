// Part of #2 (R28-F09)
import 'package:flutter/material.dart';

const String kF09Route = '/vipro-prod/f09-tenant-authorization';
const String kF09ProviderUnavailableCode = 'CORE09_PROVIDER_UNAVAILABLE';

enum F09ViewState { loading, empty, error, degraded, ready }

class F09TenantAuthorizationScreen extends StatefulWidget {
  const F09TenantAuthorizationScreen({
    super.key,
    this.initialState = F09ViewState.ready,
    this.initialMode = 'least_privilege',
    this.onRetry,
  });

  static const String routePath = kF09Route;

  final F09ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F09TenantAuthorizationScreen> createState() => _F09TenantAuthorizationScreenState();
}

class _F09TenantAuthorizationScreenState extends State<F09TenantAuthorizationScreen> {
  late F09ViewState _state;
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
      appBar: AppBar(title: const Text('Tenant Health View & Service Check Authorization')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F09ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f09_loading_indicator')));
      case F09ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f09_empty_state')));
      case F09ViewState.error:
        return Center(
          child: Column(
            key: const Key('f09_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Tenant Health View & Service Check Authorization unavailable.'),
              ElevatedButton(
                key: const Key('f09_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F09ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F09ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f09_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF09ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F09ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f09_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f09_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'least_privilege' ? 'auditor_readonly' : 'least_privilege';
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
