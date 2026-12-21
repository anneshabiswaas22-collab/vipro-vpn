// Part of #2 (R28-F08)
import 'package:flutter/material.dart';

const String kF08Route = '/vipro-prod/f08-fleet-policy';
const String kF08ProviderUnavailableCode = 'CORE08_PROVIDER_UNAVAILABLE';

enum F08ViewState { loading, empty, error, degraded, ready }

class F08FleetPolicyScreen extends StatefulWidget {
  const F08FleetPolicyScreen({
    super.key,
    this.initialState = F08ViewState.ready,
    this.initialMode = 'enforced_lock',
    this.onRetry,
  });

  static const String routePath = kF08Route;

  final F08ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F08FleetPolicyScreen> createState() => _F08FleetPolicyScreenState();
}

class _F08FleetPolicyScreenState extends State<F08FleetPolicyScreen> {
  late F08ViewState _state;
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
      appBar: AppBar(title: const Text('Signed Fleet VPN & Kill-Switch Policies')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F08ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f08_loading_indicator')));
      case F08ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f08_empty_state')));
      case F08ViewState.error:
        return Center(
          child: Column(
            key: const Key('f08_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Signed Fleet VPN & Kill-Switch Policies unavailable.'),
              ElevatedButton(
                key: const Key('f08_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F08ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F08ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f08_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF08ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F08ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f08_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f08_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'enforced_lock' ? 'grace_window' : 'enforced_lock';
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
