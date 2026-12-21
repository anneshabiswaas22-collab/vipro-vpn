// Part of #2 (R28-F04)
import 'package:flutter/material.dart';

const String kF04Route = '/vipro-prod/f04-regional-health-reports';
const String kF04ProviderUnavailableCode = 'CORE04_PROVIDER_UNAVAILABLE';

enum F04ViewState { loading, empty, error, degraded, ready }

class F04RegionalHealthReportsScreen extends StatefulWidget {
  const F04RegionalHealthReportsScreen({
    super.key,
    this.initialState = F04ViewState.ready,
    this.initialMode = 'signed_probe',
    this.onRetry,
  });

  static const String routePath = kF04Route;

  final F04ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F04RegionalHealthReportsScreen> createState() => _F04RegionalHealthReportsScreenState();
}

class _F04RegionalHealthReportsScreenState extends State<F04RegionalHealthReportsScreen> {
  late F04ViewState _state;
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
      appBar: AppBar(title: const Text('Regional Service Health Evidence Reports')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F04ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f04_loading_indicator')));
      case F04ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f04_empty_state')));
      case F04ViewState.error:
        return Center(
          child: Column(
            key: const Key('f04_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Regional Service Health Evidence Reports unavailable.'),
              ElevatedButton(
                key: const Key('f04_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F04ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F04ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f04_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF04ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F04ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f04_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f04_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'signed_probe' ? 'quorum_verified' : 'signed_probe';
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
