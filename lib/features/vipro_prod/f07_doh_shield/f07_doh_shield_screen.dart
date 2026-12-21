// Part of #2 (R28-F07)
import 'package:flutter/material.dart';

const String kF07Route = '/vipro-prod/f07-doh-shield';
const String kF07ProviderUnavailableCode = 'CORE07_PROVIDER_UNAVAILABLE';

enum F07ViewState { loading, empty, error, degraded, ready }

class F07DohShieldScreen extends StatefulWidget {
  const F07DohShieldScreen({
    super.key,
    this.initialState = F07ViewState.ready,
    this.initialMode = 'strict_block',
    this.onRetry,
  });

  static const String routePath = kF07Route;

  final F07ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F07DohShieldScreen> createState() => _F07DohShieldScreenState();
}

class _F07DohShieldScreenState extends State<F07DohShieldScreen> {
  late F07ViewState _state;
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
      appBar: AppBar(title: const Text('Scheduled DNS-over-HTTPS Ad & Tracker Shield')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F07ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f07_loading_indicator')));
      case F07ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f07_empty_state')));
      case F07ViewState.error:
        return Center(
          child: Column(
            key: const Key('f07_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Scheduled DNS-over-HTTPS Ad & Tracker Shield unavailable.'),
              ElevatedButton(
                key: const Key('f07_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F07ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F07ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f07_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF07ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F07ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f07_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f07_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'strict_block' ? 'balanced_filter' : 'strict_block';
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
