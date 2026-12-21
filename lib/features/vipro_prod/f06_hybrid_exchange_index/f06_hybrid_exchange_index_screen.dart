// Part of #2 (R28-F06)
import 'package:flutter/material.dart';

const String kF06Route = '/vipro-prod/f06-hybrid-exchange-index';
const String kF06ProviderUnavailableCode = 'CORE06_PROVIDER_UNAVAILABLE';

enum F06ViewState { loading, empty, error, degraded, ready }

class F06HybridExchangeIndexScreen extends StatefulWidget {
  const F06HybridExchangeIndexScreen({
    super.key,
    this.initialState = F06ViewState.ready,
    this.initialMode = 'x25519_mlkem768',
    this.onRetry,
  });

  static const String routePath = kF06Route;

  final F06ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F06HybridExchangeIndexScreen> createState() => _F06HybridExchangeIndexScreenState();
}

class _F06HybridExchangeIndexScreenState extends State<F06HybridExchangeIndexScreen> {
  late F06ViewState _state;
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
      appBar: AppBar(title: const Text('Federated Hybrid Key Exchange Index')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F06ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f06_loading_indicator')));
      case F06ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f06_empty_state')));
      case F06ViewState.error:
        return Center(
          child: Column(
            key: const Key('f06_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Federated Hybrid Key Exchange Index unavailable.'),
              ElevatedButton(
                key: const Key('f06_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F06ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F06ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f06_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF06ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F06ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f06_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f06_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'x25519_mlkem768' ? 'x25519_classic' : 'x25519_mlkem768';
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
