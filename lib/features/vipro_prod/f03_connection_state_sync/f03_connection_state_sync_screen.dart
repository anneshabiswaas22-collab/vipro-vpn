// Part of #2 (R28-F03)
import 'package:flutter/material.dart';

const String kF03Route = '/vipro-prod/f03-connection-state-sync';
const String kF03ProviderUnavailableCode = 'CORE03_PROVIDER_UNAVAILABLE';

enum F03ViewState { loading, empty, error, degraded, ready }

class F03ConnectionStateSyncScreen extends StatefulWidget {
  const F03ConnectionStateSyncScreen({
    super.key,
    this.initialState = F03ViewState.ready,
    this.initialMode = 'active_primary',
    this.onRetry,
  });

  static const String routePath = kF03Route;

  final F03ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F03ConnectionStateSyncScreen> createState() => _F03ConnectionStateSyncScreenState();
}

class _F03ConnectionStateSyncScreenState extends State<F03ConnectionStateSyncScreen> {
  late F03ViewState _state;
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
      appBar: AppBar(title: const Text('Local Session Connection State Sync')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F03ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f03_loading_indicator')));
      case F03ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f03_empty_state')));
      case F03ViewState.error:
        return Center(
          child: Column(
            key: const Key('f03_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Local Session Connection State Sync unavailable.'),
              ElevatedButton(
                key: const Key('f03_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F03ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F03ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f03_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF03ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F03ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f03_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f03_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'active_primary' ? 'standby_mirror' : 'active_primary';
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
