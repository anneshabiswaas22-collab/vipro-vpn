// Part of #2 (R28-F11)
import 'package:flutter/material.dart';

const String kF11Route = '/vipro-prod/f11-telemetry-metering';
const String kF11ProviderUnavailableCode = 'CORE11_PROVIDER_UNAVAILABLE';

enum F11ViewState { loading, empty, error, degraded, ready }

class F11TelemetryMeteringScreen extends StatefulWidget {
  const F11TelemetryMeteringScreen({
    super.key,
    this.initialState = F11ViewState.ready,
    this.initialMode = 'opt_in_minimal',
    this.onRetry,
  });

  static const String routePath = kF11Route;

  final F11ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F11TelemetryMeteringScreen> createState() => _F11TelemetryMeteringScreenState();
}

class _F11TelemetryMeteringScreenState extends State<F11TelemetryMeteringScreen> {
  late F11ViewState _state;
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
      appBar: AppBar(title: const Text('Opt-In Tenant Usage & Error Telemetry Metering')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F11ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f11_loading_indicator')));
      case F11ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f11_empty_state')));
      case F11ViewState.error:
        return Center(
          child: Column(
            key: const Key('f11_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Opt-In Tenant Usage & Error Telemetry Metering unavailable.'),
              ElevatedButton(
                key: const Key('f11_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F11ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F11ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f11_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF11ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F11ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f11_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f11_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'opt_in_minimal' ? 'opt_in_full' : 'opt_in_minimal';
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
