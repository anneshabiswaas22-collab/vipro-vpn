// Part of #2 (R28-F01)
import 'package:flutter/material.dart';

const String kF01Route = '/vipro-prod/f01-multi-protocol-mesh';
const String kF01ProviderUnavailableCode = 'CORE01_PROVIDER_UNAVAILABLE';

enum F01ViewState { loading, empty, error, degraded, ready }

class F01MultiProtocolMeshScreen extends StatefulWidget {
  const F01MultiProtocolMeshScreen({
    super.key,
    this.initialState = F01ViewState.ready,
    this.initialMode = 'vless_reality',
    this.onRetry,
  });

  static const String routePath = kF01Route;

  final F01ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F01MultiProtocolMeshScreen> createState() => _F01MultiProtocolMeshScreenState();
}

class _F01MultiProtocolMeshScreenState extends State<F01MultiProtocolMeshScreen> {
  late F01ViewState _state;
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
      appBar: AppBar(title: const Text('Multi-Protocol VLESS & WireGuard Mesh Planner')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F01ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f01_loading_indicator')));
      case F01ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f01_empty_state')));
      case F01ViewState.error:
        return Center(
          child: Column(
            key: const Key('f01_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Multi-Protocol VLESS & WireGuard Mesh Planner unavailable.'),
              ElevatedButton(
                key: const Key('f01_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F01ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F01ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f01_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF01ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F01ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f01_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f01_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'vless_reality' ? 'wireguard_kernel' : 'vless_reality';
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
