// Part of #2 (R28-F02)
import 'package:flutter/material.dart';

const String kF02Route = '/vipro-prod/f02-enterprise-split-tunneling';
const String kF02ProviderUnavailableCode = 'CORE02_PROVIDER_UNAVAILABLE';

enum F02ViewState { loading, empty, error, degraded, ready }

class F02EnterpriseSplitTunnelingScreen extends StatefulWidget {
  const F02EnterpriseSplitTunnelingScreen({
    super.key,
    this.initialState = F02ViewState.ready,
    this.initialMode = 'include_cidr',
    this.onRetry,
  });

  static const String routePath = kF02Route;

  final F02ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F02EnterpriseSplitTunnelingScreen> createState() => _F02EnterpriseSplitTunnelingScreenState();
}

class _F02EnterpriseSplitTunnelingScreenState extends State<F02EnterpriseSplitTunnelingScreen> {
  late F02ViewState _state;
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
      appBar: AppBar(title: const Text('Enterprise Split-Tunneling Policy Compiler')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F02ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f02_loading_indicator')));
      case F02ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f02_empty_state')));
      case F02ViewState.error:
        return Center(
          child: Column(
            key: const Key('f02_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Enterprise Split-Tunneling Policy Compiler unavailable.'),
              ElevatedButton(
                key: const Key('f02_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F02ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F02ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f02_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF02ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F02ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f02_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f02_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'include_cidr' ? 'exclude_cidr' : 'include_cidr';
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
