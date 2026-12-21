// Part of #2 (R28-F10)
import 'package:flutter/material.dart';

const String kF10Route = '/vipro-prod/f10-ai-router-dlp';
const String kF10ProviderUnavailableCode = 'CORE10_PROVIDER_UNAVAILABLE';

enum F10ViewState { loading, empty, error, degraded, ready }

class F10AiRouterDlpScreen extends StatefulWidget {
  const F10AiRouterDlpScreen({
    super.key,
    this.initialState = F10ViewState.ready,
    this.initialMode = 'redact_strict',
    this.onRetry,
  });

  static const String routePath = kF10Route;

  final F10ViewState initialState;
  final String initialMode;
  final VoidCallback? onRetry;

  @override
  State<F10AiRouterDlpScreen> createState() => _F10AiRouterDlpScreenState();
}

class _F10AiRouterDlpScreenState extends State<F10AiRouterDlpScreen> {
  late F10ViewState _state;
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
      appBar: AppBar(title: const Text('Private AI Profile Import Tips & DLP Guard')),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    switch (_state) {
      case F10ViewState.loading:
        return const Center(child: CircularProgressIndicator(key: Key('f10_loading_indicator')));
      case F10ViewState.empty:
        return const Center(child: Text('No records configured yet.', key: Key('f10_empty_state')));
      case F10ViewState.error:
        return Center(
          child: Column(
            key: const Key('f10_error_state'),
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Private AI Profile Import Tips & DLP Guard unavailable.'),
              ElevatedButton(
                key: const Key('f10_retry_button'),
                onPressed: () {
                  widget.onRetry?.call();
                  setState(() => _state = F10ViewState.ready);
                },
                child: const Text('Retry'),
              ),
            ],
          ),
        );
      case F10ViewState.degraded:
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              key: const Key('f10_degraded_banner'),
              child: const ListTile(
                title: Text('Degraded Fallback Active'),
                subtitle: Text(kF10ProviderUnavailableCode),
              ),
            ),
            _summaryCard(),
          ],
        );
      case F10ViewState.ready:
        return ListView(padding: const EdgeInsets.all(16), children: [_summaryCard()]);
    }
  }

  Widget _summaryCard() {
    return Card(
      key: const Key('f10_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Mode: $_mode'),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f10_cycle_mode_button'),
              onPressed: () {
                setState(() {
                  _mode = _mode == 'redact_strict' ? 'warn_only' : 'redact_strict';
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
