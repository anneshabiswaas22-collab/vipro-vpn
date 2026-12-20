// Part of #2 (R28-F20), Refs #18
import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

const String f20BillingFeatureId = 'R28-F20';
const String f20BillingSlug = 'stripe-usage-metering-self-serve-billing';
const String f20BillingTitle = 'Usage Metering & Self-Serve Billing';
const String f20BillingEndpoint = '/api/v2/vipro_vpn/stripe-usage-metering-self-serve-billing';
const String f20ProviderUnavailableCode = 'OWN14_PROVIDER_UNAVAILABLE';

/// Registers the R28-F20 billing feature in the Vipro production registry.
void registerF20BillingFeature({ViproProdClient? client}) {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: f20BillingFeatureId,
      slug: f20BillingSlug,
      title: f20BillingTitle,
      endpoint: f20BillingEndpoint,
      builder: (_) => F20BillingScreen(client: client),
    ),
  );
}

enum _BillingViewState { loading, empty, error, ready }

/// Stripe usage metering and self-serve billing screen for R28-F20.
class F20BillingScreen extends StatefulWidget {
  const F20BillingScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F20BillingScreen> createState() => _F20BillingScreenState();
}

class _F20BillingScreenState extends State<F20BillingScreen> {
  late final ViproProdClient _client = widget.client ?? ViproProdClient.defaultLocal();

  _BillingViewState _viewState = _BillingViewState.loading;
  bool _isDegraded = false;
  bool _isSubmitting = false;
  String? _degradedBannerText;
  String? _errorMessage;
  String? _statusMessage;
  String _selectedPlan = 'pro';
  double _usageGb = 0;
  double _quotaGb = 0;
  List<Map<String, dynamic>> _invoices = const [];

  @override
  void initState() {
    super.initState();
    _loadBilling();
  }

  Future<void> _loadBilling() async {
    setState(() {
      _viewState = _BillingViewState.loading;
      _errorMessage = null;
      _statusMessage = null;
    });

    try {
      final response = await _client.getJson(f20BillingEndpoint);
      final errorCode = response['error_code']?.toString() ?? response['code']?.toString();
      final degraded =
          response['degraded'] == true || response['status'] == 'degraded' || errorCode == f20ProviderUnavailableCode;

      final rawInvoices = response['invoices'];
      final parsedInvoices = <Map<String, dynamic>>[];
      if (rawInvoices is List) {
        for (final item in rawInvoices) {
          if (item is Map) {
            parsedInvoices.add(Map<String, dynamic>.from(item));
          }
        }
      }

      final usage = (response['usage_gb'] is num) ? (response['usage_gb'] as num).toDouble() : 0.0;
      final quota = (response['quota_gb'] is num) ? (response['quota_gb'] as num).toDouble() : 0.0;
      final plan = response['plan']?.toString() ?? 'pro';
      final hasData = parsedInvoices.isNotEmpty || usage > 0 || quota > 0 || response.containsKey('plan');

      if (!mounted) return;
      setState(() {
        _isDegraded = degraded;
        _degradedBannerText = errorCode == f20ProviderUnavailableCode
            ? 'OWN14_PROVIDER_UNAVAILABLE: Billing provider is temporarily unreachable. Showing read-only snapshot.'
            : (response['reason']?.toString() ?? 'Billing service is operating in degraded mode.');
        _usageGb = usage;
        _quotaGb = quota;
        _selectedPlan = plan;
        _invoices = parsedInvoices;
        _viewState = hasData || degraded ? _BillingViewState.ready : _BillingViewState.empty;
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _errorMessage = err.toString();
        _viewState = _BillingViewState.error;
      });
    }
  }

  Future<void> _submitAction(String action, {Map<String, dynamic>? extra}) async {
    setState(() {
      _isSubmitting = true;
      _statusMessage = null;
    });

    try {
      final body = <String, dynamic>{'action': action, if (extra != null) ...extra};
      final key = 'f20-$action-${DateTime.now().millisecondsSinceEpoch}';
      final result = await _client.postJson(f20BillingEndpoint, body, idempotencyKey: key);

      if (!mounted) return;
      setState(() {
        _statusMessage = result['message']?.toString() ?? 'Billing action completed.';
      });
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _statusMessage = 'Billing action failed: $err';
      });
    } finally {
      if (mounted) {
        setState(() => _isSubmitting = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text(f20BillingTitle),
        actions: [
          IconButton(
            key: const Key('f20_refresh_button'),
            tooltip: 'Refresh billing data',
            icon: const Icon(Icons.refresh),
            onPressed: _loadBilling,
          ),
        ],
      ),
      body: _buildBody(context),
    );
  }

  Widget _buildBody(BuildContext context) {
    switch (_viewState) {
      case _BillingViewState.loading:
        return const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(key: Key('f20_loading_indicator')),
              SizedBox(height: 12),
              Text('Loading usage and billing summary...'),
            ],
          ),
        );
      case _BillingViewState.error:
        return Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.error_outline, size: 48, color: Colors.redAccent),
                const SizedBox(height: 12),
                Text('Unable to load billing data.', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 8),
                Text(_errorMessage ?? 'Unknown error', textAlign: TextAlign.center),
                const SizedBox(height: 16),
                ElevatedButton.icon(
                  key: const Key('f20_retry_button'),
                  onPressed: _loadBilling,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case _BillingViewState.empty:
        return Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.receipt_long_outlined, size: 48, color: Colors.grey),
              const SizedBox(height: 8),
              const Text('No billing records found yet.', key: Key('f20_empty_text')),
              const SizedBox(height: 12),
              ElevatedButton(
                key: const Key('f20_empty_portal_button'),
                onPressed: _isSubmitting ? null : () => _submitAction('open_portal'),
                child: const Text('Open Billing Portal'),
              ),
            ],
          ),
        );
      case _BillingViewState.ready:
        final ratio = _quotaGb > 0 ? (_usageGb / _quotaGb).clamp(0.0, 1.0) : 0.0;
        return ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_isDegraded) _buildDegradedBanner(),
            if (_statusMessage != null) _buildStatusBanner(_statusMessage!),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('Metered Usage', style: Theme.of(context).textTheme.titleMedium),
                    const SizedBox(height: 8),
                    Text('${_usageGb.toStringAsFixed(1)} GB / ${_quotaGb.toStringAsFixed(1)} GB'),
                    const SizedBox(height: 8),
                    LinearProgressIndicator(value: ratio),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text('Self-Serve Plan', style: Theme.of(context).textTheme.titleMedium),
                    const SizedBox(height: 8),
                    DropdownButtonFormField<String>(
                      key: const Key('f20_plan_dropdown'),
                      value: const ['free', 'pro', 'team'].contains(_selectedPlan) ? _selectedPlan : 'pro',
                      items: const [
                        DropdownMenuItem(value: 'free', child: Text('Free Tier')),
                        DropdownMenuItem(value: 'pro', child: Text('Pro Plan')),
                        DropdownMenuItem(value: 'team', child: Text('Team Plan')),
                      ],
                      onChanged: _isDegraded
                          ? null
                          : (val) {
                              if (val != null) setState(() => _selectedPlan = val);
                            },
                    ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        ElevatedButton(
                          key: const Key('f20_update_plan_button'),
                          onPressed: (_isSubmitting || _isDegraded)
                              ? null
                              : () => _submitAction('change_plan', extra: {'plan': _selectedPlan}),
                          child: const Text('Update Plan'),
                        ),
                        OutlinedButton(
                          key: const Key('f20_portal_button'),
                          onPressed: (_isSubmitting || _isDegraded) ? null : () => _submitAction('open_portal'),
                          child: const Text('Open Billing Portal'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 16),
            Text('Recent Invoices', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            if (_invoices.isEmpty)
              const Text('No invoices issued in this cycle.')
            else
              ..._invoices.map(_buildInvoiceTile),
          ],
        );
    }
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f20_degraded_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.orange.shade100,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.orange.shade800),
      ),
      child: Row(
        children: [
          Icon(Icons.cloud_off, color: Colors.orange.shade900),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              _degradedBannerText ?? f20ProviderUnavailableCode,
              style: TextStyle(color: Colors.orange.shade900),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildStatusBanner(String message) {
    return Container(
      key: const Key('f20_status_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.green.shade50,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.green.shade300),
      ),
      child: Text(message),
    );
  }

  Widget _buildInvoiceTile(Map<String, dynamic> invoice) {
    final id = (invoice['id'] ?? 'inv').toString();
    final amount = (invoice['amount'] ?? '--').toString();
    final status = (invoice['status'] ?? 'unknown').toString();
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: ListTile(
        leading: const Icon(Icons.description_outlined),
        title: Text('Invoice $id'),
        subtitle: Text('Status: $status'),
        trailing: Text(amount),
      ),
    );
  }
}
