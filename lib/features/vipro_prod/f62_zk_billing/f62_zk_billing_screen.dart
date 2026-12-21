// Part of #3 (R28-F62)
import 'package:flutter/material.dart';

const String kF62ZkBillingRoute = '/vipro-prod/f62-zk-billing';
const String kF62ProviderUnavailableCode = 'CORE62_PROVIDER_UNAVAILABLE';

enum F62ViewState { loading, empty, error, degraded, ready }

class F62VoucherCommitment {
  const F62VoucherCommitment({
    required this.id,
    required this.tierName,
    required this.blindedCommitment,
    required this.credits,
    required this.redeemed,
  });

  final String id;
  final String tierName;
  final String blindedCommitment;
  final int credits;
  final bool redeemed;

  F62VoucherCommitment copyWith({String? tierName, String? blindedCommitment, int? credits, bool? redeemed}) {
    return F62VoucherCommitment(
      id: id,
      tierName: tierName ?? this.tierName,
      blindedCommitment: blindedCommitment ?? this.blindedCommitment,
      credits: credits ?? this.credits,
      redeemed: redeemed ?? this.redeemed,
    );
  }
}

class F62ZkBillingScreen extends StatefulWidget {
  const F62ZkBillingScreen({
    super.key,
    this.initialState = F62ViewState.ready,
    this.initialVouchers = defaultVouchers,
    this.initialBlindMetadata = true,
    this.initialTierCredits = 120,
    this.errorMessage = 'Zero-knowledge billing verifier did not respond.',
    this.degradedMessage = 'ZK billing provider offline ($kF62ProviderUnavailableCode). Showing cached commitments.',
    this.onRetry,
  });

  static const String routePath = kF62ZkBillingRoute;

  static const List<F62VoucherCommitment> defaultVouchers = [
    F62VoucherCommitment(
      id: 'zk-01',
      tierName: 'Privacy Pro',
      blindedCommitment: '0x9f4a...7c21e0',
      credits: 120,
      redeemed: false,
    ),
    F62VoucherCommitment(
      id: 'zk-02',
      tierName: 'Team Relay',
      blindedCommitment: '0x3b8d...44a10f',
      credits: 300,
      redeemed: false,
    ),
    F62VoucherCommitment(
      id: 'zk-03',
      tierName: 'Starter Anon',
      blindedCommitment: '0x7e1c...90d2b4',
      credits: 30,
      redeemed: true,
    ),
  ];

  final F62ViewState initialState;
  final List<F62VoucherCommitment> initialVouchers;
  final bool initialBlindMetadata;
  final int initialTierCredits;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F62ZkBillingScreen> createState() => _F62ZkBillingScreenState();
}

class _F62ZkBillingScreenState extends State<F62ZkBillingScreen> {
  late F62ViewState _viewState;
  late List<F62VoucherCommitment> _vouchers;
  late bool _blindMetadata;
  late int _tierCredits;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _vouchers = List<F62VoucherCommitment>.from(widget.initialVouchers);
    _blindMetadata = widget.initialBlindMetadata;
    _tierCredits = widget.initialTierCredits;
  }

  void _toggleBlindMetadata(bool enabled) {
    setState(() {
      _blindMetadata = enabled;
      _statusMessage = enabled
          ? 'Blinded voucher metadata protection enabled.'
          : 'Blinded voucher metadata protection disabled.';
    });
  }

  void _mintCommitment() {
    final nextCredits = _tierCredits + 30;
    final suffix = nextCredits.toRadixString(16);
    setState(() {
      _tierCredits = nextCredits;
      if (_vouchers.isNotEmpty) {
        final first = _vouchers.first;
        _vouchers[0] = first.copyWith(credits: nextCredits, blindedCommitment: '0x9f4a...7c$suffix');
      }
      _statusMessage = _viewState == F62ViewState.degraded
          ? 'Queued blinded commitment locally ($kF62ProviderUnavailableCode).'
          : 'Blinded voucher commitment updated to $nextCredits credits.';
    });
  }

  void _redeemVoucher(String voucherId) {
    setState(() {
      _vouchers = _vouchers.map((voucher) {
        if (voucher.id != voucherId) return voucher;
        _statusMessage = 'Redeemed ${voucher.tierName} commitment.';
        return voucher.copyWith(redeemed: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _vouchers.isEmpty ? F62ViewState.empty : F62ViewState.ready;
      _statusMessage = 'Zero-knowledge billing commitments refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Zero-Knowledge Billing'),
        actions: [
          IconButton(
            key: const Key('f62_refresh_button'),
            tooltip: 'Refresh ZK commitments',
            onPressed: _viewState == F62ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F62ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildControlCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f62_degraded_banner'),
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.amber.shade100,
        border: Border.all(color: Colors.amber.shade700),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          Icon(Icons.warning_amber_rounded, color: Colors.amber.shade900),
          const SizedBox(width: 10),
          Expanded(
            child: Text(widget.degradedMessage, style: TextStyle(color: Colors.amber.shade900)),
          ),
        ],
      ),
    );
  }

  Widget _buildSummaryCard(ThemeData theme) {
    final activeVoucher = _vouchers.isNotEmpty ? _vouchers.first : null;
    return Card(
      key: const Key('f62_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Anonymous Voucher Ledger', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f62_credits_chip'),
              avatar: const Icon(Icons.confirmation_number_outlined, size: 18),
              label: Text('Tier Credits: $_tierCredits'),
            ),
            Chip(
              key: const Key('f62_blind_chip'),
              avatar: Icon(_blindMetadata ? Icons.visibility_off : Icons.visibility, size: 18),
              label: Text(_blindMetadata ? 'Blinding On' : 'Blinding Off'),
            ),
            if (activeVoucher != null)
              Chip(avatar: const Icon(Icons.lock_outline, size: 18), label: Text(activeVoucher.blindedCommitment)),
          ],
        ),
      ),
    );
  }

  Widget _buildControlCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Commitment Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f62_blind_metadata_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Blind Voucher Metadata'),
              subtitle: const Text('Strip issuance timestamps and unlink payment proofs'),
              value: _blindMetadata,
              onChanged: _toggleBlindMetadata,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f62_mint_button'),
              onPressed: _mintCommitment,
              icon: const Icon(Icons.add_moderator_outlined),
              label: const Text('Mint Blinded Commitment'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f62_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F62ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f62_loading_indicator')),
          ),
        );
      case F62ViewState.error:
        return Card(
          key: const Key('f62_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load ZK billing: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f62_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F62ViewState.empty:
        return const Card(
          key: Key('f62_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No blinded voucher commitments found.')),
          ),
        );
      case F62ViewState.degraded:
      case F62ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Voucher Commitments', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._vouchers.map((voucher) {
              return Card(
                key: ValueKey('f62_voucher_${voucher.id}'),
                child: ListTile(
                  leading: Icon(voucher.redeemed ? Icons.verified : Icons.shield_outlined),
                  title: Text('${voucher.tierName} - ${voucher.credits} cr'),
                  subtitle: Text('Commitment: ${voucher.blindedCommitment}'),
                  trailing: OutlinedButton(
                    key: Key('f62_redeem_${voucher.id}'),
                    onPressed: voucher.redeemed ? null : () => _redeemVoucher(voucher.id),
                    child: Text(voucher.redeemed ? 'Redeemed' : 'Redeem'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
