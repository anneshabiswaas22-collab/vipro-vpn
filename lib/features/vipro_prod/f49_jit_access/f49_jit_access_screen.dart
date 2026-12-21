// Part of #3 (R28-F49)
import 'package:flutter/material.dart';

const String kF49JitAccessRoute = '/vipro-prod/f49-jit-access';
const String kF49ProviderUnavailableCode = 'OWN05_PROVIDER_UNAVAILABLE';

enum F49ViewState { loading, empty, error, degraded, ready }

class F49JitRequest {
  const F49JitRequest({
    required this.id,
    required this.requester,
    required this.role,
    required this.ttlMinutes,
    required this.escalationTier,
    required this.status,
  });

  final String id;
  final String requester;
  final String role;
  final int ttlMinutes;
  final String escalationTier;
  final String status;

  F49JitRequest copyWith({int? ttlMinutes, String? escalationTier, String? status}) {
    return F49JitRequest(
      id: id,
      requester: requester,
      role: role,
      ttlMinutes: ttlMinutes ?? this.ttlMinutes,
      escalationTier: escalationTier ?? this.escalationTier,
      status: status ?? this.status,
    );
  }
}

class F49JitAccessScreen extends StatefulWidget {
  const F49JitAccessScreen({
    super.key,
    this.initialState = F49ViewState.ready,
    this.initialRequests = defaultRequests,
    this.errorMessage = 'JIT approval workflow engine timed out.',
    this.degradedMessage = 'Approval engine offline ($kF49ProviderUnavailableCode). Escalations queued locally.',
    this.onRetry,
  });

  static const String routePath = kF49JitAccessRoute;

  static const List<F49JitRequest> defaultRequests = [
    F49JitRequest(
      id: 'jit-1',
      requester: 'ananya.rao',
      role: 'prod-k8s-admin',
      ttlMinutes: 30,
      escalationTier: 'L1-OnCall -> L2-SecLead',
      status: 'pending',
    ),
    F49JitRequest(
      id: 'jit-2',
      requester: 'dev.kapoor',
      role: 'billing-db-rw',
      ttlMinutes: 15,
      escalationTier: 'L2-SecLead -> VP-Eng',
      status: 'approved',
    ),
    F49JitRequest(
      id: 'jit-3',
      requester: 'mira.sen',
      role: 'kms-key-rotator',
      ttlMinutes: 45,
      escalationTier: 'L1-OnCall -> L2-SecLead',
      status: 'escalated',
    ),
  ];

  final F49ViewState initialState;
  final List<F49JitRequest> initialRequests;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F49JitAccessScreen> createState() => _F49JitAccessScreenState();
}

class _F49JitAccessScreenState extends State<F49JitAccessScreen> {
  late F49ViewState _viewState;
  late List<F49JitRequest> _requests;
  String _statusFilter = 'all';
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _requests = List<F49JitRequest>.from(widget.initialRequests);
  }

  List<F49JitRequest> get _filteredRequests {
    if (_statusFilter == 'all') return _requests;
    return _requests.where((r) => r.status == _statusFilter).toList();
  }

  int get _pendingCount => _requests.where((r) => r.status == 'pending').length;

  int get _approvedCount => _requests.where((r) => r.status == 'approved').length;

  void _approveRequest(String requestId) {
    setState(() {
      _requests = _requests.map((req) {
        if (req.id != requestId) return req;
        final nextStatus = req.status == 'approved' ? 'revoked' : 'approved';
        _statusMessage = nextStatus == 'approved'
            ? 'Approved ${req.role} for ${req.requester} (${req.ttlMinutes}m TTL).'
            : 'Revoked ${req.role} access for ${req.requester}.';
        return req.copyWith(status: nextStatus);
      }).toList();
    });
  }

  void _escalatePending() {
    if (_pendingCount == 0) {
      setState(() {
        _statusMessage = 'No pending JIT requests to escalate.';
      });
      return;
    }
    setState(() {
      _requests = _requests.map((req) {
        if (req.status != 'pending') return req;
        return req.copyWith(status: 'escalated', escalationTier: 'L2-SecLead -> VP-Eng');
      }).toList();
      _statusMessage = _viewState == F49ViewState.degraded
          ? 'Escalation queued locally ($kF49ProviderUnavailableCode).'
          : 'Pending JIT requests escalated to VP-Eng chain.';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _requests.isEmpty ? F49ViewState.empty : F49ViewState.ready;
      _statusMessage = 'JIT privileged access queue refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('JIT Privileged Access'),
        actions: [
          IconButton(
            key: const Key('f49_refresh_button'),
            tooltip: 'Refresh JIT queue',
            onPressed: _viewState == F49ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F49ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f49_degraded_banner'),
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
    return Card(
      key: const Key('f49_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Approval Workflow', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f49_pending_chip'),
              avatar: const Icon(Icons.hourglass_top, size: 18),
              label: Text('$_pendingCount Pending'),
            ),
            Chip(
              key: const Key('f49_approved_chip'),
              avatar: const Icon(Icons.check_circle_outline, size: 18),
              label: Text('$_approvedCount Active'),
            ),
            const Chip(avatar: Icon(Icons.auto_delete_outlined, size: 18), label: Text('Auto-Expiry Enforced')),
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
            Text('Escalation Controls', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f49_escalate_button'),
              onPressed: _escalatePending,
              icon: const Icon(Icons.trending_up),
              label: const Text('Escalate Pending'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f49_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F49ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f49_loading_indicator')),
          ),
        );
      case F49ViewState.error:
        return Card(
          key: const Key('f49_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load JIT queue: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f49_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F49ViewState.empty:
        return const Card(
          key: Key('f49_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No pending or active JIT access requests.')),
          ),
        );
      case F49ViewState.degraded:
      case F49ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Access Requests', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f49_status_filter'),
                  value: _statusFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'pending', child: Text('Pending')),
                    DropdownMenuItem(value: 'approved', child: Text('Approved')),
                    DropdownMenuItem(value: 'escalated', child: Text('Escalated')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _statusFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredRequests.map((req) {
              return Card(
                key: ValueKey('f49_request_${req.id}'),
                child: ListTile(
                  leading: Icon(req.status == 'approved' ? Icons.lock_open_outlined : Icons.lock_clock_outlined),
                  title: Text('${req.role} (${req.requester})'),
                  subtitle: Text(
                    'Status: ${req.status} | TTL: ${req.ttlMinutes}m | '
                    'Chain: ${req.escalationTier}',
                  ),
                  trailing: OutlinedButton(
                    key: Key('f49_toggle_${req.id}'),
                    onPressed: () => _approveRequest(req.id),
                    child: Text(req.status == 'approved' ? 'Revoke' : 'Approve'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
