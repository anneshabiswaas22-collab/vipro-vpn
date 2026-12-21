// Part of #3 (R28-F72)
import 'package:flutter/material.dart';

const String kF72McpNetopsRoute = '/vipro-prod/f72-mcp-netops';
const String kF72ProviderUnavailableCode = 'CORE72_PROVIDER_UNAVAILABLE';

enum F72ViewState { loading, empty, error, degraded, ready }

class F72McpToolEntry {
  const F72McpToolEntry({
    required this.id,
    required this.toolName,
    required this.scope,
    required this.requiresMutateApproval,
    required this.approved,
  });

  final String id;
  final String toolName;
  final String scope;
  final bool requiresMutateApproval;
  final bool approved;

  F72McpToolEntry copyWith({String? toolName, String? scope, bool? requiresMutateApproval, bool? approved}) {
    return F72McpToolEntry(
      id: id,
      toolName: toolName ?? this.toolName,
      scope: scope ?? this.scope,
      requiresMutateApproval: requiresMutateApproval ?? this.requiresMutateApproval,
      approved: approved ?? this.approved,
    );
  }
}

class F72McpNetopsScreen extends StatefulWidget {
  const F72McpNetopsScreen({
    super.key,
    this.initialState = F72ViewState.ready,
    this.initialEntries = defaultEntries,
    this.initialScope = 'read:topology',
    this.initialMutateApprovalRequired = true,
    this.errorMessage = 'MCP netops policy gateway did not respond.',
    this.degradedMessage = 'MCP control plane offline ($kF72ProviderUnavailableCode). Showing cached tool scopes.',
    this.onRetry,
  });

  static const String routePath = kF72McpNetopsRoute;

  static const List<String> availableScopes = ['read:topology', 'read:metrics', 'mutate:routes'];

  static const List<F72McpToolEntry> defaultEntries = [
    F72McpToolEntry(
      id: 'mcp-01',
      toolName: 'list_mesh_peers',
      scope: 'read:topology',
      requiresMutateApproval: false,
      approved: true,
    ),
    F72McpToolEntry(
      id: 'mcp-02',
      toolName: 'drain_exit_node',
      scope: 'mutate:routes',
      requiresMutateApproval: true,
      approved: false,
    ),
    F72McpToolEntry(
      id: 'mcp-03',
      toolName: 'rotate_tunnel_policy',
      scope: 'mutate:routes',
      requiresMutateApproval: true,
      approved: false,
    ),
  ];

  final F72ViewState initialState;
  final List<F72McpToolEntry> initialEntries;
  final String initialScope;
  final bool initialMutateApprovalRequired;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F72McpNetopsScreen> createState() => _F72McpNetopsScreenState();
}

class _F72McpNetopsScreenState extends State<F72McpNetopsScreen> {
  late F72ViewState _viewState;
  late List<F72McpToolEntry> _entries;
  late String _activeScope;
  late bool _mutateApprovalRequired;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _entries = List<F72McpToolEntry>.from(widget.initialEntries);
    _activeScope = widget.initialScope;
    _mutateApprovalRequired = widget.initialMutateApprovalRequired;
  }

  int get _approvedCount => _entries.where((entry) => entry.approved).length;

  void _toggleMutateApproval(bool required) {
    setState(() {
      _mutateApprovalRequired = required;
      _statusMessage = required
          ? 'Mutate tool calls now require explicit human approval.'
          : 'Mutate approval gate relaxed for scoped agents.';
    });
  }

  void _cycleScope() {
    final currentIndex = F72McpNetopsScreen.availableScopes.indexOf(_activeScope);
    final nextIndex = (currentIndex + 1) % F72McpNetopsScreen.availableScopes.length;
    final nextScope = F72McpNetopsScreen.availableScopes[nextIndex];
    setState(() {
      _activeScope = nextScope;
      _statusMessage = _viewState == F72ViewState.degraded
          ? 'Queued scope change locally ($kF72ProviderUnavailableCode).'
          : 'Active MCP tool scope set to $nextScope.';
    });
  }

  void _approveTool(String entryId) {
    setState(() {
      _entries = _entries.map((entry) {
        if (entry.id != entryId) return entry;
        _statusMessage = 'Approved MCP tool ${entry.toolName}.';
        return entry.copyWith(approved: true);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _entries.isEmpty ? F72ViewState.empty : F72ViewState.ready;
      _statusMessage = 'MCP tool registry refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('MCP Server for Agentic Network Ops'),
        actions: [
          IconButton(
            key: const Key('f72_refresh_button'),
            tooltip: 'Refresh MCP tool registry',
            onPressed: _viewState == F72ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F72ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f72_degraded_banner'),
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
      key: const Key('f72_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Agentic Tool Policy', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f72_scope_chip'),
              avatar: const Icon(Icons.shield_outlined, size: 18),
              label: Text('Scope: $_activeScope'),
            ),
            Chip(
              key: const Key('f72_approval_chip'),
              avatar: Icon(_mutateApprovalRequired ? Icons.lock_outline : Icons.lock_open_outlined, size: 18),
              label: Text(_mutateApprovalRequired ? 'Mutate Gated' : 'Mutate Open'),
            ),
            Chip(
              key: const Key('f72_approved_count_chip'),
              avatar: const Icon(Icons.verified_user_outlined, size: 18),
              label: Text('Approved: $_approvedCount/${_entries.length}'),
            ),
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
            Text('MCP Policy Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f72_mutate_approval_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Require Mutate Approval'),
              subtitle: const Text('Gate state-changing operations while allowing read-only tools'),
              value: _mutateApprovalRequired,
              onChanged: _toggleMutateApproval,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f72_cycle_scope_button'),
              onPressed: _cycleScope,
              icon: const Icon(Icons.swap_horiz),
              label: const Text('Cycle MCP Tool Scope'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f72_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F72ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f72_loading_indicator')),
          ),
        );
      case F72ViewState.error:
        return Card(
          key: const Key('f72_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load MCP tools: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f72_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F72ViewState.empty:
        return const Card(
          key: Key('f72_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No MCP network operations tools registered.')),
          ),
        );
      case F72ViewState.degraded:
      case F72ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Registered MCP Tools', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._entries.map((entry) {
              final modeLabel = entry.requiresMutateApproval ? 'Mutate' : 'Read-only';
              return Card(
                key: ValueKey('f72_entry_${entry.id}'),
                child: ListTile(
                  leading: Icon(entry.requiresMutateApproval ? Icons.edit_note_outlined : Icons.visibility_outlined),
                  title: Text('${entry.toolName} ($modeLabel)'),
                  subtitle: Text('Scope: ${entry.scope}'),
                  trailing: OutlinedButton(
                    key: Key('f72_approve_${entry.id}'),
                    onPressed: entry.approved ? null : () => _approveTool(entry.id),
                    child: Text(entry.approved ? 'Approved' : 'Approve'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
