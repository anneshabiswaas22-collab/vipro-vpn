// Part of #3 (R28-F43)
import 'package:flutter/material.dart';

const String kF43RebacAclRoute = '/vipro-prod/f43-rebac-acl';
const String kF43ProviderUnavailableCode = 'OWN19_PROVIDER_UNAVAILABLE';

enum F43ViewState { loading, empty, error, degraded, ready }

class F43AclTuple {
  const F43AclTuple({
    required this.id,
    required this.subject,
    required this.relation,
    required this.objectResource,
    required this.effect,
    required this.oidcClaim,
  });

  final String id;
  final String subject;
  final String relation;
  final String objectResource;
  final String effect;
  final String oidcClaim;

  F43AclTuple copyWith({String? effect}) {
    return F43AclTuple(
      id: id,
      subject: subject,
      relation: relation,
      objectResource: objectResource,
      effect: effect ?? this.effect,
      oidcClaim: oidcClaim,
    );
  }
}

class F43RebacAclScreen extends StatefulWidget {
  const F43RebacAclScreen({
    super.key,
    this.initialState = F43ViewState.ready,
    this.initialTuples = defaultTuples,
    this.zedToken = 'zedtok_01J9X7K2M4',
    this.errorMessage = 'ReBAC ACL policy engine request timed out.',
    this.degradedMessage = 'ACL policy engine offline ($kF43ProviderUnavailableCode). Enforcing cached ACL snapshot.',
    this.onRetry,
  });

  static const String routePath = kF43RebacAclRoute;

  static const List<F43AclTuple> defaultTuples = [
    F43AclTuple(
      id: 'acl-1',
      subject: 'group:sre-eu',
      relation: 'connect',
      objectResource: 'vpc:prod-frankfurt',
      effect: 'allow',
      oidcClaim: 'oidc.groups=sre-eu',
    ),
    F43AclTuple(
      id: 'acl-2',
      subject: 'role:contractor',
      relation: 'admin',
      objectResource: 'mesh:core-control',
      effect: 'deny',
      oidcClaim: 'oidc.role=contractor',
    ),
  ];

  final F43ViewState initialState;
  final List<F43AclTuple> initialTuples;
  final String zedToken;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F43RebacAclScreen> createState() => _F43RebacAclScreenState();
}

class _F43RebacAclScreenState extends State<F43RebacAclScreen> {
  final TextEditingController _subjectController = TextEditingController();
  final TextEditingController _objectController = TextEditingController();
  late F43ViewState _viewState;
  late List<F43AclTuple> _tuples;
  String _selectedRelation = 'connect';
  String _effectFilter = 'all';
  String? _statusMessage;
  int _tupleSeq = 1;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _tuples = List<F43AclTuple>.from(widget.initialTuples);
  }

  @override
  void dispose() {
    _subjectController.dispose();
    _objectController.dispose();
    super.dispose();
  }

  List<F43AclTuple> get _filteredTuples {
    if (_effectFilter == 'all') return _tuples;
    return _tuples.where((tuple) => tuple.effect == _effectFilter).toList();
  }

  void _addTuple() {
    final subject = _subjectController.text.trim();
    final objectResource = _objectController.text.trim();
    if (subject.isEmpty || objectResource.isEmpty) {
      setState(() {
        _statusMessage = 'Enter both subject and object resource before adding a rule.';
      });
      return;
    }
    final newTuple = F43AclTuple(
      id: 'acl-new-${_tupleSeq++}',
      subject: subject,
      relation: _selectedRelation,
      objectResource: objectResource,
      effect: 'allow',
      oidcClaim: 'oidc.sub=$subject',
    );
    setState(() {
      _tuples = [newTuple, ..._tuples];
      _subjectController.clear();
      _objectController.clear();
      if (_viewState == F43ViewState.empty) {
        _viewState = F43ViewState.ready;
      }
      _statusMessage = _viewState == F43ViewState.degraded
          ? 'Rule cached locally ($kF43ProviderUnavailableCode).'
          : 'ReBAC tuple rule added for $subject.';
    });
  }

  void _toggleEffect(String tupleId) {
    setState(() {
      _tuples = _tuples.map((tuple) {
        if (tuple.id != tupleId) return tuple;
        final next = tuple.effect == 'allow' ? 'deny' : 'allow';
        _statusMessage = '${tuple.subject} switched to $next.';
        return tuple.copyWith(effect: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _tuples.isEmpty ? F43ViewState.empty : F43ViewState.ready;
      _statusMessage = 'ReBAC policy cache refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('R22 ReBAC ACL Policy Engine'),
        actions: [
          IconButton(
            key: const Key('f43_refresh_button'),
            tooltip: 'Refresh ACL policy',
            onPressed: _viewState == F43ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F43ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildAddRuleCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f43_degraded_banner'),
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
    final allowCount = _tuples.where((tuple) => tuple.effect == 'allow').length;
    final denyCount = _tuples.where((tuple) => tuple.effect == 'deny').length;
    return Card(
      key: const Key('f43_policy_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('OIDC / R22 Tuple Engine', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f43_zedtoken_badge'),
              avatar: const Icon(Icons.fingerprint, size: 18),
              label: Text('ZedToken: ${widget.zedToken}'),
            ),
            Chip(avatar: const Icon(Icons.check_circle_outline, size: 18), label: Text('$allowCount Allow')),
            Chip(avatar: const Icon(Icons.block, size: 18), label: Text('$denyCount Deny')),
          ],
        ),
      ),
    );
  }

  Widget _buildAddRuleCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Add Tuple Rule', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            TextField(
              key: const Key('f43_subject_input'),
              controller: _subjectController,
              decoration: const InputDecoration(
                labelText: 'Subject',
                hintText: 'group:secops',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: DropdownButton<String>(
                    key: const Key('f43_relation_dropdown'),
                    value: _selectedRelation,
                    isExpanded: true,
                    items: const [
                      DropdownMenuItem(value: 'connect', child: Text('connect')),
                      DropdownMenuItem(value: 'route', child: Text('route')),
                      DropdownMenuItem(value: 'admin', child: Text('admin')),
                    ],
                    onChanged: (value) {
                      if (value != null) setState(() => _selectedRelation = value);
                    },
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  flex: 2,
                  child: TextField(
                    key: const Key('f43_object_input'),
                    controller: _objectController,
                    decoration: const InputDecoration(
                      labelText: 'Object Resource',
                      hintText: 'vpc:prod-eu',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f43_add_tuple_button'),
              onPressed: _addTuple,
              icon: const Icon(Icons.add_moderator_outlined),
              label: const Text('Add Tuple Rule'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f43_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F43ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f43_loading_indicator')),
          ),
        );
      case F43ViewState.error:
        return Card(
          key: const Key('f43_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load ACL policy: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f43_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F43ViewState.empty:
        return const Card(
          key: Key('f43_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No ReBAC ACL tuple rules configured yet.')),
          ),
        );
      case F43ViewState.degraded:
      case F43ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Tuple Rules', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f43_effect_filter'),
                  value: _effectFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'allow', child: Text('Allow')),
                    DropdownMenuItem(value: 'deny', child: Text('Deny')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _effectFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredTuples.map((tuple) {
              return Card(
                key: ValueKey('f43_tuple_${tuple.id}'),
                child: ListTile(
                  leading: Icon(tuple.effect == 'allow' ? Icons.verified_user_outlined : Icons.gpp_bad_outlined),
                  title: Text('${tuple.subject} -> ${tuple.relation} -> ${tuple.objectResource}'),
                  subtitle: Text('Claim: ${tuple.oidcClaim}'),
                  trailing: OutlinedButton(
                    key: Key('f43_toggle_${tuple.id}'),
                    onPressed: () => _toggleEffect(tuple.id),
                    child: Text(tuple.effect),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
