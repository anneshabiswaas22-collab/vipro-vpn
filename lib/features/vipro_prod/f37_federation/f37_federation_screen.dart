// Part of #2 (R28-F37), Refs #18
import 'package:flutter/material.dart';

const String kF37FederationRoute = '/vipro-prod/f37-federation';
const String kF37ProviderUnavailableCode = 'CORE37_PROVIDER_UNAVAILABLE';

enum F37ViewState { loading, empty, error, degraded, ready }

class F37TrustLink {
  const F37TrustLink({
    required this.id,
    required this.peerOrg,
    required this.capabilityScope,
    required this.handshakeStatus,
    required this.trustScore,
  });

  final String id;
  final String peerOrg;
  final String capabilityScope;
  final String handshakeStatus;
  final int trustScore;
}

class F37MarketplaceListing {
  const F37MarketplaceListing({
    required this.id,
    required this.title,
    required this.publisherOrg,
    required this.tier,
    required this.subscribed,
  });

  final String id;
  final String title;
  final String publisherOrg;
  final String tier;
  final bool subscribed;

  F37MarketplaceListing copyWith({bool? subscribed}) {
    return F37MarketplaceListing(
      id: id,
      title: title,
      publisherOrg: publisherOrg,
      tier: tier,
      subscribed: subscribed ?? this.subscribed,
    );
  }
}

class F37FederationScreen extends StatefulWidget {
  const F37FederationScreen({
    super.key,
    this.initialState = F37ViewState.ready,
    this.initialTrustLinks = defaultTrustLinks,
    this.initialListings = defaultListings,
    this.errorMessage = 'Federation control plane request timed out.',
    this.degradedMessage = 'Federation broker offline ($kF37ProviderUnavailableCode). Showing cached trust state.',
    this.onRetry,
  });

  static const String routePath = kF37FederationRoute;

  static const List<F37TrustLink> defaultTrustLinks = [
    F37TrustLink(
      id: 'tl-1',
      peerOrg: 'org-nordic-relay',
      capabilityScope: 'telemetry.readonly',
      handshakeStatus: 'verified',
      trustScore: 96,
    ),
    F37TrustLink(
      id: 'tl-2',
      peerOrg: 'org-apac-mesh',
      capabilityScope: 'threat_intel.share',
      handshakeStatus: 'pending',
      trustScore: 81,
    ),
  ];

  static const List<F37MarketplaceListing> defaultListings = [
    F37MarketplaceListing(
      id: 'ml-1',
      title: 'EU DPI Signature Feed',
      publisherOrg: 'org-nordic-relay',
      tier: 'Exchange Tier A',
      subscribed: true,
    ),
    F37MarketplaceListing(
      id: 'ml-2',
      title: 'APAC Latency Probe Dataset',
      publisherOrg: 'org-apac-mesh',
      tier: 'Community',
      subscribed: false,
    ),
  ];

  final F37ViewState initialState;
  final List<F37TrustLink> initialTrustLinks;
  final List<F37MarketplaceListing> initialListings;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F37FederationScreen> createState() => _F37FederationScreenState();
}

class _F37FederationScreenState extends State<F37FederationScreen> {
  final TextEditingController _peerOrgController = TextEditingController();
  late F37ViewState _viewState;
  late List<F37TrustLink> _trustLinks;
  late List<F37MarketplaceListing> _listings;
  String _selectedScope = 'telemetry.readonly';
  String _statusFilter = 'all';
  String? _statusMessage;
  int _linkSeq = 1;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _trustLinks = List<F37TrustLink>.from(widget.initialTrustLinks);
    _listings = List<F37MarketplaceListing>.from(widget.initialListings);
  }

  @override
  void dispose() {
    _peerOrgController.dispose();
    super.dispose();
  }

  List<F37TrustLink> get _filteredTrustLinks {
    if (_statusFilter == 'all') return _trustLinks;
    return _trustLinks.where((link) => link.handshakeStatus == _statusFilter).toList();
  }

  void _initiateHandshake() {
    final peerOrg = _peerOrgController.text.trim();
    if (peerOrg.isEmpty) {
      setState(() {
        _statusMessage = 'Enter a peer organization ID before initiating handshake.';
      });
      return;
    }
    final newLink = F37TrustLink(
      id: 'tl-new-${_linkSeq++}',
      peerOrg: peerOrg,
      capabilityScope: _selectedScope,
      handshakeStatus: _viewState == F37ViewState.degraded ? 'queued' : 'pending',
      trustScore: 70,
    );
    setState(() {
      _trustLinks = [newLink, ..._trustLinks];
      _peerOrgController.clear();
      if (_viewState == F37ViewState.empty) {
        _viewState = F37ViewState.ready;
      }
      _statusMessage = _viewState == F37ViewState.degraded
          ? 'Handshake queued locally ($kF37ProviderUnavailableCode).'
          : 'Capability handshake initiated with $peerOrg.';
    });
  }

  void _toggleSubscription(String listingId) {
    setState(() {
      _listings = _listings.map((item) {
        if (item.id != listingId) return item;
        final next = !item.subscribed;
        _statusMessage = next ? 'Subscribed to ${item.title}.' : 'Unsubscribed from ${item.title}.';
        return item.copyWith(subscribed: next);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _trustLinks.isEmpty && _listings.isEmpty ? F37ViewState.empty : F37ViewState.ready;
      _statusMessage = 'Federation directory refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Federated Sharing & Marketplace'),
        actions: [
          IconButton(
            key: const Key('f37_refresh_button'),
            tooltip: 'Refresh federation state',
            onPressed: _viewState == F37ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F37ViewState.degraded) _buildDegradedBanner(),
          _buildHandshakeSummaryCard(theme),
          const SizedBox(height: 12),
          _buildInitiateCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f37_degraded_banner'),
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

  Widget _buildHandshakeSummaryCard(ThemeData theme) {
    final verifiedCount = _trustLinks.where((link) => link.handshakeStatus == 'verified').length;
    final pendingCount = _trustLinks.where((link) => link.handshakeStatus != 'verified').length;
    return Card(
      key: const Key('f37_handshake_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Capability Handshake', style: theme.textTheme.titleMedium),
            Chip(avatar: const Icon(Icons.verified_outlined, size: 18), label: Text('$verifiedCount Verified')),
            Chip(avatar: const Icon(Icons.hourglass_top_outlined, size: 18), label: Text('$pendingCount Pending')),
            Chip(avatar: const Icon(Icons.storefront_outlined, size: 18), label: Text('${_listings.length} Listings')),
          ],
        ),
      ),
    );
  }

  Widget _buildInitiateCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('New Cross-Org Trust Link', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            TextField(
              key: const Key('f37_peer_org_input'),
              controller: _peerOrgController,
              decoration: const InputDecoration(
                labelText: 'Peer Organization ID',
                hintText: 'org-eu-enterprise',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            DropdownButton<String>(
              key: const Key('f37_scope_dropdown'),
              value: _selectedScope,
              isExpanded: true,
              items: const [
                DropdownMenuItem(value: 'telemetry.readonly', child: Text('telemetry.readonly')),
                DropdownMenuItem(value: 'threat_intel.share', child: Text('threat_intel.share')),
                DropdownMenuItem(value: 'relay_capacity.lease', child: Text('relay_capacity.lease')),
              ],
              onChanged: (value) {
                if (value != null) setState(() => _selectedScope = value);
              },
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f37_handshake_button'),
              onPressed: _initiateHandshake,
              icon: const Icon(Icons.handshake_outlined),
              label: const Text('Initiate Handshake'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f37_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F37ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f37_loading_indicator')),
          ),
        );
      case F37ViewState.error:
        return Card(
          key: const Key('f37_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load federation data: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f37_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F37ViewState.empty:
        return const Card(
          key: Key('f37_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No trust links or marketplace listings available yet.')),
          ),
        );
      case F37ViewState.degraded:
      case F37ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('Trust Links', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f37_filter_dropdown'),
                  value: _statusFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'verified', child: Text('Verified')),
                    DropdownMenuItem(value: 'pending', child: Text('Pending')),
                    DropdownMenuItem(value: 'queued', child: Text('Queued')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _statusFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredTrustLinks.map((link) {
              return Card(
                key: ValueKey('f37_link_${link.id}'),
                child: ListTile(
                  leading: const Icon(Icons.hub_outlined),
                  title: Text(link.peerOrg),
                  subtitle: Text('Scope: ${link.capabilityScope} | Trust: ${link.trustScore}%'),
                  trailing: Chip(label: Text(link.handshakeStatus)),
                ),
              );
            }),
            const SizedBox(height: 16),
            Text('Data Marketplace Listings', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._listings.map((item) {
              return Card(
                key: ValueKey('f37_listing_${item.id}'),
                child: ListTile(
                  leading: const Icon(Icons.dataset_outlined),
                  title: Text(item.title),
                  subtitle: Text('${item.publisherOrg} | ${item.tier}'),
                  trailing: OutlinedButton(
                    key: Key('f37_subscribe_${item.id}'),
                    onPressed: () => _toggleSubscription(item.id),
                    child: Text(item.subscribed ? 'Subscribed' : 'Subscribe'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
