// Part of #3 (R28-F46)
import 'package:flutter/material.dart';

const String kF46EbpfVpcGwRoute = '/vipro-prod/f46-ebpf-vpc-gw';
const String kF46ProviderUnavailableCode = 'CORE46_PROVIDER_UNAVAILABLE';

enum F46ViewState { loading, empty, error, degraded, ready }

class F46VpcPeer {
  const F46VpcPeer({
    required this.id,
    required this.vpcName,
    required this.bgpAsn,
    required this.cidr,
    required this.sessionState,
    required this.throughputGbps,
    required this.datapathMode,
  });

  final String id;
  final String vpcName;
  final int bgpAsn;
  final String cidr;
  final String sessionState;
  final double throughputGbps;
  final String datapathMode;

  F46VpcPeer copyWith({String? datapathMode}) {
    return F46VpcPeer(
      id: id,
      vpcName: vpcName,
      bgpAsn: bgpAsn,
      cidr: cidr,
      sessionState: sessionState,
      throughputGbps: throughputGbps,
      datapathMode: datapathMode ?? this.datapathMode,
    );
  }
}

class F46EbpfVpcGwScreen extends StatefulWidget {
  const F46EbpfVpcGwScreen({
    super.key,
    this.initialState = F46ViewState.ready,
    this.initialPeers = defaultPeers,
    this.initialXdpEnabled = true,
    this.errorMessage = 'eBPF/XDP VPC peering gateway request timed out.',
    this.degradedMessage = 'XDP datapath controller offline ($kF46ProviderUnavailableCode). Showing cached BGP routes.',
    this.onRetry,
  });

  static const String routePath = kF46EbpfVpcGwRoute;

  static const List<F46VpcPeer> defaultPeers = [
    F46VpcPeer(
      id: 'vpc-1',
      vpcName: 'aws-eu-central-prod',
      bgpAsn: 64512,
      cidr: '10.42.0.0/16',
      sessionState: 'established',
      throughputGbps: 5.4,
      datapathMode: 'XDP',
    ),
    F46VpcPeer(
      id: 'vpc-2',
      vpcName: 'gcp-europe-west3-data',
      bgpAsn: 64514,
      cidr: '10.88.0.0/16',
      sessionState: 'established',
      throughputGbps: 3.1,
      datapathMode: 'XDP',
    ),
  ];

  final F46ViewState initialState;
  final List<F46VpcPeer> initialPeers;
  final bool initialXdpEnabled;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F46EbpfVpcGwScreen> createState() => _F46EbpfVpcGwScreenState();
}

class _F46EbpfVpcGwScreenState extends State<F46EbpfVpcGwScreen> {
  final TextEditingController _vpcNameController = TextEditingController();
  final TextEditingController _asnController = TextEditingController();
  final TextEditingController _cidrController = TextEditingController();
  late F46ViewState _viewState;
  late List<F46VpcPeer> _peers;
  late bool _xdpEnabled;
  String _stateFilter = 'all';
  String? _statusMessage;
  int _peerSeq = 1;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _peers = List<F46VpcPeer>.from(widget.initialPeers);
    _xdpEnabled = widget.initialXdpEnabled;
  }

  @override
  void dispose() {
    _vpcNameController.dispose();
    _asnController.dispose();
    _cidrController.dispose();
    super.dispose();
  }

  List<F46VpcPeer> get _filteredPeers {
    if (_stateFilter == 'all') return _peers;
    return _peers.where((p) => p.sessionState == _stateFilter).toList();
  }

  double get _totalThroughputGbps {
    return _peers.fold<double>(0.0, (sum, p) => sum + p.throughputGbps);
  }

  void _toggleDatapathMode(bool useXdp) {
    final mode = useXdp ? 'XDP' : 'TUN';
    setState(() {
      _xdpEnabled = useXdp;
      _peers = _peers.map((p) => p.copyWith(datapathMode: mode)).toList();
      _statusMessage = useXdp
          ? 'Datapath switched to XDP native mode (10Gbps line-rate).'
          : 'Datapath fell back to userspace TUN mode.';
    });
  }

  void _addPeer() {
    final vpcName = _vpcNameController.text.trim();
    final asn = int.tryParse(_asnController.text.trim());
    final cidr = _cidrController.text.trim();
    if (vpcName.isEmpty || asn == null || cidr.isEmpty) {
      setState(() {
        _statusMessage = 'Enter VPC name, valid numeric BGP ASN, and CIDR prefix.';
      });
      return;
    }
    final newPeer = F46VpcPeer(
      id: 'vpc-new-${_peerSeq++}',
      vpcName: vpcName,
      bgpAsn: asn,
      cidr: cidr,
      sessionState: _viewState == F46ViewState.degraded ? 'degraded' : 'established',
      throughputGbps: 0.5,
      datapathMode: _xdpEnabled ? 'XDP' : 'TUN',
    );
    setState(() {
      _peers = [newPeer, ..._peers];
      _vpcNameController.clear();
      _asnController.clear();
      _cidrController.clear();
      if (_viewState == F46ViewState.empty) {
        _viewState = F46ViewState.ready;
      }
      _statusMessage = _viewState == F46ViewState.degraded
          ? 'BGP peer queued locally ($kF46ProviderUnavailableCode).'
          : 'BGP peering session added for $vpcName (AS$asn).';
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _peers.isEmpty ? F46ViewState.empty : F46ViewState.ready;
      _statusMessage = 'VPC peering gateway state refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('eBPF/XDP 10Gbps VPC Gateway'),
        actions: [
          IconButton(
            key: const Key('f46_refresh_button'),
            tooltip: 'Refresh VPC gateway',
            onPressed: _viewState == F46ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F46ViewState.degraded) _buildDegradedBanner(),
          _buildSummaryCard(theme),
          const SizedBox(height: 12),
          _buildDatapathCard(theme),
          const SizedBox(height: 12),
          _buildAddPeerCard(theme),
          const SizedBox(height: 16),
          _buildBodyContent(theme),
        ],
      ),
    );
  }

  Widget _buildDegradedBanner() {
    return Container(
      key: const Key('f46_degraded_banner'),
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
    final established = _peers.where((p) => p.sessionState == 'established').length;
    return Card(
      key: const Key('f46_gateway_summary'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('BGP / XDP Gateway', style: theme.textTheme.titleMedium),
            Chip(
              key: const Key('f46_throughput_badge'),
              avatar: const Icon(Icons.speed, size: 18),
              label: Text('${_totalThroughputGbps.toStringAsFixed(1)} / 10 Gbps'),
            ),
            Chip(
              key: const Key('f46_datapath_badge'),
              avatar: const Icon(Icons.memory_outlined, size: 18),
              label: Text(_xdpEnabled ? 'Mode: XDP' : 'Mode: TUN Fallback'),
            ),
            Chip(avatar: const Icon(Icons.hub_outlined, size: 18), label: Text('$established Established')),
          ],
        ),
      ),
    );
  }

  Widget _buildDatapathCard(ThemeData theme) {
    return Card(
      child: SwitchListTile(
        key: const Key('f46_xdp_switch'),
        title: Text('XDP Fast-Path Offload', style: theme.textTheme.titleMedium),
        subtitle: Text(
          _xdpEnabled
              ? 'Native eBPF/XDP active for 10Gbps VPC peering.'
              : 'Userspace TUN fallback active (reduced throughput).',
        ),
        value: _xdpEnabled,
        onChanged: _toggleDatapathMode,
      ),
    );
  }

  Widget _buildAddPeerCard(ThemeData theme) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Add BGP VPC Peer', style: theme.textTheme.titleMedium),
            const SizedBox(height: 12),
            TextField(
              key: const Key('f46_vpc_name_input'),
              controller: _vpcNameController,
              decoration: const InputDecoration(
                labelText: 'VPC Name',
                hintText: 'azure-westeu-core',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('f46_asn_input'),
                    controller: _asnController,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(
                      labelText: 'BGP ASN',
                      hintText: '64520',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  flex: 2,
                  child: TextField(
                    key: const Key('f46_cidr_input'),
                    controller: _cidrController,
                    decoration: const InputDecoration(
                      labelText: 'CIDR Prefix',
                      hintText: '10.120.0.0/16',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              key: const Key('f46_add_peer_button'),
              onPressed: _addPeer,
              icon: const Icon(Icons.add_link),
              label: const Text('Add BGP Peer'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f46_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F46ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f46_loading_indicator')),
          ),
        );
      case F46ViewState.error:
        return Card(
          key: const Key('f46_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load VPC gateway: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f46_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F46ViewState.empty:
        return const Card(
          key: Key('f46_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No BGP VPC peering sessions configured yet.')),
          ),
        );
      case F46ViewState.degraded:
      case F46ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(child: Text('BGP Peering Sessions', style: theme.textTheme.titleMedium)),
                DropdownButton<String>(
                  key: const Key('f46_state_filter'),
                  value: _stateFilter,
                  items: const [
                    DropdownMenuItem(value: 'all', child: Text('All')),
                    DropdownMenuItem(value: 'established', child: Text('Established')),
                    DropdownMenuItem(value: 'degraded', child: Text('Degraded')),
                    DropdownMenuItem(value: 'idle', child: Text('Idle')),
                  ],
                  onChanged: (value) {
                    if (value != null) setState(() => _stateFilter = value);
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            ..._filteredPeers.map((peer) {
              return Card(
                key: ValueKey('f46_peer_${peer.id}'),
                child: ListTile(
                  leading: const Icon(Icons.lan_outlined),
                  title: Text(peer.vpcName),
                  subtitle: Text(
                    'AS${peer.bgpAsn} | ${peer.cidr}'
                    ' | ${peer.throughputGbps.toStringAsFixed(1)} Gbps'
                    ' | ${peer.datapathMode}',
                  ),
                  trailing: Chip(label: Text(peer.sessionState)),
                ),
              );
            }),
          ],
        );
    }
  }
}
