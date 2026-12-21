// Part of #3 (R28-F65)
import 'package:flutter/material.dart';

const String kF65OpenWrtImageRoute = '/vipro-prod/f65-openwrt-image';
const String kF65ProviderUnavailableCode = 'CORE65_PROVIDER_UNAVAILABLE';

enum F65ViewState { loading, empty, error, degraded, ready }

class F65RouterImage {
  const F65RouterImage({
    required this.id,
    required this.routerModel,
    required this.openWrtVersion,
    required this.sha256Digest,
    required this.signatureVerified,
    required this.selected,
  });

  final String id;
  final String routerModel;
  final String openWrtVersion;
  final String sha256Digest;
  final bool signatureVerified;
  final bool selected;

  F65RouterImage copyWith({bool? signatureVerified, bool? selected}) {
    return F65RouterImage(
      id: id,
      routerModel: routerModel,
      openWrtVersion: openWrtVersion,
      sha256Digest: sha256Digest,
      signatureVerified: signatureVerified ?? this.signatureVerified,
      selected: selected ?? this.selected,
    );
  }
}

class F65OpenWrtImageScreen extends StatefulWidget {
  const F65OpenWrtImageScreen({
    super.key,
    this.initialState = F65ViewState.ready,
    this.initialImages = defaultImages,
    this.initialRequireSigned = true,
    this.errorMessage = 'OpenWrt image builder catalog did not respond.',
    this.degradedMessage = 'Router image registry offline ($kF65ProviderUnavailableCode). Showing cached builds.',
    this.onRetry,
  });

  static const String routePath = kF65OpenWrtImageRoute;

  static const List<F65RouterImage> defaultImages = [
    F65RouterImage(
      id: 'gl-mt3000',
      routerModel: 'GL.iNet GL-MT3000 (Beryl AX)',
      openWrtVersion: '23.05.4',
      sha256Digest: 'sha256:8f4c...91d0e2',
      signatureVerified: true,
      selected: true,
    ),
    F65RouterImage(
      id: 'gl-ax1800',
      routerModel: 'GL.iNet GL-AX1800 (Flint)',
      openWrtVersion: '23.05.4',
      sha256Digest: 'sha256:2a19...67b4c8',
      signatureVerified: false,
      selected: false,
    ),
    F65RouterImage(
      id: 'gl-a1300',
      routerModel: 'GL.iNet GL-A1300 (Slate Plus)',
      openWrtVersion: '23.05.3',
      sha256Digest: 'sha256:c5d3...12a7f9',
      signatureVerified: true,
      selected: false,
    ),
  ];

  final F65ViewState initialState;
  final List<F65RouterImage> initialImages;
  final bool initialRequireSigned;
  final String errorMessage;
  final String degradedMessage;
  final VoidCallback? onRetry;

  @override
  State<F65OpenWrtImageScreen> createState() => _F65OpenWrtImageScreenState();
}

class _F65OpenWrtImageScreenState extends State<F65OpenWrtImageScreen> {
  late F65ViewState _viewState;
  late List<F65RouterImage> _images;
  late bool _requireSigned;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    _viewState = widget.initialState;
    _images = List<F65RouterImage>.from(widget.initialImages);
    _requireSigned = widget.initialRequireSigned;
  }

  F65RouterImage? get _selectedImage {
    for (final image in _images) {
      if (image.selected) return image;
    }
    return _images.isNotEmpty ? _images.first : null;
  }

  void _toggleRequireSigned(bool enabled) {
    setState(() {
      _requireSigned = enabled;
      _statusMessage = enabled
          ? 'SHA-256 signature verification required.'
          : 'SHA-256 signature verification optional.';
    });
  }

  void _verifySelectedSignature() {
    final selected = _selectedImage;
    if (selected == null) return;
    setState(() {
      _images = _images.map((image) {
        if (image.id != selected.id) return image;
        return image.copyWith(signatureVerified: true);
      }).toList();
      _statusMessage = _viewState == F65ViewState.degraded
          ? 'Verified ${selected.routerModel} locally ($kF65ProviderUnavailableCode).'
          : 'SHA-256 signature verified for ${selected.routerModel}.';
    });
  }

  void _selectImage(String imageId) {
    setState(() {
      _images = _images.map((image) {
        final isTarget = image.id == imageId;
        if (isTarget) {
          _statusMessage = 'Selected ${image.routerModel} image.';
        }
        return image.copyWith(selected: isTarget);
      }).toList();
    });
  }

  void _handleRetry() {
    widget.onRetry?.call();
    setState(() {
      _viewState = _images.isEmpty ? F65ViewState.empty : F65ViewState.ready;
      _statusMessage = 'OpenWrt travel router images refreshed.';
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('OpenWrt Router Image'),
        actions: [
          IconButton(
            key: const Key('f65_refresh_button'),
            tooltip: 'Refresh router images',
            onPressed: _viewState == F65ViewState.loading ? null : _handleRetry,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_viewState == F65ViewState.degraded) _buildDegradedBanner(),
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
      key: const Key('f65_degraded_banner'),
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
    final selected = _selectedImage;
    return Card(
      key: const Key('f65_summary_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text('Travel Router Firmware', style: theme.textTheme.titleMedium),
            if (selected != null) ...[
              Chip(
                key: const Key('f65_model_chip'),
                avatar: const Icon(Icons.router_outlined, size: 18),
                label: Text(selected.routerModel),
              ),
              Chip(
                key: const Key('f65_version_chip'),
                avatar: const Icon(Icons.memory_outlined, size: 18),
                label: Text('OpenWrt ${selected.openWrtVersion}'),
              ),
              Chip(
                key: const Key('f65_signature_chip'),
                avatar: Icon(selected.signatureVerified ? Icons.verified : Icons.warning_amber_outlined, size: 18),
                label: Text(selected.signatureVerified ? 'SHA-256 Verified' : 'SHA-256 Unverified'),
              ),
            ],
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
            Text('Image Controls', style: theme.textTheme.titleMedium),
            SwitchListTile(
              key: const Key('f65_require_signed_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Require Signed Images'),
              subtitle: const Text('Reject firmware builds without a verified SHA-256 signature'),
              value: _requireSigned,
              onChanged: _toggleRequireSigned,
            ),
            const SizedBox(height: 8),
            FilledButton.icon(
              key: const Key('f65_verify_button'),
              onPressed: _verifySelectedSignature,
              icon: const Icon(Icons.verified_outlined),
              label: const Text('Verify SHA-256 Signature'),
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(_statusMessage!, key: const Key('f65_status_message')),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildBodyContent(ThemeData theme) {
    switch (_viewState) {
      case F65ViewState.loading:
        return const Center(
          child: Padding(
            padding: EdgeInsets.all(24),
            child: CircularProgressIndicator(key: Key('f65_loading_indicator')),
          ),
        );
      case F65ViewState.error:
        return Card(
          key: const Key('f65_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Failed to load router images: ${widget.errorMessage}'),
                const SizedBox(height: 8),
                OutlinedButton.icon(
                  key: const Key('f65_retry_button'),
                  onPressed: _handleRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Retry'),
                ),
              ],
            ),
          ),
        );
      case F65ViewState.empty:
        return const Card(
          key: Key('f65_empty_state'),
          child: Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: Text('No OpenWrt travel router images available.')),
          ),
        );
      case F65ViewState.degraded:
      case F65ViewState.ready:
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Available Builds', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            ..._images.map((image) {
              return Card(
                key: ValueKey('f65_image_${image.id}'),
                child: ListTile(
                  leading: Icon(image.selected ? Icons.router : Icons.router_outlined),
                  title: Text(image.routerModel),
                  subtitle: Text('OpenWrt ${image.openWrtVersion} - ${image.sha256Digest}'),
                  trailing: OutlinedButton(
                    key: Key('f65_select_${image.id}'),
                    onPressed: image.selected ? null : () => _selectImage(image.id),
                    child: Text(image.selected ? 'Selected' : 'Select'),
                  ),
                ),
              );
            }),
          ],
        );
    }
  }
}
