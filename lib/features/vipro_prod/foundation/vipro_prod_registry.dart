import 'package:flutter/material.dart';

/// Descriptor for a mounted vipro-vpn production feature screen.
class ViproProdFeatureEntry {
  const ViproProdFeatureEntry({
    required this.featureId,
    required this.slug,
    required this.title,
    required this.endpoint,
    required this.builder,
  });

  final String featureId;
  final String slug;
  final String title;
  final String endpoint;
  final WidgetBuilder builder;
}

/// Pluggable registry allowing each isolated feature PR to register its own
/// Flutter screen without causing merge conflicts on shared router files.
class ViproProdFeatureRegistry {
  ViproProdFeatureRegistry._();

  static final Map<String, ViproProdFeatureEntry> _entries = <String, ViproProdFeatureEntry>{};

  static void register(ViproProdFeatureEntry entry) {
    _entries[entry.slug] = entry;
  }

  static ViproProdFeatureEntry? findBySlug(String slug) => _entries[slug];

  static List<ViproProdFeatureEntry> get all => List<ViproProdFeatureEntry>.unmodifiable(_entries.values);

  static void clearForTest() => _entries.clear();
}

/// Hub page mounted at `/vipro-prod` and `/vipro-prod/:slug` in GoRouter.
class ViproProdHubPage extends StatelessWidget {
  const ViproProdHubPage({super.key, this.slug});

  final String? slug;

  @override
  Widget build(BuildContext context) {
    if (slug != null && slug!.isNotEmpty) {
      final match = ViproProdFeatureRegistry.findBySlug(slug!);
      if (match != null) {
        return match.builder(context);
      }
      return Scaffold(
        appBar: AppBar(title: const Text('Vipro Control Plane')),
        body: Center(child: Text('Feature module "$slug" is not registered in this build.')),
      );
    }

    final features = ViproProdFeatureRegistry.all;
    return Scaffold(
      appBar: AppBar(title: const Text('Vipro Control Plane Modules')),
      body: features.isEmpty
          ? const Center(child: Text('No control-plane feature modules registered.'))
          : ListView.separated(
              padding: const EdgeInsets.all(16),
              itemCount: features.length,
              separatorBuilder: (_, __) => const Divider(height: 1),
              itemBuilder: (context, index) {
                final item = features[index];
                return ListTile(
                  title: Text('${item.featureId}: ${item.title}'),
                  subtitle: Text(item.endpoint),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: () {
                    Navigator.of(context).push(MaterialPageRoute<void>(builder: item.builder));
                  },
                );
              },
            ),
    );
  }
}
