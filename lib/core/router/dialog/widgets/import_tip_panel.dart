import 'package:hiddify/core/ai/import_tip.dart';
import 'package:hiddify/core/analytics/usage_meter_provider.dart';
import 'package:hiddify/core/auth/tenant_access.dart';
import 'package:hiddify/core/localization/translations.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:material_ui/material_ui.dart';

/// Reading a link or rebuilding the confirmation never triggers inference.
class ImportTipPanel extends ConsumerStatefulWidget {
  const ImportTipPanel({super.key, required this.signals});

  final ImportSignals signals;

  @override
  ConsumerState<ImportTipPanel> createState() => _ImportTipPanelState();
}

class _ImportTipPanelState extends ConsumerState<ImportTipPanel> {
  Future<ImportAdvice?>? _request;

  @override
  Widget build(BuildContext context) {
    final t = ref.watch(translationsProvider).requireValue.dialogs.confirmation.profileImportTip;
    final request = _request;
    if (request == null) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(t.notice, style: Theme.of(context).textTheme.bodySmall),
          TextButton.icon(
            icon: const Icon(Icons.privacy_tip_outlined),
            label: Text(t.ask),
            onPressed: () => setState(() {
              _request ??= tenantAccess.importTip(widget.signals, meter: ref.read(usageMeterProvider) != null);
            }),
          ),
        ],
      );
    }
    return FutureBuilder<ImportAdvice?>(
      future: request,
      builder: (context, snapshot) {
        if (snapshot.connectionState != ConnectionState.done) {
          return Semantics(liveRegion: true, child: Text(t.waiting));
        }
        final advice = snapshot.data;
        if (advice == null) return Semantics(liveRegion: true, child: Text(t.failed));
        final message = switch (advice.tip) {
          ImportTip.unencrypted => t.unencrypted,
          ImportTip.checkSpelling => t.checkSpelling,
          ImportTip.directAddress => t.directAddress,
          ImportTip.keepPrivate => t.keepPrivate,
          ImportTip.verifySource => t.verifySource,
          ImportTip.checkPermissions => t.checkPermissions,
        };
        return Semantics(
          liveRegion: true,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(advice.local ? t.local : t.remote, style: Theme.of(context).textTheme.labelLarge),
              const SizedBox(height: 4),
              Text(message),
            ],
          ),
        );
      },
    );
  }
}
