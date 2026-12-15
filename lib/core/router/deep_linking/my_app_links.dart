import 'package:app_links/app_links.dart';
import 'package:hiddify/core/ai/import_tip.dart';
import 'package:hiddify/core/router/deep_linking/url_protocol/api.dart';
import 'package:hiddify/utils/utils.dart';
import 'package:riverpod_annotation/riverpod_annotation.dart';

part 'my_app_links.g.dart';

@riverpod
Stream<String> myAppLinks(Ref ref) async* {
  if (PlatformUtils.isWindows) {
    for (final protocol in LinkParser.protocols) {
      registerProtocolHandler(protocol);
    }
  }
  yield* AppLinks().uriLinkStream.map((event) => event.toString());
}

/// Unwrap the subscription once. The dialog keeps its display host locally.
/// Only the categorical signals may be passed to the optional AI action.
({String host, ImportSignals signals}) previewProfileImport(String link) {
  final target = LinkParser.parse(link)?.url ?? link;
  final uri = Uri.tryParse(target);
  final host = uri?.host ?? '';
  return (host: host.isNotEmpty ? host : target, signals: ImportSignals.fromTarget(uri));
}
