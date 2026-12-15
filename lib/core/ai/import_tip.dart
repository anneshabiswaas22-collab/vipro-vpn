enum ImportTransport { http, https, other }

enum ImportHost { name, international, address, unknown }

/// This is the only representation of a subscription the AI endpoint accepts.
/// No URL, host, fragment or profile text is retained.
final class ImportSignals {
  const ImportSignals._(this.transport, this.host, this.hasPrivateParts);

  factory ImportSignals.fromTarget(Uri? uri) {
    final transport = switch (uri?.scheme) {
      'https' => ImportTransport.https,
      'http' => ImportTransport.http,
      _ => ImportTransport.other,
    };
    final name = uri?.host ?? '';
    final host = switch (name) {
      '' => ImportHost.unknown,
      _ when name.contains(':') || RegExp(r'^[0-9.]+$').hasMatch(name) => ImportHost.address,
      _ when name.contains('%') || name.split('.').any((label) => label.startsWith('xn--')) => ImportHost.international,
      _ => ImportHost.name,
    };
    final private = uri != null && (uri.userInfo.isNotEmpty || uri.hasQuery || uri.hasFragment || uri.path.length > 1);
    return ImportSignals._(transport, host, private);
  }

  final ImportTransport transport;
  final ImportHost host;
  final bool hasPrivateParts;

  Map<String, String> toJson() => {
    'transport': transport.name,
    'host_kind': host.name,
    'private_parts': hasPrivateParts ? 'present' : 'absent',
  };
}

enum ImportTip {
  unencrypted('unencrypted'),
  checkSpelling('check_spelling'),
  directAddress('direct_address'),
  keepPrivate('keep_private'),
  verifySource('verify_source'),
  checkPermissions('check_permissions');

  const ImportTip(this.id);
  final String id;
}

typedef ImportAdvice = ({ImportTip tip, bool local});
