import 'package:hiddify/core/analytics/usage_meter.dart';
import 'package:hiddify/core/auth/tenant_access.dart';
import 'package:hiddify/core/utils/preferences_utils.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';

final usageTelemetryPreference = PreferencesNotifier.create<bool, bool>(
  'usage_telemetry_${tenantAccess.telemetryScope}',
  false,
);

final usageMeterProvider = Provider<UsageMeter?>((ref) {
  if (!tenantAccess.telemetryAvailable || !ref.watch(usageTelemetryPreference)) return null;
  final meter = UsageMeter(tenantAccess.reportUsage);
  ref.onDispose(() {
    meter.close();
    tenantAccess.closeTelemetry();
  });
  return meter;
});
