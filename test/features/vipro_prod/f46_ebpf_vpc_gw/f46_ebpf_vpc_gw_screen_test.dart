// Part of #3 (R28-F46)
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../../../lib/features/vipro_prod/f46_ebpf_vpc_gw/f46_ebpf_vpc_gw_screen.dart';

void main() {
  test('exposes expected F46 routePath constant', () {
    expect(F46EbpfVpcGwScreen.routePath, '/vipro-prod/f46-ebpf-vpc-gw');
  });

  testWidgets('renders loading state', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F46EbpfVpcGwScreen(initialState: F46ViewState.loading)));
    expect(find.byKey(const Key('f46_loading_indicator')), findsOneWidget);
  });

  testWidgets('renders empty state', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: F46EbpfVpcGwScreen(initialState: F46ViewState.empty, initialPeers: []),
      ),
    );
    expect(find.byKey(const Key('f46_empty_state')), findsOneWidget);
  });

  testWidgets('renders error state and recovers on retry', (tester) async {
    var retried = false;
    await tester.pumpWidget(
      MaterialApp(
        home: F46EbpfVpcGwScreen(initialState: F46ViewState.error, onRetry: () => retried = true),
      ),
    );
    expect(find.byKey(const Key('f46_error_state')), findsOneWidget);

    final retryButton = find.byKey(const Key('f46_retry_button'));
    await tester.ensureVisible(retryButton);
    await tester.pumpAndSettle();
    await tester.tap(retryButton);
    await tester.pumpAndSettle();
    expect(retried, isTrue);
    expect(find.text('aws-eu-central-prod'), findsOneWidget);
  });

  testWidgets('renders degraded banner with CORE46_PROVIDER_UNAVAILABLE', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F46EbpfVpcGwScreen(initialState: F46ViewState.degraded)));
    expect(find.byKey(const Key('f46_degraded_banner')), findsOneWidget);
    expect(find.textContaining(kF46ProviderUnavailableCode), findsOneWidget);
  });

  testWidgets('renders ready state and toggles XDP to TUN fallback', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: F46EbpfVpcGwScreen(initialState: F46ViewState.ready)));
    expect(find.byKey(const Key('f46_gateway_summary')), findsOneWidget);
    expect(find.byKey(const Key('f46_throughput_badge')), findsOneWidget);
    expect(find.text('Mode: XDP'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f46_xdp_switch')));
    await tester.pumpAndSettle();

    expect(find.text('Mode: TUN Fallback'), findsOneWidget);
    expect(find.textContaining('userspace TUN mode'), findsOneWidget);
  });
}
