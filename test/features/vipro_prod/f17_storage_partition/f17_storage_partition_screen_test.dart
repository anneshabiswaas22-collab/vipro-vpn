import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hiddify/features/vipro_prod/f17_storage_partition/f17_storage_partition_screen.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

class _FakeF17Client extends ViproProdClient {
  _FakeF17Client() : super(baseUrl: 'https://localhost:8443');

  @override
  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    return <String, dynamic>{
      'partition_id': body['partition_id'],
      'table_name': body['table_name'],
      'hash_bucket': 4,
      'status': 'ACTIVE',
      'object_store_uri': body['object_store_uri'],
    };
  }
}

void main() {
  testWidgets('F17 registers in ViproProdFeatureRegistry and creates storage partition', (WidgetTester tester) async {
    ViproProdFeatureRegistry.clearForTest();
    registerF17StoragePartitionFeature();
    expect(ViproProdFeatureRegistry.findBySlug('postgres-object-store-partitioning-backup'), isNotNull);

    await tester.pumpWidget(MaterialApp(home: F17StoragePartitionScreen(client: _FakeF17Client())));
    expect(find.text('No storage partitions registered yet.'), findsOneWidget);

    await tester.tap(find.byKey(const Key('f17_create_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Bucket #4'), findsOneWidget);
  });
}
