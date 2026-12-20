import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F17: Postgres/Object-Store Partitioning & Backup.
/// Part of #2 (R28-F17), Refs #18.
void registerF17StoragePartitionFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F17',
      slug: 'postgres-object-store-partitioning-backup',
      title: 'Storage Partitioning & Backup',
      endpoint: '/api/v2/vipro_vpn/postgres-object-store-partitioning-backup',
      builder: (_) => const F17StoragePartitionScreen(),
    ),
  );
}

class F17PartitionItem {
  const F17PartitionItem({
    required this.partitionId,
    required this.tableName,
    required this.hashBucket,
    required this.status,
    required this.objectStoreUri,
  });

  final String partitionId;
  final String tableName;
  final int hashBucket;
  final String status;
  final String objectStoreUri;

  factory F17PartitionItem.fromJson(Map<String, dynamic> json) {
    return F17PartitionItem(
      partitionId: (json['partition_id'] ?? '') as String,
      tableName: (json['table_name'] ?? '') as String,
      hashBucket: (json['hash_bucket'] ?? 0) as int,
      status: (json['status'] ?? 'ACTIVE') as String,
      objectStoreUri: (json['object_store_uri'] ?? '') as String,
    );
  }
}

class F17StoragePartitionScreen extends StatefulWidget {
  const F17StoragePartitionScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F17StoragePartitionScreen> createState() => _F17StoragePartitionScreenState();
}

class _F17StoragePartitionScreenState extends State<F17StoragePartitionScreen> {
  final TextEditingController _tableController = TextEditingController(text: 'vpn_sessions');
  final TextEditingController _uriController = TextEditingController(text: 's3://vipro-backups/2026-12.parquet');

  bool _loading = false;
  String? _error;
  String? _notice;
  List<F17PartitionItem> _partitions = const <F17PartitionItem>[];

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _tableController.dispose();
    _uriController.dispose();
    super.dispose();
  }

  Future<void> _loadPartitions() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final resp = await _client.getJson('/api/v2/vipro_vpn/postgres-object-store-partitioning-backup/partitions');
      final raw = (resp['partitions'] as List<dynamic>? ?? const <dynamic>[]);
      setState(() {
        _partitions = raw.map((e) => F17PartitionItem.fromJson(e as Map<String, dynamic>)).toList();
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Failed to load partitions: $e';
      });
    }
  }

  Future<void> _createPartition() async {
    setState(() {
      _loading = true;
      _error = null;
      _notice = null;
    });
    try {
      final pid = 'part-${DateTime.now().millisecondsSinceEpoch}';
      final created = await _client.postJson(
        '/api/v2/vipro_vpn/postgres-object-store-partitioning-backup/partitions',
        <String, dynamic>{
          'partition_id': pid,
          'table_name': _tableController.text.trim(),
          'hash_modulus': 16,
          'range_start': '2026-12-01T00:00:00Z',
          'range_end': '2027-01-01T00:00:00Z',
          'row_count_estimate': 50000000,
          'object_store_uri': _uriController.text.trim(),
        },
      );
      setState(() {
        _partitions = <F17PartitionItem>[F17PartitionItem.fromJson(created), ..._partitions];
        _notice = 'Created partition $pid.';
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Create partition failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F17 Storage Partitioning & Backup')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_error != null) Text(_error!, style: const TextStyle(color: Colors.red)),
            if (_notice != null) Text(_notice!, style: const TextStyle(color: Colors.green)),
            TextField(
              key: const Key('f17_table_input'),
              controller: _tableController,
              decoration: const InputDecoration(labelText: 'Partitioned Table Name'),
            ),
            TextField(
              key: const Key('f17_uri_input'),
              controller: _uriController,
              decoration: const InputDecoration(labelText: 'Object Store Backup URI (s3:// or gs://)'),
            ),
            const SizedBox(height: 8),
            Row(
              children: <Widget>[
                ElevatedButton(
                  key: const Key('f17_create_button'),
                  onPressed: _loading ? null : _createPartition,
                  child: const Text('Register Partition'),
                ),
                const SizedBox(width: 12),
                OutlinedButton(
                  key: const Key('f17_refresh_button'),
                  onPressed: _loading ? null : _loadPartitions,
                  child: const Text('Refresh Catalog'),
                ),
              ],
            ),
            const SizedBox(height: 16),
            if (_loading) const Center(child: CircularProgressIndicator()),
            if (!_loading && _partitions.isEmpty) const Text('No storage partitions registered yet.'),
            ..._partitions.map(
              (p) => ListTile(
                title: Text('${p.tableName} (${p.partitionId})'),
                subtitle: Text('Bucket #${p.hashBucket} | ${p.status} | ${p.objectStoreUri}'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
