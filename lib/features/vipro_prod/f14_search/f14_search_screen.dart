import 'package:flutter/material.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_client.dart';
import 'package:hiddify/features/vipro_prod/foundation/vipro_prod_registry.dart';

/// R28-F14: Hybrid Lexical+Vector Search Adapter (BM25 + int8 cosine + RRF k=60).
/// Part of #2 (R28-F14), Refs #18.
void registerF14SearchFeature() {
  ViproProdFeatureRegistry.register(
    ViproProdFeatureEntry(
      featureId: 'R28-F14',
      slug: 'r24-hybrid-lexical-vector-search-adapter',
      title: 'Hybrid Lexical+Vector Search',
      endpoint: '/api/v2/vipro_vpn/r24-hybrid-lexical-vector-search-adapter',
      builder: (_) => const F14HybridSearchScreen(),
    ),
  );
}

class F14SearchHitItem {
  const F14SearchHitItem({
    required this.docId,
    required this.title,
    required this.bm25Score,
    required this.vectorScore,
    required this.rrfScore,
  });

  final String docId;
  final String title;
  final double bm25Score;
  final double vectorScore;
  final double rrfScore;

  factory F14SearchHitItem.fromJson(Map<String, dynamic> json) {
    return F14SearchHitItem(
      docId: (json['doc_id'] ?? '') as String,
      title: (json['title'] ?? '') as String,
      bm25Score: ((json['bm25_score'] ?? 0) as num).toDouble(),
      vectorScore: ((json['vector_score'] ?? 0) as num).toDouble(),
      rrfScore: ((json['rrf_score'] ?? 0) as num).toDouble(),
    );
  }
}

class F14HybridSearchScreen extends StatefulWidget {
  const F14HybridSearchScreen({super.key, this.client});

  final ViproProdClient? client;

  @override
  State<F14HybridSearchScreen> createState() => _F14HybridSearchScreenState();
}

class _F14HybridSearchScreenState extends State<F14HybridSearchScreen> {
  final TextEditingController _indexController = TextEditingController(text: 'routes');
  final TextEditingController _queryController = TextEditingController();
  final TextEditingController _docTitleController = TextEditingController();
  final TextEditingController _docBodyController = TextEditingController();

  bool _loading = false;
  bool _degraded = false;
  String? _error;
  String? _statusMessage;
  double? _elapsedMs;
  List<F14SearchHitItem> _hits = const <F14SearchHitItem>[];

  ViproProdClient get _client => widget.client ?? ViproProdClient.defaultLocal();

  @override
  void dispose() {
    _indexController.dispose();
    _queryController.dispose();
    _docTitleController.dispose();
    _docBodyController.dispose();
    super.dispose();
  }

  Future<void> _runHybridSearch() async {
    final query = _queryController.text.trim();
    if (query.isEmpty) {
      setState(() => _error = 'Enter a search query to run BM25 + vector RRF search.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
      _statusMessage = null;
    });
    try {
      final resp = await _client.postJson(
        '/api/v2/vipro_vpn/r24-hybrid-lexical-vector-search-adapter/query',
        <String, dynamic>{'index_name': _indexController.text.trim(), 'query_text': query, 'top_k': 10},
      );
      final rawHits = (resp['hits'] as List<dynamic>? ?? const <dynamic>[]);
      setState(() {
        _hits = rawHits.map((e) => F14SearchHitItem.fromJson(e as Map<String, dynamic>)).toList();
        _elapsedMs = ((resp['elapsed_ms'] ?? 0) as num).toDouble();
        _degraded = (resp['degraded'] ?? false) as bool;
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Search failed: $e';
      });
    }
  }

  Future<void> _indexDocument() async {
    final title = _docTitleController.text.trim();
    if (title.isEmpty) {
      setState(() => _error = 'Document title is required.');
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
      _statusMessage = null;
    });
    try {
      final docId = 'doc-${DateTime.now().millisecondsSinceEpoch}';
      await _client.postJson('/api/v2/vipro_vpn/r24-hybrid-lexical-vector-search-adapter/documents', <String, dynamic>{
        'doc_id': docId,
        'index_name': _indexController.text.trim(),
        'title': title,
        'body': _docBodyController.text.trim(),
        'embedding': const <double>[0.5, 0.5, 0.25, 0.1],
      });
      setState(() {
        _loading = false;
        _statusMessage = 'Indexed $docId into ${_indexController.text.trim()}.';
        _docTitleController.clear();
        _docBodyController.clear();
      });
    } catch (e) {
      setState(() {
        _loading = false;
        _error = 'Indexing failed: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('R28-F14 Hybrid Search Adapter')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: <Widget>[
            if (_degraded)
              const Card(
                color: Colors.amberAccent,
                child: Padding(
                  padding: EdgeInsets.all(12),
                  child: Text('Degraded mode: OWN07_PROVIDER_UNAVAILABLE (serving local bbolt index).'),
                ),
              ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(_error!, style: const TextStyle(color: Colors.red)),
              ),
            if (_statusMessage != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(_statusMessage!, style: const TextStyle(color: Colors.green)),
              ),
            TextField(
              key: const Key('f14_index_input'),
              controller: _indexController,
              decoration: const InputDecoration(labelText: 'Index Name'),
            ),
            const SizedBox(height: 8),
            TextField(
              key: const Key('f14_query_input'),
              controller: _queryController,
              decoration: const InputDecoration(labelText: 'Hybrid Query (BM25 + int8 Vector RRF)'),
            ),
            const SizedBox(height: 8),
            ElevatedButton(
              key: const Key('f14_search_button'),
              onPressed: _loading ? null : _runHybridSearch,
              child: const Text('Run Hybrid Search'),
            ),
            const Divider(height: 24),
            TextField(
              key: const Key('f14_doc_title_input'),
              controller: _docTitleController,
              decoration: const InputDecoration(labelText: 'New Document Title'),
            ),
            TextField(
              key: const Key('f14_doc_body_input'),
              controller: _docBodyController,
              decoration: const InputDecoration(labelText: 'New Document Body'),
            ),
            const SizedBox(height: 8),
            OutlinedButton(
              key: const Key('f14_index_button'),
              onPressed: _loading ? null : _indexDocument,
              child: const Text('Index Document'),
            ),
            const SizedBox(height: 16),
            if (_loading) const Center(child: CircularProgressIndicator()),
            if (!_loading && _elapsedMs != null) Text('Latency: ${_elapsedMs!.toStringAsFixed(2)} ms (SLA < 45ms P95)'),
            if (!_loading && _hits.isEmpty)
              const Padding(padding: EdgeInsets.symmetric(vertical: 16), child: Text('No hybrid search results yet.')),
            ..._hits.map(
              (h) => ListTile(
                title: Text(h.title),
                subtitle: Text(
                  'BM25: ${h.bm25Score.toStringAsFixed(3)} | Vec: ${h.vectorScore.toStringAsFixed(3)} | RRF: ${h.rrfScore.toStringAsFixed(4)}',
                ),
                trailing: Text(h.docId),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
