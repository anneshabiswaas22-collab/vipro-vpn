import 'dart:convert';

import 'package:dio/dio.dart';

/// Shared authenticated control-plane HTTP client for vipro-vpn production screens.
/// Sends only cryptographic Bearer session tokens or API keys (never spoofable
/// x-tenant-id / x-actor-* headers) and surfaces structured error states.
class ViproProdApiException implements Exception {
  const ViproProdApiException({required this.statusCode, required this.code, required this.message});

  final int statusCode;
  final String code;
  final String message;

  bool get isDegraded => statusCode == 503 || code.contains('UNAVAILABLE');
  bool get isRateLimited => statusCode == 429;
  bool get isConflict => statusCode == 409;

  @override
  String toString() => 'ViproProdApiException($statusCode, $code): $message';
}

enum ViproScreenPhase { loading, empty, error, degraded, success }

class ViproProdClient {
  ViproProdClient({required this.baseUrl, required this.bearerToken, Dio? dio})
    : _dio =
          dio ??
          Dio(
            BaseOptions(
              baseUrl: baseUrl,
              connectTimeout: const Duration(milliseconds: 1500),
              receiveTimeout: const Duration(milliseconds: 5000),
              headers: <String, dynamic>{
                'Authorization': 'Bearer $bearerToken',
                'Content-Type': 'application/json',
                'Accept': 'application/json',
              },
            ),
          );

  final String baseUrl;
  final String bearerToken;
  final Dio _dio;

  Future<Map<String, dynamic>> getJson(String path, {Map<String, dynamic>? query}) async {
    try {
      final response = await _dio.get<dynamic>(path, queryParameters: query);
      return _decodeMap(response.data);
    } on DioException catch (e) {
      throw _mapError(e);
    }
  }

  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body, {String? idempotencyKey}) async {
    try {
      final response = await _dio.post<dynamic>(
        path,
        data: jsonEncode(body),
        options: Options(
          headers: <String, dynamic>{
            if (idempotencyKey != null && idempotencyKey.isNotEmpty) 'Idempotency-Key': idempotencyKey,
          },
        ),
      );
      return _decodeMap(response.data);
    } on DioException catch (e) {
      throw _mapError(e);
    }
  }

  Map<String, dynamic> _decodeMap(dynamic data) {
    if (data is Map<String, dynamic>) return data;
    if (data is String && data.isNotEmpty) {
      final decoded = jsonDecode(data);
      if (decoded is Map<String, dynamic>) return decoded;
    }
    return <String, dynamic>{};
  }

  ViproProdApiException _mapError(DioException e) {
    final status = e.response?.statusCode ?? 503;
    final map = _decodeMap(e.response?.data);
    final errObj = map['error'];
    if (errObj is Map) {
      return ViproProdApiException(
        statusCode: status,
        code: (errObj['code'] ?? 'API_ERROR').toString(),
        message: (errObj['message'] ?? e.message ?? 'Request failed').toString(),
      );
    }
    return ViproProdApiException(
      statusCode: status,
      code: status == 503 ? 'PROVIDER_UNAVAILABLE' : 'API_ERROR',
      message: e.message ?? 'Control plane request failed',
    );
  }
}
