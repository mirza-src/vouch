import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/approval.dart';

/// Connection state for the SSE event stream.
enum VouchConnectionState {
  disconnected,
  connecting,
  connected,
  reconnecting,
}

/// Exception thrown when `vouchd` returns an HTTP error or invalid payload.
class VouchApiException implements Exception {
  const VouchApiException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() {
    if (statusCode != null) {
      return 'VouchApiException($statusCode): $message';
    }
    return 'VouchApiException: $message';
  }
}

/// HTTP + SSE client for `vouchd`'s `/api/v1` endpoints.
class VouchClient {
  VouchClient({
    required String baseUrl,
    String token = '',
    http.Client? httpClient,
    this.requestTimeout = const Duration(seconds: 15),
    this.initialReconnectDelay = const Duration(seconds: 1),
    this.maxReconnectDelay = const Duration(seconds: 30),
  })  : _baseUrl = _normalizeBaseUrl(baseUrl),
        _token = token.trim(),
        _httpClient = httpClient ?? http.Client(),
        _ownsHttpClient = httpClient == null;

  String _baseUrl;
  String _token;
  final http.Client _httpClient;
  final bool _ownsHttpClient;

  final Duration requestTimeout;
  final Duration initialReconnectDelay;
  final Duration maxReconnectDelay;

  String get baseUrl => _baseUrl;
  String get token => _token;
  bool get isConfigured => _baseUrl.isNotEmpty;

  /// Updates server URL and bearer token for subsequent requests.
  void updateConfig({required String baseUrl, required String token}) {
    _baseUrl = _normalizeBaseUrl(baseUrl);
    _token = token.trim();
  }

  static String _normalizeBaseUrl(String raw) {
    var trimmed = raw.trim();
    while (trimmed.endsWith('/')) {
      trimmed = trimmed.substring(0, trimmed.length - 1);
    }
    return trimmed;
  }

  Uri _buildUri(String path, [Map<String, String>? queryParameters]) {
    if (_baseUrl.isEmpty) {
      throw const VouchApiException('Server URL is not configured');
    }
    final parsed = Uri.parse('$_baseUrl$path');
    if (queryParameters == null || queryParameters.isEmpty) {
      return parsed;
    }
    return parsed.replace(queryParameters: {
      ...parsed.queryParameters,
      ...queryParameters,
    });
  }

  Map<String, String> _headers({
    String accept = 'application/json',
    String? contentType,
  }) {
    final headers = <String, String>{
      'Accept': accept,
    };
    if (contentType != null) {
      headers['Content-Type'] = contentType;
    }
    if (_token.isNotEmpty) {
      headers['Authorization'] = 'Bearer $_token';
    }
    return headers;
  }

  /// `GET /api/v1/health`
  Future<HealthStatus> checkHealth() async {
    final resp = await _httpClient
        .get(_buildUri('/api/v1/health'), headers: _headers())
        .timeout(requestTimeout);
    _ensureSuccess(resp);

    if (resp.body.trim().isEmpty) {
      return const HealthStatus(ok: true, status: 'ok');
    }
    final decoded = _decodeJson(resp.body);
    if (decoded is Map<String, dynamic>) {
      return HealthStatus.fromJson(decoded);
    }
    return const HealthStatus(ok: true, status: 'ok');
  }

  /// `GET /api/v1/pending`
  Future<List<PendingApproval>> fetchPending() async {
    final resp = await _httpClient
        .get(_buildUri('/api/v1/pending'), headers: _headers())
        .timeout(requestTimeout);
    _ensureSuccess(resp);

    final decoded = _decodeJson(resp.body);
    final items = _extractList(decoded, fallbackKey: 'pending');
    return items
        .whereType<Map<String, dynamic>>()
        .map(PendingApproval.fromJson)
        .toList();
  }

  /// `POST /api/v1/pending/{id}/decide`
  Future<void> decide(
    String id,
    ApprovalDecision decision, {
    String reason = '',
  }) async {
    final encodedId = Uri.encodeComponent(id);
    final body = jsonEncode({
      'decision': decision.value,
      if (reason.trim().isNotEmpty) 'reason': reason.trim(),
    });
    final resp = await _httpClient
        .post(
          _buildUri('/api/v1/pending/$encodedId/decide'),
          headers: _headers(contentType: 'application/json'),
          body: body,
        )
        .timeout(requestTimeout);
    _ensureSuccess(resp);
  }

  /// `GET /api/v1/audit?limit=100`
  Future<List<AuditEntry>> fetchAudit({int limit = 100}) async {
    final resp = await _httpClient
        .get(
          _buildUri('/api/v1/audit', {'limit': limit.toString()}),
          headers: _headers(),
        )
        .timeout(requestTimeout);
    _ensureSuccess(resp);

    final decoded = _decodeJson(resp.body);
    final items = _extractList(decoded, fallbackKey: 'entries');
    return items
        .whereType<Map<String, dynamic>>()
        .map(AuditEntry.fromJson)
        .toList();
  }

  /// `GET /api/v1/events` with automatic exponential-backoff reconnect.
  Stream<VouchEvent> connectEvents({
    void Function(VouchConnectionState state)? onState,
  }) {
    late StreamController<VouchEvent> controller;
    var cancelled = false;
    StreamSubscription<VouchEvent>? activeSub;
    Timer? reconnectTimer;
    var delay = initialReconnectDelay;

    void emitState(VouchConnectionState state) {
      if (!cancelled) {
        onState?.call(state);
      }
    }

    Future<void> openStream() async {
      if (cancelled || !isConfigured) {
        emitState(VouchConnectionState.disconnected);
        return;
      }

      emitState(VouchConnectionState.connecting);

      try {
        final request = http.Request('GET', _buildUri('/api/v1/events'));
        request.headers.addAll(
          _headers(accept: 'text/event-stream')
            ..['Cache-Control'] = 'no-cache',
        );

        final response = await _httpClient.send(request).timeout(requestTimeout);
        if (response.statusCode < 200 || response.statusCode >= 300) {
          throw VouchApiException(
            'SSE connection failed',
            statusCode: response.statusCode,
          );
        }

        if (cancelled) return;

        delay = initialReconnectDelay;
        emitState(VouchConnectionState.connected);

        final lines = response.stream
            .transform(utf8.decoder)
            .transform(const LineSplitter());

        final completer = Completer<void>();
        activeSub = parseSseLines(lines).listen(
          (event) {
            if (!controller.isClosed) {
              controller.add(event);
            }
          },
          onError: (Object error, StackTrace stack) {
            if (!completer.isCompleted) {
              completer.completeError(error, stack);
            }
          },
          onDone: () {
            if (!completer.isCompleted) {
              completer.complete();
            }
          },
          cancelOnError: true,
        );

        await completer.future;
      } catch (error) {
        if (!cancelled && !controller.isClosed) {
          controller.addError(error);
        }
      } finally {
        await activeSub?.cancel();
        activeSub = null;
      }

      if (!cancelled) {
        emitState(VouchConnectionState.reconnecting);
        final wait = delay;
        final nextMs = (delay.inMilliseconds * 2).clamp(
          initialReconnectDelay.inMilliseconds,
          maxReconnectDelay.inMilliseconds,
        );
        delay = Duration(milliseconds: nextMs);

        reconnectTimer = Timer(wait, () {
          if (!cancelled) {
            unawaited(openStream());
          }
        });
      }
    }

    controller = StreamController<VouchEvent>(
      onListen: () {
        unawaited(openStream());
      },
      onCancel: () async {
        cancelled = true;
        reconnectTimer?.cancel();
        await activeSub?.cancel();
        emitState(VouchConnectionState.disconnected);
      },
    );

    return controller.stream;
  }

  /// Parses a stream of SSE lines into [VouchEvent] objects.
  static Stream<VouchEvent> parseSseLines(Stream<String> lines) async* {
    var eventName = 'message';
    final dataBuffer = <String>[];

    await for (final line in lines) {
      if (line.isEmpty) {
        if (dataBuffer.isNotEmpty) {
          yield VouchEvent.fromSse(eventName, dataBuffer.join('\n'));
          dataBuffer.clear();
        }
        eventName = 'message';
        continue;
      }

      if (line.startsWith(':')) {
        // SSE comment / keepalive.
        continue;
      }

      final colonIndex = line.indexOf(':');
      final field = colonIndex == -1 ? line : line.substring(0, colonIndex);
      var value = colonIndex == -1 ? '' : line.substring(colonIndex + 1);
      if (value.startsWith(' ')) {
        value = value.substring(1);
      }

      switch (field) {
        case 'event':
          eventName = value;
          break;
        case 'data':
          dataBuffer.add(value);
          break;
        default:
          break;
      }
    }

    if (dataBuffer.isNotEmpty) {
      yield VouchEvent.fromSse(eventName, dataBuffer.join('\n'));
    }
  }

  void _ensureSuccess(http.Response resp) {
    if (resp.statusCode >= 200 && resp.statusCode < 300) {
      return;
    }
    var detail = 'HTTP ${resp.statusCode}';
    if (resp.body.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(resp.body);
        if (decoded is Map<String, dynamic>) {
          final msg = decoded['error'] ?? decoded['message'] ?? decoded['reason'];
          if (msg is String && msg.isNotEmpty) {
            detail = msg;
          }
        }
      } catch (_) {
        detail = resp.body.trim();
      }
    }
    throw VouchApiException(detail, statusCode: resp.statusCode);
  }

  dynamic _decodeJson(String body) {
    try {
      return jsonDecode(body);
    } on FormatException catch (e) {
      throw VouchApiException('Invalid JSON response: ${e.message}');
    }
  }

  List<dynamic> _extractList(dynamic decoded, {required String fallbackKey}) {
    if (decoded is List<dynamic>) {
      return decoded;
    }
    if (decoded is Map<String, dynamic> && decoded[fallbackKey] is List) {
      return decoded[fallbackKey] as List<dynamic>;
    }
    return const [];
  }

  void dispose() {
    if (_ownsHttpClient) {
      _httpClient.close();
    }
  }
}
