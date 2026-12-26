/// Data models for Vouch pending approvals, audit history, and SSE events.
library;

import 'dart:convert';

class PendingApproval {
  const PendingApproval({
    required this.id,
    required this.capability,
    required this.operation,
    required this.target,
    required this.summary,
    this.callerPid,
    this.callerCmd,
    this.metadata = const {},
    required this.createdAt,
    required this.expiresAt,
  });

  final String id;
  final String capability;
  final String operation;
  final String target;
  final String summary;
  final int? callerPid;
  final String? callerCmd;
  final Map<String, dynamic> metadata;
  final DateTime createdAt;
  final DateTime expiresAt;

  Duration timeRemaining([DateTime? now]) {
    final current = (now ?? DateTime.now()).toUtc();
    return expiresAt.toUtc().difference(current);
  }

  bool isExpired([DateTime? now]) => timeRemaining(now) <= Duration.zero;

  factory PendingApproval.fromJson(Map<String, dynamic> json) {
    final rawMeta = json['metadata'];
    return PendingApproval(
      id: (json['id'] ?? '').toString(),
      capability: (json['capability'] ?? '').toString(),
      operation: (json['operation'] ?? '').toString(),
      target: (json['target'] ?? '').toString(),
      summary: (json['summary'] ?? '').toString(),
      callerPid: _parseInt(json['caller_pid']),
      callerCmd: _parseOptionalString(json['caller_cmd']),
      metadata: rawMeta is Map
          ? Map<String, dynamic>.from(rawMeta)
          : const {},
      createdAt: _parseDateTime(json['created_at']) ?? DateTime.now().toUtc(),
      expiresAt: _parseDateTime(json['expires_at']) ??
          DateTime.now().toUtc().add(const Duration(seconds: 120)),
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'capability': capability,
        'operation': operation,
        'target': target,
        'summary': summary,
        if (callerPid != null) 'caller_pid': callerPid,
        if (callerCmd != null) 'caller_cmd': callerCmd,
        if (metadata.isNotEmpty) 'metadata': metadata,
        'created_at': createdAt.toUtc().toIso8601String(),
        'expires_at': expiresAt.toUtc().toIso8601String(),
      };
}

class AuditEntry {
  const AuditEntry({
    required this.id,
    required this.timestamp,
    required this.capability,
    required this.operation,
    required this.target,
    this.summary,
    required this.decision,
    this.reason,
    this.decidedBy,
    this.callerPid,
    this.callerCmd,
    this.durationMs,
    this.metadata = const {},
  });

  final String id;
  final DateTime timestamp;
  final String capability;
  final String operation;
  final String target;
  final String? summary;
  final String decision;
  final String? reason;
  final String? decidedBy;
  final int? callerPid;
  final String? callerCmd;
  final int? durationMs;
  final Map<String, dynamic> metadata;

  bool get isAllowed => decision.toLowerCase() == 'allow';
  bool get isDenied => decision.toLowerCase() == 'deny';

  /// Supports both nested `{timestamp, request: {...}, response: {...}, duration_ms}`
  /// from vouchd's broker.AuditEntry and flat audit objects.
  factory AuditEntry.fromJson(Map<String, dynamic> json) {
    final req = json['request'] is Map
        ? Map<String, dynamic>.from(json['request'] as Map)
        : json;
    final resp = json['response'] is Map
        ? Map<String, dynamic>.from(json['response'] as Map)
        : json;
    final rawMeta = req['metadata'];

    return AuditEntry(
      id: (resp['id'] ?? req['id'] ?? json['id'] ?? '').toString(),
      timestamp: _parseDateTime(json['timestamp']) ??
          _parseDateTime(resp['decided_at']) ??
          _parseDateTime(req['created_at']) ??
          DateTime.now().toUtc(),
      capability: (req['capability'] ?? '').toString(),
      operation: (req['operation'] ?? '').toString(),
      target: (req['target'] ?? '').toString(),
      summary: _parseOptionalString(req['summary']),
      decision: (resp['decision'] ?? json['decision'] ?? 'unknown').toString(),
      reason: _parseOptionalString(resp['reason'] ?? json['reason']),
      decidedBy: _parseOptionalString(resp['decided_by'] ?? json['decided_by']),
      callerPid: _parseInt(req['caller_pid']),
      callerCmd: _parseOptionalString(req['caller_cmd']),
      durationMs: _parseInt(json['duration_ms']),
      metadata: rawMeta is Map
          ? Map<String, dynamic>.from(rawMeta)
          : const {},
    );
  }
}

class SseEvent {
  const SseEvent({
    required this.event,
    required this.data,
  });

  final String event;
  final String data;

  Map<String, dynamic>? get parsedJson {
    if (data.trim().isEmpty) return null;
    try {
      final decoded = jsonDecode(data);
      if (decoded is Map<String, dynamic>) {
        return decoded;
      }
      if (decoded is Map) {
        return Map<String, dynamic>.from(decoded);
      }
    } catch (_) {
      // Non-JSON payload (e.g. heartbeat/comment)
    }
    return null;
  }
}

class VouchConfig {
  const VouchConfig({
    required this.baseUrl,
    required this.token,
  });

  final String baseUrl;
  final String token;

  bool get isConfigured => baseUrl.trim().isNotEmpty;

  String get normalizedBaseUrl {
    var url = baseUrl.trim();
    while (url.endsWith('/')) {
      url = url.substring(0, url.length - 1);
    }
    return url;
  }
}

DateTime? _parseDateTime(dynamic value) {
  if (value is String && value.isNotEmpty) {
    return DateTime.tryParse(value);
  }
  return null;
}

int? _parseInt(dynamic value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value);
  return null;
}

String? _parseOptionalString(dynamic value) {
  if (value == null) return null;
  final s = value.toString().trim();
  return s.isEmpty ? null : s;
}
