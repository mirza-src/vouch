import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vouch_app/models/approval.dart';
import 'package:vouch_app/services/vouch_client.dart';

void main() {
  group('Model parsing', () {
    test('PendingApproval.fromJson parses full payload', () {
      final item = PendingApproval.fromJson({
        'id': 'req-123',
        'capability': 'ssh',
        'operation': 'sign_commit',
        'target': 'SHA256:abcdef',
        'summary': 'Sign git commit on main',
        'caller_pid': 4242,
        'caller_cmd': 'git commit -S',
        'metadata': {'repo': '/home/user/repo', 'branch': 'main'},
        'created_at': '2026-12-26T10:00:00Z',
        'expires_at': '2026-12-26T10:02:00Z',
      });

      expect(item.id, 'req-123');
      expect(item.capability, 'ssh');
      expect(item.operation, 'sign_commit');
      expect(item.target, 'SHA256:abcdef');
      expect(item.summary, 'Sign git commit on main');
      expect(item.callerPid, 4242);
      expect(item.callerCmd, 'git commit -S');
      expect(item.metadata, {'repo': '/home/user/repo', 'branch': 'main'});
      expect(
        item.remainingAt(DateTime.parse('2026-12-26T10:01:30Z').toLocal()),
        const Duration(seconds: 30),
      );
    });

    test('AuditEntry.fromJson parses nested request and response', () {
      final entry = AuditEntry.fromJson({
        'timestamp': '2026-12-26T10:01:00Z',
        'request': {
          'id': 'req-9',
          'capability': 'sudo',
          'operation': 'exec',
          'target': 'nixos-rebuild switch',
          'summary': 'Rebuild NixOS configuration',
        },
        'response': {
          'id': 'req-9',
          'decision': 'allow',
          'reason': 'approved via web',
          'channel': 'http',
        },
        'duration_ms': 1450,
      });

      expect(entry.request.id, 'req-9');
      expect(entry.request.capability, 'sudo');
      expect(entry.response.decision, ApprovalDecision.allow);
      expect(entry.response.channel, 'http');
      expect(entry.durationMs, 1450);
    });

    test('VouchEvent.fromSse parses pending and resolved events', () {
      final pendingEvent = VouchEvent.fromSse(
        'pending',
        jsonEncode({
          'id': 'req-1',
          'capability': 'git',
          'operation': 'push',
          'target': 'origin/main',
          'summary': 'Push commits',
          'created_at': '2026-12-26T10:00:00Z',
          'expires_at': '2026-12-26T10:02:00Z',
        }),
      );
      expect(pendingEvent.type, VouchEventType.pending);
      expect(pendingEvent.pending?.id, 'req-1');

      final resolvedEvent = VouchEvent.fromSse(
        'resolved',
        jsonEncode({'id': 'req-1', 'decision': 'deny'}),
      );
      expect(resolvedEvent.type, VouchEventType.resolved);
      expect(resolvedEvent.resolvedId, 'req-1');
    });
  });

  group('VouchClient', () {
    test('checkHealth sends bearer token and parses status', () async {
      final mock = MockClient((request) async {
        expect(request.method, 'GET');
        expect(request.url.toString(), 'https://vouch.local/api/v1/health');
        expect(request.headers['Authorization'], 'Bearer secret-token');
        return http.Response(
          jsonEncode({'status': 'ok', 'pending': 2}),
          200,
        );
      });

      final client = VouchClient(
        baseUrl: 'https://vouch.local/',
        token: 'secret-token',
        httpClient: mock,
      );

      final health = await client.checkHealth();
      expect(health.ok, isTrue);
      expect(health.status, 'ok');
      expect(health.pendingCount, 2);
    });

    test('fetchPending returns parsed list and throws on 401', () async {
      final mock = MockClient((request) async {
        if (request.headers['Authorization'] != 'Bearer good') {
          return http.Response(jsonEncode({'error': 'unauthorized'}), 401);
        }
        return http.Response(
          jsonEncode([
            {
              'id': 'p1',
              'capability': 'ssh',
              'operation': 'ssh_auth',
              'target': 'github.com',
              'summary': 'SSH auth to github.com',
              'created_at': '2026-12-26T10:00:00Z',
              'expires_at': '2026-12-26T10:02:00Z',
            },
          ]),
          200,
        );
      });

      final client = VouchClient(
        baseUrl: 'http://localhost:8484',
        token: 'good',
        httpClient: mock,
      );
      final pending = await client.fetchPending();
      expect(pending, hasLength(1));
      expect(pending.first.id, 'p1');

      client.updateConfig(baseUrl: 'http://localhost:8484', token: 'bad');
      expect(
        () => client.fetchPending(),
        throwsA(
          isA<VouchApiException>()
              .having((e) => e.statusCode, 'statusCode', 401)
              .having((e) => e.message, 'message', 'unauthorized'),
        ),
      );
    });

    test('decide posts decision and optional reason', () async {
      late String capturedBody;
      late Uri capturedUrl;

      final mock = MockClient((request) async {
        capturedUrl = request.url;
        capturedBody = request.body;
        return http.Response('', 200);
      });

      final client = VouchClient(
        baseUrl: 'http://localhost:8484',
        token: 'tok',
        httpClient: mock,
      );

      await client.decide('req-7', ApprovalDecision.deny, reason: 'unexpected');
      expect(capturedUrl.path, '/api/v1/pending/req-7/decide');
      expect(
        jsonDecode(capturedBody),
        {'decision': 'deny', 'reason': 'unexpected'},
      );
    });

    test('fetchAudit passes limit query parameter', () async {
      final mock = MockClient((request) async {
        expect(request.url.path, '/api/v1/audit');
        expect(request.url.queryParameters['limit'], '25');
        return http.Response(
          jsonEncode([
            {
              'timestamp': '2026-12-26T10:00:00Z',
              'request': {
                'id': 'a1',
                'capability': 'git',
                'operation': 'commit',
                'target': '/repo',
                'summary': 'Commit changes',
              },
              'response': {
                'id': 'a1',
                'decision': 'allow',
                'channel': 'telegram',
              },
              'duration_ms': 320,
            },
          ]),
          200,
        );
      });

      final client = VouchClient(
        baseUrl: 'http://localhost:8484',
        httpClient: mock,
      );
      final entries = await client.fetchAudit(limit: 25);
      expect(entries, hasLength(1));
      expect(entries.first.request.id, 'a1');
      expect(entries.first.response.decision, ApprovalDecision.allow);
    });

    test('parseSseLines parses multi-event stream and ignores comments', () async {
      final lines = Stream<String>.fromIterable([
        ': keepalive',
        'event: pending',
        'data: {"id":"e1","capability":"ssh","operation":"sign","target":"key","summary":"Sign","created_at":"2026-12-26T10:00:00Z","expires_at":"2026-12-26T10:02:00Z"}',
        '',
        'event: resolved',
        'data: {"id":"e1"}',
        '',
      ]);

      final events = await VouchClient.parseSseLines(lines).toList();
      expect(events, hasLength(2));
      expect(events[0].type, VouchEventType.pending);
      expect(events[0].pending?.id, 'e1');
      expect(events[1].type, VouchEventType.resolved);
      expect(events[1].resolvedId, 'e1');
    });
  });
}
