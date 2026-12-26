import 'dart:async';

import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../models/approval.dart';
import '../services/vouch_client.dart';

const String prefServerUrlKey = 'vouch_server_url';
const String prefBearerTokenKey = 'vouch_bearer_token';
const String defaultServerUrl = 'http://127.0.0.1:8484';

class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.prefs,
    this.client,
  });

  final SharedPreferences prefs;
  final VouchClient? client;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  late final VouchClient _client;
  late final bool _ownsClient;

  int _selectedTab = 0;
  VouchConnectionState _connectionState = VouchConnectionState.disconnected;
  StreamSubscription<VouchEvent>? _eventSub;
  Timer? _countdownTimer;

  List<PendingApproval> _pending = [];
  List<AuditEntry> _audit = [];
  final Set<String> _inFlightDecisions = {};

  bool _loadingPending = false;
  bool _loadingAudit = false;
  String? _pendingError;
  String? _auditError;
  String _auditFilter = 'all';

  @override
  void initState() {
    super.initState();
    final savedUrl = widget.prefs.getString(prefServerUrlKey) ?? defaultServerUrl;
    final savedToken = widget.prefs.getString(prefBearerTokenKey) ?? '';

    _ownsClient = widget.client == null;
    _client = widget.client ?? VouchClient(baseUrl: savedUrl, token: savedToken);

    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (_pending.isNotEmpty && mounted) {
        setState(() {});
      }
    });

    if (_client.isConfigured) {
      _connectAndLoad();
    } else {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _openSettingsSheet();
      });
    }
  }

  @override
  void dispose() {
    _countdownTimer?.cancel();
    _eventSub?.cancel();
    if (_ownsClient) {
      _client.dispose();
    }
    super.dispose();
  }

  void _connectAndLoad() {
    _subscribeEvents();
    unawaited(_refreshPending());
    unawaited(_refreshAudit());
  }

  void _subscribeEvents() {
    _eventSub?.cancel();
    if (!_client.isConfigured) {
      setState(() => _connectionState = VouchConnectionState.disconnected);
      return;
    }

    _eventSub = _client
        .connectEvents(
      onState: (state) {
        if (mounted) {
          setState(() => _connectionState = state);
        }
      },
    )
        .listen(
      _handleEvent,
      onError: (_) {
        // Reconnect is handled internally by VouchClient.connectEvents.
      },
    );
  }

  void _handleEvent(VouchEvent event) {
    if (!mounted) return;
    switch (event.type) {
      case VouchEventType.pending:
        final item = event.pending;
        if (item == null) return;
        setState(() {
          final idx = _pending.indexWhere((p) => p.id == item.id);
          if (idx >= 0) {
            _pending[idx] = item;
          } else {
            _pending = [item, ..._pending];
          }
          _pendingError = null;
        });
        break;
      case VouchEventType.resolved:
        final id = event.resolvedId;
        if (id != null) {
          setState(() {
            _pending = _pending.where((p) => p.id != id).toList();
          });
        }
        unawaited(_refreshAudit(silent: true));
        break;
      case VouchEventType.unknown:
        break;
    }
  }

  Future<void> _refreshPending() async {
    if (!_client.isConfigured) return;
    setState(() {
      _loadingPending = true;
      _pendingError = null;
    });
    try {
      final items = await _client.fetchPending();
      if (!mounted) return;
      setState(() {
        _pending = items;
        _loadingPending = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _pendingError = e.toString();
        _loadingPending = false;
      });
    }
  }

  Future<void> _refreshAudit({bool silent = false}) async {
    if (!_client.isConfigured) return;
    if (!silent) {
      setState(() {
        _loadingAudit = true;
        _auditError = null;
      });
    }
    try {
      final entries = await _client.fetchAudit(limit: 100);
      if (!mounted) return;
      setState(() {
        _audit = entries;
        _loadingAudit = false;
        _auditError = null;
      });
    } catch (e) {
      if (!mounted) return;
      if (!silent) {
        setState(() {
          _auditError = e.toString();
          _loadingAudit = false;
        });
      }
    }
  }

  Future<void> _submitDecision(
    PendingApproval item,
    ApprovalDecision decision, {
    String reason = '',
  }) async {
    setState(() => _inFlightDecisions.add(item.id));
    try {
      await _client.decide(item.id, decision, reason: reason);
      if (!mounted) return;
      setState(() {
        _pending = _pending.where((p) => p.id != item.id).toList();
        _inFlightDecisions.remove(item.id);
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            decision == ApprovalDecision.allow
                ? 'Approved ${item.capability}:${item.operation}'
                : 'Denied ${item.capability}:${item.operation}',
          ),
          behavior: SnackBarBehavior.floating,
        ),
      );
      unawaited(_refreshAudit(silent: true));
    } catch (e) {
      if (!mounted) return;
      setState(() => _inFlightDecisions.remove(item.id));
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Failed to submit decision: $e'),
          backgroundColor: Theme.of(context).colorScheme.error,
          behavior: SnackBarBehavior.floating,
        ),
      );
    }
  }

  Future<void> _openSettingsSheet() async {
    final saved = await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (context) => _SettingsSheet(
        initialUrl: _client.baseUrl.isEmpty ? defaultServerUrl : _client.baseUrl,
        initialToken: _client.token,
        onSave: (url, token) async {
          await widget.prefs.setString(prefServerUrlKey, url);
          await widget.prefs.setString(prefBearerTokenKey, token);
          _client.updateConfig(baseUrl: url, token: token);
        },
      ),
    );

    if (saved == true && mounted) {
      _connectAndLoad();
    }
  }

  @override
  Widget build(BuildContext context) {
    final pendingCount = _pending.length;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Vouch Approvals'),
        actions: [
          _ConnectionStatusChip(state: _connectionState),
          IconButton(
            tooltip: 'Refresh',
            icon: const Icon(Icons.refresh),
            onPressed: () {
              if (_selectedTab == 0) {
                unawaited(_refreshPending());
              } else {
                unawaited(_refreshAudit());
              }
            },
          ),
          IconButton(
            tooltip: 'Server Settings',
            icon: const Icon(Icons.settings_outlined),
            onPressed: _openSettingsSheet,
          ),
        ],
      ),
      body: IndexedStack(
        index: _selectedTab,
        children: [
          _buildPendingTab(),
          _buildAuditTab(),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _selectedTab,
        onDestinationSelected: (index) => setState(() => _selectedTab = index),
        destinations: [
          NavigationDestination(
            icon: Badge.count(
              count: pendingCount,
              isLabelVisible: pendingCount > 0,
              child: const Icon(Icons.verified_user_outlined),
            ),
            selectedIcon: Badge.count(
              count: pendingCount,
              isLabelVisible: pendingCount > 0,
              child: const Icon(Icons.verified_user),
            ),
            label: 'Pending',
          ),
          const NavigationDestination(
            icon: Icon(Icons.history_outlined),
            selectedIcon: Icon(Icons.history),
            label: 'Audit',
          ),
        ],
      ),
    );
  }

  Widget _buildPendingTab() {
    if (!_client.isConfigured) {
      return _EmptyState(
        icon: Icons.link_off,
        title: 'Server not configured',
        subtitle: 'Set your vouchd server URL and bearer token in Settings.',
        actionLabel: 'Open Settings',
        onAction: _openSettingsSheet,
      );
    }

    if (_loadingPending && _pending.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }

    if (_pendingError != null && _pending.isEmpty) {
      return _EmptyState(
        icon: Icons.cloud_off,
        title: 'Could not load pending approvals',
        subtitle: _pendingError!,
        actionLabel: 'Retry',
        onAction: _refreshPending,
      );
    }

    if (_pending.isEmpty) {
      return RefreshIndicator(
        onRefresh: _refreshPending,
        child: ListView(
          physics: const AlwaysScrollableScrollPhysics(),
          children: const [
            SizedBox(height: 120),
            _EmptyState(
              icon: Icons.check_circle_outline,
              title: 'No pending approvals',
              subtitle: 'New capability requests from vouchd will appear here live.',
            ),
          ],
        ),
      );
    }

    return RefreshIndicator(
      onRefresh: _refreshPending,
      child: ListView.separated(
        padding: const EdgeInsets.all(16),
        itemCount: _pending.length,
        separatorBuilder: (_, __) => const SizedBox(height: 12),
        itemBuilder: (context, index) {
          final item = _pending[index];
          final busy = _inFlightDecisions.contains(item.id);
          return _PendingApprovalCard(
            approval: item,
            busy: busy,
            onApprove: () => _submitDecision(item, ApprovalDecision.allow),
            onDeny: () => _submitDecision(item, ApprovalDecision.deny),
          );
        },
      ),
    );
  }

  Widget _buildAuditTab() {
    if (_loadingAudit && _audit.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }

    if (_auditError != null && _audit.isEmpty) {
      return _EmptyState(
        icon: Icons.error_outline,
        title: 'Could not load audit history',
        subtitle: _auditError!,
        actionLabel: 'Retry',
        onAction: _refreshAudit,
      );
    }

    final filtered = _audit.where((entry) {
      if (_auditFilter == 'allow') {
        return entry.response.decision == ApprovalDecision.allow;
      }
      if (_auditFilter == 'deny') {
        return entry.response.decision == ApprovalDecision.deny;
      }
      return true;
    }).toList();

    return Column(
      children: [
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
          child: Row(
            children: [
              FilterChip(
                label: Text('All (${_audit.length})'),
                selected: _auditFilter == 'all',
                onSelected: (_) => setState(() => _auditFilter = 'all'),
              ),
              const SizedBox(width: 8),
              FilterChip(
                label: const Text('Allowed'),
                selected: _auditFilter == 'allow',
                onSelected: (_) => setState(() => _auditFilter = 'allow'),
              ),
              const SizedBox(width: 8),
              FilterChip(
                label: const Text('Denied'),
                selected: _auditFilter == 'deny',
                onSelected: (_) => setState(() => _auditFilter = 'deny'),
              ),
            ],
          ),
        ),
        Expanded(
          child: filtered.isEmpty
              ? RefreshIndicator(
                  onRefresh: _refreshAudit,
                  child: ListView(
                    physics: const AlwaysScrollableScrollPhysics(),
                    children: const [
                      SizedBox(height: 100),
                      _EmptyState(
                        icon: Icons.history_toggle_off,
                        title: 'No audit entries',
                        subtitle: 'Approved and denied requests will be logged here.',
                      ),
                    ],
                  ),
                )
              : RefreshIndicator(
                  onRefresh: _refreshAudit,
                  child: ListView.separated(
                    padding: const EdgeInsets.all(16),
                    itemCount: filtered.length,
                    separatorBuilder: (_, __) => const SizedBox(height: 10),
                    itemBuilder: (context, index) =>
                        _AuditEntryCard(entry: filtered[index]),
                  ),
                ),
        ),
      ],
    );
  }
}

class _ConnectionStatusChip extends StatelessWidget {
  const _ConnectionStatusChip({required this.state});

  final VouchConnectionState state;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final (label, color) = switch (state) {
      VouchConnectionState.connected => ('Live', Colors.green),
      VouchConnectionState.connecting => ('Connecting', scheme.primary),
      VouchConnectionState.reconnecting => ('Reconnecting', Colors.orange),
      VouchConnectionState.disconnected => ('Offline', scheme.outline),
    };

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 6),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(
              color: color,
              shape: BoxShape.circle,
            ),
          ),
          const SizedBox(width: 6),
          Text(
            label,
            style: Theme.of(context).textTheme.labelMedium?.copyWith(
                  color: color,
                  fontWeight: FontWeight.w600,
                ),
          ),
        ],
      ),
    );
  }
}

class _PendingApprovalCard extends StatelessWidget {
  const _PendingApprovalCard({
    required this.approval,
    required this.busy,
    required this.onApprove,
    required this.onDeny,
  });

  final PendingApproval approval;
  final bool busy;
  final VoidCallback onApprove;
  final VoidCallback onDeny;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final remaining = approval.remainingAt(DateTime.now());
    final isUrgent = remaining.inSeconds <= 20;

    return Card(
      elevation: 1,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: scheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                _CapabilityBadge(capability: approval.capability),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    approval.operation.isNotEmpty
                        ? approval.operation
                        : 'approval request',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  decoration: BoxDecoration(
                    color: isUrgent
                        ? scheme.errorContainer
                        : scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    _formatDuration(remaining),
                    style: theme.textTheme.labelMedium?.copyWith(
                      fontFeatures: const [FontFeature.tabularFigures()],
                      color: isUrgent
                          ? scheme.onErrorContainer
                          : scheme.onSurfaceVariant,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
            if (approval.summary.isNotEmpty) ...[
              const SizedBox(height: 10),
              Text(approval.summary, style: theme.textTheme.bodyLarge),
            ],
            if (approval.target.isNotEmpty) ...[
              const SizedBox(height: 10),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest.withOpacity(0.55),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: SelectableText(
                  approval.target,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                  ),
                ),
              ),
            ],
            if (approval.callerCmd != null || approval.callerPid != null) ...[
              const SizedBox(height: 10),
              Row(
                children: [
                  Icon(
                    Icons.terminal,
                    size: 16,
                    color: scheme.onSurfaceVariant,
                  ),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      [
                        if (approval.callerCmd != null) approval.callerCmd!,
                        if (approval.callerPid != null)
                          'PID ${approval.callerPid}',
                      ].join(' · '),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ],
            if (approval.metadata.isNotEmpty) ...[
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: approval.metadata.entries
                    .map(
                      (e) => Chip(
                        visualDensity: VisualDensity.compact,
                        materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                        label: Text(
                          '${e.key}: ${e.value}',
                          style: theme.textTheme.labelSmall,
                        ),
                      ),
                    )
                    .toList(),
              ),
            ],
            const SizedBox(height: 14),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: busy ? null : onDeny,
                    style: OutlinedButton.styleFrom(
                      foregroundColor: scheme.error,
                      side: BorderSide(color: scheme.error.withOpacity(0.6)),
                      padding: const EdgeInsets.symmetric(vertical: 12),
                    ),
                    icon: const Icon(Icons.close, size: 18),
                    label: const Text('Deny'),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: FilledButton.icon(
                    onPressed: busy ? null : onApprove,
                    style: FilledButton.styleFrom(
                      backgroundColor: Colors.green.shade700,
                      foregroundColor: Colors.white,
                      padding: const EdgeInsets.symmetric(vertical: 12),
                    ),
                    icon: busy
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.check, size: 18),
                    label: const Text('Approve'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _AuditEntryCard extends StatelessWidget {
  const _AuditEntryCard({required this.entry});

  final AuditEntry entry;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final allowed = entry.response.decision == ApprovalDecision.allow;

    return Card(
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: scheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                _CapabilityBadge(capability: entry.request.capability),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    entry.request.operation,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: allowed
                        ? Colors.green.withOpacity(0.15)
                        : scheme.errorContainer,
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: Text(
                    allowed ? 'ALLOW' : 'DENY',
                    style: theme.textTheme.labelSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                      color: allowed
                          ? Colors.green.shade800
                          : scheme.onErrorContainer,
                    ),
                  ),
                ),
              ],
            ),
            if (entry.request.summary.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(entry.request.summary, style: theme.textTheme.bodyMedium),
            ],
            if (entry.request.target.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(
                entry.request.target,
                style: theme.textTheme.bodySmall?.copyWith(
                  fontFamily: 'monospace',
                  color: scheme.onSurfaceVariant,
                ),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
            ],
            const SizedBox(height: 8),
            Wrap(
              spacing: 12,
              runSpacing: 4,
              children: [
                Text(
                  _formatTimestamp(entry.timestamp),
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                if (entry.response.channel != null)
                  Text(
                    'via ${entry.response.channel}',
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
                if (entry.durationMs > 0)
                  Text(
                    '${entry.durationMs} ms',
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _CapabilityBadge extends StatelessWidget {
  const _CapabilityBadge({required this.capability});

  final String capability;

  @override
  Widget build(BuildContext context) {
    final (icon, color) = switch (capability.toLowerCase()) {
      'ssh' => (Icons.vpn_key_outlined, Colors.indigo),
      'sudo' => (Icons.admin_panel_settings_outlined, Colors.deepOrange),
      'git' => (Icons.commit_outlined, Colors.teal),
      _ => (Icons.shield_outlined, Colors.blueGrey),
    };

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withOpacity(0.14),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 4),
          Text(
            capability.toUpperCase(),
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  color: color,
                  fontWeight: FontWeight.w700,
                ),
          ),
        ],
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({
    required this.icon,
    required this.title,
    required this.subtitle,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 52, color: theme.colorScheme.outline),
            const SizedBox(height: 12),
            Text(
              title,
              style: theme.textTheme.titleMedium,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 6),
            Text(
              subtitle,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
              textAlign: TextAlign.center,
            ),
            if (actionLabel != null && onAction != null) ...[
              const SizedBox(height: 16),
              FilledButton(onPressed: onAction, child: Text(actionLabel!)),
            ],
          ],
        ),
      ),
    );
  }
}

class _SettingsSheet extends StatefulWidget {
  const _SettingsSheet({
    required this.initialUrl,
    required this.initialToken,
    required this.onSave,
  });

  final String initialUrl;
  final String initialToken;
  final Future<void> Function(String url, String token) onSave;

  @override
  State<_SettingsSheet> createState() => _SettingsSheetState();
}

class _SettingsSheetState extends State<_SettingsSheet> {
  late final TextEditingController _urlController;
  late final TextEditingController _tokenController;
  bool _obscureToken = true;
  bool _testing = false;
  String? _testResult;
  bool _testOk = false;

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(text: widget.initialUrl);
    _tokenController = TextEditingController(text: widget.initialToken);
  }

  @override
  void dispose() {
    _urlController.dispose();
    _tokenController.dispose();
    super.dispose();
  }

  Future<void> _testConnection() async {
    setState(() {
      _testing = true;
      _testResult = null;
    });

    final probe = VouchClient(
      baseUrl: _urlController.text.trim(),
      token: _tokenController.text.trim(),
    );
    try {
      final health = await probe.checkHealth();
      if (!mounted) return;
      setState(() {
        _testOk = health.ok;
        _testResult = 'Connected (${health.status})';
        _testing = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _testOk = false;
        _testResult = e.toString();
        _testing = false;
      });
    } finally {
      probe.dispose();
    }
  }

  Future<void> _save() async {
    await widget.onSave(
      _urlController.text.trim(),
      _tokenController.text.trim(),
    );
    if (mounted) {
      Navigator.of(context).pop(true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final bottomInset = MediaQuery.of(context).viewInsets.bottom;

    return Padding(
      padding: EdgeInsets.fromLTRB(20, 20, 20, 20 + bottomInset),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            'vouchd Connection',
            style: Theme.of(context).textTheme.titleLarge,
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _urlController,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(
              labelText: 'Server URL',
              hintText: 'https://vouch.example.com',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _tokenController,
            obscureText: _obscureToken,
            decoration: InputDecoration(
              labelText: 'Bearer Token',
              border: const OutlineInputBorder(),
              suffixIcon: IconButton(
                icon: Icon(
                  _obscureToken ? Icons.visibility : Icons.visibility_off,
                ),
                onPressed: () => setState(() => _obscureToken = !_obscureToken),
              ),
            ),
          ),
          if (_testResult != null) ...[
            const SizedBox(height: 10),
            Text(
              _testResult!,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: _testOk
                        ? Colors.green.shade700
                        : Theme.of(context).colorScheme.error,
                  ),
            ),
          ],
          const SizedBox(height: 16),
          Row(
            children: [
              OutlinedButton(
                onPressed: _testing ? null : _testConnection,
                child: _testing
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Text('Test'),
              ),
              const Spacer(),
              TextButton(
                onPressed: () => Navigator.of(context).pop(false),
                child: const Text('Cancel'),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: _save,
                child: const Text('Save'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

String _formatDuration(Duration duration) {
  if (duration == Duration.zero) return 'Expired';
  final minutes = duration.inMinutes;
  final seconds = duration.inSeconds % 60;
  if (minutes > 0) {
    return '${minutes}m ${seconds.toString().padLeft(2, '0')}s';
  }
  return '${seconds}s';
}

String _formatTimestamp(DateTime dt) {
  final local = dt.toLocal();
  final y = local.year.toString().padLeft(4, '0');
  final m = local.month.toString().padLeft(2, '0');
  final d = local.day.toString().padLeft(2, '0');
  final hh = local.hour.toString().padLeft(2, '0');
  final mm = local.minute.toString().padLeft(2, '0');
  final ss = local.second.toString().padLeft(2, '0');
  return '$y-$m-$d $hh:$mm:$ss';
}
