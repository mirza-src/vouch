{ config, lib, pkgs, ... }:

let
  inherit (lib)
    literalExpression
    mkEnableOption
    mkIf
    mkOption
    optionalAttrs
    types
    ;

  cfg = config.services.vouch;
  yamlFormat = pkgs.formats.yaml { };

  defaultPkg = (pkgs.callPackage ./package.nix { }).vouch;

  configAttrs = {
    socket_path = cfg.socketPath;
    default_timeout_sec = cfg.defaultTimeoutSec;
    rules = cfg.rules;
  }
  // optionalAttrs (cfg.auditLog != null) {
    audit_log = cfg.auditLog;
  }
  // optionalAttrs cfg.sshProxy.enable {
    ssh_proxy = {
      listen_socket = cfg.sshProxy.listenSocket;
      upstream_socket = cfg.sshProxy.upstreamSocket;
      allowed_fingerprints = cfg.sshProxy.allowedFingerprints;
    };
  }
  // optionalAttrs cfg.telegram.enable {
    telegram = {
      bot_token_env = cfg.telegram.botTokenEnv;
      allowed_chat_ids = cfg.telegram.allowedChatIds;
    };
  }
  // optionalAttrs cfg.httpApi.enable {
    http_api = {
      listen = cfg.httpApi.listen;
      token_env = cfg.httpApi.tokenEnv;
      cors_origins = cfg.httpApi.corsOrigins;
    } // optionalAttrs (cfg.httpApi.webDir != null) {
      web_dir = cfg.httpApi.webDir;
    };
  }
  // cfg.extraConfig;

  configFile = yamlFormat.generate "vouchd.yaml" configAttrs;
in
{
  options.services.vouch = {
    enable = mkEnableOption "vouch capability approval broker";

    package = mkOption {
      type = types.package;
      default = pkgs.vouch or defaultPkg;
      defaultText = literalExpression "pkgs.vouch";
      description = "The vouch package providing vouchd, vouch-mcp, vouch-sudo, and vouch.";
    };

    user = mkOption {
      type = types.str;
      default = "vouch";
      description = "User account under which vouchd runs.";
    };

    group = mkOption {
      type = types.str;
      default = "vouch";
      description = "Group under which vouchd runs.";
    };

    socketPath = mkOption {
      type = types.str;
      default = "/run/vouch/vouchd.sock";
      description = "Unix domain socket path for vouchd.";
    };

    auditLog = mkOption {
      type = types.nullOr types.str;
      default = "/var/lib/vouch/audit.jsonl";
      description = "Path to the JSONL audit log file (null disables file logging).";
    };

    defaultTimeoutSec = mkOption {
      type = types.int;
      default = 120;
      description = "Default interactive approval timeout in seconds.";
    };

    environmentFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Optional environment file containing secrets (e.g. VOUCH_TELEGRAM_BOT_TOKEN, VOUCH_API_TOKEN).";
    };

    sshProxy = {
      enable = mkEnableOption "vouch SSH agent filtering proxy";

      listenSocket = mkOption {
        type = types.str;
        default = "/run/vouch/ssh-agent.sock";
        description = "Unix socket path where the filtered SSH agent listens.";
      };

      upstreamSocket = mkOption {
        type = types.str;
        default = "";
        description = "Upstream SSH_AUTH_SOCK path.";
      };

      allowedFingerprints = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Allowed SSH key SHA256 fingerprints.";
      };
    };

    telegram = {
      enable = mkEnableOption "Telegram approval notification channel";

      botTokenEnv = mkOption {
        type = types.str;
        default = "VOUCH_TELEGRAM_BOT_TOKEN";
        description = "Environment variable name holding the Telegram Bot API token.";
      };

      allowedChatIds = mkOption {
        type = types.listOf types.int;
        default = [ ];
        description = "Telegram chat IDs authorized to approve or deny requests.";
      };
    };

    httpApi = {
      enable = mkEnableOption "HTTP + SSE approval API";

      listen = mkOption {
        type = types.str;
        default = "127.0.0.1:8745";
        description = "TCP listen address for the HTTP + SSE API.";
      };

      tokenEnv = mkOption {
        type = types.str;
        default = "VOUCH_API_TOKEN";
        description = "Environment variable name holding the bearer API token.";
      };

      webDir = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional directory of static web UI assets served at /.";
      };

      corsOrigins = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Allowed CORS origins for the HTTP + SSE API.";
      };
    };

    rules = mkOption {
      type = types.listOf (types.attrsOf types.anything);
      default = [ ];
      description = "Ordered list of vouchd policy rules.";
    };

    extraConfig = mkOption {
      type = types.attrsOf types.anything;
      default = { };
      description = "Extra top-level attributes merged into vouchd.yaml.";
    };

    sudo = {
      enable = mkEnableOption "NOPASSWD sudo rule for vouch-sudo";

      users = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Users permitted to run vouch-sudo without a password.";
      };

      groups = mkOption {
        type = types.listOf types.str;
        default = [ "wheel" ];
        description = "Groups permitted to run vouch-sudo without a password.";
      };
    };
  };

  config = mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    users.users = mkIf (cfg.user == "vouch") {
      vouch = {
        isSystemUser = true;
        group = cfg.group;
        description = "vouchd approval broker";
      };
    };

    users.groups = mkIf (cfg.group == "vouch") {
      vouch = { };
    };

    systemd.services.vouchd = {
      description = "vouch capability approval broker";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      serviceConfig = {
        ExecStart = "${cfg.package}/bin/vouchd -config ${configFile}";
        User = cfg.user;
        Group = cfg.group;
        RuntimeDirectory = "vouch";
        RuntimeDirectoryMode = "0755";
        StateDirectory = "vouch";
        StateDirectoryMode = "0700";
        Restart = "on-failure";
        RestartSec = 2;
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = if cfg.sshProxy.enable then false else "read-only";
      } // optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = "-${cfg.environmentFile}";
      };
    };

    security.sudo.extraRules = mkIf cfg.sudo.enable [
      {
        users = cfg.sudo.users;
        groups = cfg.sudo.groups;
        commands = [
          {
            command = "${cfg.package}/bin/vouch-sudo";
            options = [ "NOPASSWD" "SETENV" ];
          }
        ];
      }
    ];
  };
}
