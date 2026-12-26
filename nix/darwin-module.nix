{ config, lib, pkgs, ... }:

let
  inherit (lib)
    concatMapStringsSep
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

  sudoerLines =
    (map (u: "${u} ALL=(ALL) NOPASSWD: SETENV: ${cfg.package}/bin/vouch-sudo") cfg.sudo.users)
    ++ (map (g: "%${g} ALL=(ALL) NOPASSWD: SETENV: ${cfg.package}/bin/vouch-sudo") cfg.sudo.groups);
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

    socketPath = mkOption {
      type = types.str;
      default = "/tmp/vouch/vouchd.sock";
      description = "Unix domain socket path for vouchd.";
    };

    auditLog = mkOption {
      type = types.nullOr types.str;
      default = "~/.local/state/vouch/audit.jsonl";
      description = "Path to the JSONL audit log file (null disables file logging).";
    };

    defaultTimeoutSec = mkOption {
      type = types.int;
      default = 120;
      description = "Default interactive approval timeout in seconds.";
    };

    environmentVariables = mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "Environment variables passed to the vouchd launchd agent.";
    };

    sshProxy = {
      enable = mkEnableOption "vouch SSH agent filtering proxy";

      listenSocket = mkOption {
        type = types.str;
        default = "/tmp/vouch/ssh-agent.sock";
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
      enable = mkEnableOption "NOPASSWD sudoers rule for vouch-sudo";

      users = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Users permitted to run vouch-sudo without a password.";
      };

      groups = mkOption {
        type = types.listOf types.str;
        default = [ "admin" ];
        description = "Groups permitted to run vouch-sudo without a password.";
      };
    };
  };

  config = mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    launchd.user.agents.vouchd = {
      serviceConfig = {
        ProgramArguments = [
          "${cfg.package}/bin/vouchd"
          "-config"
          "${configFile}"
        ];
        KeepAlive = true;
        RunAtLoad = true;
        StandardOutPath = "/tmp/vouchd.out.log";
        StandardErrorPath = "/tmp/vouchd.err.log";
      } // optionalAttrs (cfg.environmentVariables != { }) {
        EnvironmentVariables = cfg.environmentVariables;
      };
    };

    environment.etc."sudoers.d/vouch" = mkIf cfg.sudo.enable {
      text = concatMapStringsSep "\n" (line: line) sudoerLines + "\n";
      mode = "0440";
    };
  };
}
