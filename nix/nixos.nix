{ self }:

{ config, lib, pkgs, utils, ... }:

let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.kixel;
  toml = pkgs.formats.toml { };

  # Match anywhere, so that an alias such as //nix/store is caught too.
  outsideStore = path: !lib.hasInfix "${builtins.storeDir}/" path;

  # `settings` is rendered into the world-readable store, so its secrets must
  # stay in files that are not. `auth_key` may be symmetric, which can also sign.
  # `tokens` holds credentials inline: no value fits.
  secretNames = [ "auth_key" "key" "peer_key" "secret" "token" "token_file" "tokens" ];
  exposedSecrets = path: value:
    if lib.isList value then lib.concatMap (exposedSecrets path) value
    else if lib.isAttrs value && !lib.isDerivation value then
      lib.concatLists (lib.mapAttrsToList (name: exposedSecrets (path ++ [ name ])) value)
    else
      lib.optional
        (lib.elem (lib.last path) secretNames
          && !(lib.isString value && lib.hasPrefix "/" value && outsideStore value))
        (lib.concatStringsSep "." path);
  exposed = lib.unique (exposedSecrets [ ] cfg.settings);

  configFile =
    if cfg.settings != { } then toml.generate "kixel.toml" cfg.settings else cfg.configFile;

  command = utils.escapeSystemdExecArgs (
    [ "${cfg.package}/bin/kixel" ]
    ++ lib.optionals (configFile != null) [ "--config" configFile ]
    ++ lib.optionals (cfg.control != null) [ "--control" cfg.control ]
    ++ lib.optionals (cfg.controlTokenFile != null) [
      "--control-token-file"
      "/run/credentials/kixel.service/control-token"
    ]
    ++ cfg.extraArgs
  );

  # These are strings on purpose. Nix path values are copied into the store.
  file = description: mkOption {
    type = types.nullOr types.str;
    default = null;
    description = "${description} Must be an absolute path outside the Nix store.";
  };
in
{
  options.services.kixel = {
    enable = mkEnableOption "the kixel live-networking node";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.kixel;
      defaultText = lib.literalExpression "self.packages.\${system}.kixel";
      description = "The kixel package to run.";
    };

    settings = mkOption {
      inherit (toml) type;
      default = { };
      example = lib.literalExpression ''
        {
          cluster_listen = "10.0.0.8:4443";
          listen.bind = "0.0.0.0:4433";
          listen.tls.cert = "/run/secrets/kixel-public.pem";
          listen.tls.key = "/run/secrets/kixel-public.key";
        }
      '';
      description = ''
        kixel TOML configuration. It is rendered into the world-readable Nix
        store, so name secrets by absolute path and keep the files outside it.
      '';
    };

    configFile = file ''
      TOML configuration managed outside Nix, instead of
      {option}`services.kixel.settings`.
    '';

    control = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://control.example.com/v1/projects/project/sites/site/nodes/node";
      description = ''
        Full kixel.ai node control URL. Set `cluster_listen` to a nonzero port
        on a private IP, or use `0.0.0.0` or `[::]` for automatic detection.
        Set an explicit private IP when several addresses qualify and the
        route does not select one, or to pin the node to one interface.
        The node refuses static peers, upstreams and credentials with it.
      '';
    };

    controlTokenFile = file ''
      File holding the control token. systemd reads it as root and passes it to
      the service as a credential, so the kixel user needs no access. Restart the
      service after replacing it. Takes precedence over KIXEL_CONTROL_TOKEN in
      {option}`services.kixel.environmentFile`.
    '';

    environmentFile = file "systemd EnvironmentFile containing kixel secrets.";

    extraArgs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "--expose" "robots/ssh=127.0.0.1:22" ];
      description = "Further command-line arguments. Every local user can read them. Nix store paths are refused, as they may name secrets.";
    };
  };

  config = mkIf cfg.enable {
    assertions = lib.concatMap (name: [
      { assertion = cfg.${name} == null || lib.hasPrefix "/" cfg.${name}; message = "services.kixel.${name} must be an absolute path"; }
      { assertion = cfg.${name} == null || outsideStore cfg.${name}; message = "services.kixel.${name} must not be in the world-readable Nix store"; }
    ]) [ "configFile" "controlTokenFile" "environmentFile" ] ++ [
      { assertion = cfg.configFile == null || cfg.settings == { }; message = "services.kixel.configFile and services.kixel.settings are mutually exclusive"; }
      { assertion = cfg.controlTokenFile == null || cfg.control != null; message = "services.kixel.controlTokenFile requires services.kixel.control"; }
      { assertion = lib.all outsideStore cfg.extraArgs; message = "services.kixel.extraArgs must not name files in the world-readable Nix store"; }
      { assertion = exposed == [ ]; message = "services.kixel.settings must name secrets by absolute path outside the Nix store: ${lib.concatStringsSep ", " exposed}"; }
    ];

    users.groups.kixel = {};
    users.users.kixel = {
      isSystemUser = true;
      group = "kixel";
      description = "kixel daemon user";
    };

    systemd.services.kixel = {
      description = "kixel live-networking node";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      # The node keeps control state in $XDG_STATE_HOME/kixel, the StateDirectory.
      environment.XDG_STATE_HOME = "/var/lib";
      serviceConfig = {
        Type = "simple";
        ExecStart = command;
        User = "kixel";
        Group = "kixel";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        # systemd expands specifiers in this path.
        LoadCredential = lib.mkIf (cfg.controlTokenFile != null) [
          "control-token:${lib.replaceStrings [ "%" ] [ "%%" ] cfg.controlTokenFile}"
        ];
        StateDirectory = "kixel";
        StateDirectoryMode = "0700";
        WorkingDirectory = "/var/lib/kixel";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        # Netlink enumerates interface metadata and delivers route/address change events for wildcard enrollment.
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ]
          ++ lib.optional (cfg.control != null) "AF_NETLINK";
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
