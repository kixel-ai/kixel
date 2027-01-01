{ self }:

{ config, lib, pkgs, utils, ... }:

let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.kixel;

  optionalFlag = name: value:
    lib.optional (value != null) name
    ++ lib.optional (value != null) value;

  # Settings the control plane delivers. The node refuses them next to --control.
  staticOnly = lib.filter (name: cfg.${name} != null && cfg.${name} != [ ]) [
    "authKey"
    "meshCA"
    "peerCert"
    "peerKey"
    "tokenFile"
    "kixel"
    "upstreams"
    "peers"
    "revokedCerts"
  ];

  # Match anywhere, so that an alias such as //nix/store is caught too.
  inStore = path: path != null && lib.hasInfix "${builtins.storeDir}/" path;

  baseCommand = lib.escapeShellArgs (
    [ "${cfg.package}/bin/kixel" ]
    ++ optionalFlag "--config" cfg.configFile
    ++ optionalFlag "--listen" cfg.listen
    ++ optionalFlag "--listen-cert" cfg.listenCert
    ++ optionalFlag "--listen-key" cfg.listenKey
    ++ optionalFlag "--cluster-listen" cfg.clusterListen
    ++ optionalFlag "--auth-key" cfg.authKey
    ++ lib.concatMap (path: [ "--mesh-ca" path ]) cfg.meshCA
    ++ optionalFlag "--peer-cert" cfg.peerCert
    ++ optionalFlag "--peer-key" cfg.peerKey
    ++ optionalFlag "--token-file" cfg.tokenFile
    ++ lib.concatMap (url: [ "--upstream" url ]) cfg.upstreams
    ++ lib.concatMap (peer: [ "--peer" peer ]) cfg.peers
    ++ lib.concatMap (hash: [ "--revoked-cert" hash ]) cfg.revokedCerts
    ++ lib.optional (cfg.kixel != null) "--kixel=${lib.boolToString cfg.kixel}"
  );

  # Control URLs may contain percent escapes, which systemd would expand as
  # specifiers. %d is one: the directory holding this unit's credentials.
  command = lib.concatStringsSep " " (
    [ baseCommand ]
    ++ lib.optional (cfg.control != null) (utils.escapeSystemdExecArgs [ "--control" cfg.control ])
    ++ lib.optional (cfg.controlTokenFile != null) "--control-token-file %d/control-token"
  );
in
{
  options.services.kixel = {
    enable = mkEnableOption "the kixel live-networking node";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.system}.kixel;
      defaultText = lib.literalExpression "self.packages.\${system}.kixel";
      description = "The kixel package to run.";
    };

    # These are strings on purpose. Nix path values are copied into the Nix
    # store, which is unsuitable for configuration that refers to private keys
    # or token files managed outside of Nix.
    configFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional absolute path to the kixel TOML configuration file.";
    };

    environmentFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional systemd EnvironmentFile containing kixel secrets.";
    };

    control = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://control.example.com/v1/projects/project/sites/site/nodes/node";
      description = ''
        Full kixel.ai node control URL. Requires a cluster listener on a private
        IP address, and replaces every static peer, upstream and credential option.
      '';
    };

    controlTokenFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/kixel-control-token";
      description = ''
        Absolute path, outside the Nix store, of the control token. systemd reads
        it as root and passes it to the service as a credential, so the kixel user
        needs no access. Restart the service after replacing the token. To use
        {option}`services.kixel.environmentFile` instead, set KIXEL_CONTROL_TOKEN
        there; this file takes precedence.
      '';
    };

    listen = mkOption { type = types.nullOr types.str; default = null; description = "Public QUIC listener address."; };
    listenCert = mkOption { type = types.nullOr types.str; default = null; description = "Public listener certificate path."; };
    listenKey = mkOption { type = types.nullOr types.str; default = null; description = "Public listener private key path."; };
    clusterListen = mkOption { type = types.nullOr types.str; default = null; description = "Dedicated cluster QUIC listener address."; };
    authKey = mkOption { type = types.nullOr types.str; default = null; description = "JWT verification key path."; };
    meshCA = mkOption { type = types.listOf types.str; default = []; description = "Mesh CA certificate paths."; };
    peerCert = mkOption { type = types.nullOr types.str; default = null; description = "Mesh peer certificate path."; };
    peerKey = mkOption { type = types.nullOr types.str; default = null; description = "Mesh peer private key path."; };
    tokenFile = mkOption { type = types.nullOr types.str; default = null; description = "JWT token file path for upstream links."; };
    kixel = mkOption { type = types.nullOr types.bool; default = null; description = "Enable kixel-00-wip links."; };
    upstreams = mkOption { type = types.listOf types.str; default = []; description = "Static upstream URLs."; };
    peers = mkOption { type = types.listOf types.str; default = []; description = "Static mTLS peer URLs, optionally with cert=HASH."; };
    revokedCerts = mkOption { type = types.listOf types.str; default = []; description = "Revoked mesh certificate SHA-256 hashes."; };
  };

  config = mkIf cfg.enable {
    assertions = [
      { assertion = cfg.configFile == null || lib.hasPrefix "/" cfg.configFile; message = "services.kixel.configFile must be an absolute path"; }
      { assertion = cfg.environmentFile == null || lib.hasPrefix "/" cfg.environmentFile; message = "services.kixel.environmentFile must be an absolute path"; }
      { assertion = cfg.controlTokenFile == null || lib.hasPrefix "/" cfg.controlTokenFile; message = "services.kixel.controlTokenFile must be an absolute path"; }
      { assertion = !inStore cfg.controlTokenFile; message = "services.kixel.controlTokenFile must not be in the world-readable Nix store"; }
      { assertion = cfg.controlTokenFile == null || cfg.control != null; message = "services.kixel.controlTokenFile requires services.kixel.control"; }
      { assertion = cfg.control == null || !inStore cfg.environmentFile; message = "services.kixel.environmentFile must not be in the world-readable Nix store with services.kixel.control"; }
      { assertion = cfg.control == null || staticOnly == [ ]; message = "services.kixel.control conflicts with: ${lib.concatStringsSep ", " staticOnly}"; }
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
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
