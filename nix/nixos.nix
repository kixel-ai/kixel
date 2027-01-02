{ self }:

{ config, lib, pkgs, utils, ... }:

let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.kixel;
  toml = pkgs.formats.toml { };

  # Match anywhere, so that an alias such as //nix/store is caught too.
  outsideStore = path: !lib.hasInfix "${builtins.storeDir}/" path;

  # `settings` is rendered into the world-readable store, so path-valued secrets
  # must stay in files outside it, and inline credential fields (`token`,
  # `tokens`) are never allowed there.
  pathSecretNames = [ "auth_key" "control_token_file" "key" "listen_key" "peer_key" "secret" "token_file" ];
  neverInlineNames = [ "control_token" "token" "tokens" ];

  isSafeSecretPath = value:
    lib.isString value && lib.hasPrefix "/" value && outsideStore value;

  # A user-supplied TOML table can itself have type = "derivation".
  isTable = value: lib.isAttrs value && !(lib.isDerivation value && value ? outPath);

  exposedSecrets = path: value:
    if path != [ ] && lib.elem (lib.last path) neverInlineNames then [ ]
    else if path != [ ] && lib.elem (lib.last path) pathSecretNames then
      if lib.isList value then
        lib.optional (!lib.all isSafeSecretPath value) (lib.concatStringsSep "." path)
      else
        lib.optional (!isSafeSecretPath value) (lib.concatStringsSep "." path)
    else if lib.isList value then lib.concatMap (exposedSecrets path) value
    else if isTable value then
      lib.concatLists (lib.mapAttrsToList (name: exposedSecrets (path ++ [ name ])) value)
    else [ ];
  exposed = lib.unique (exposedSecrets [ ] cfg.settings);

  inlineSecrets = path: value:
    if path != [ ] && lib.elem (lib.last path) neverInlineNames then
      [ (lib.concatStringsSep "." path) ]
    else if lib.isList value then lib.concatMap (inlineSecrets path) value
    else if isTable value then
      lib.concatLists (lib.mapAttrsToList (name: inlineSecrets (path ++ [ name ])) value)
    else [ ];
  inline = lib.unique (inlineSecrets [ ] cfg.settings);

  # Reject URLs carrying userinfo (`://...@`) or a `jwt` query parameter
  # (including percent-encoded forms like `%6Awt` and WHATWG URL edge cases
  # like stripped ASCII tabs/newlines, spaces in userinfo, and special schemes
  # without `//`) before they reach the world-readable store or systemd unit.
  cleanUrl = value: lib.replaceStrings [ "\t" "\r" "\n" ] [ "" "" "" ] value;
  hasUrlUserinfo = value:
    let
      url = lib.toLower value;
      prefix = "(--[a-z0-9-]+=)?[[:cntrl:] ]*";
      # Only WHATWG special schemes treat a backslash as a path separator.
      special = prefix + "(https?|wss?|ftp|file):";
    in if builtins.match (special + ".*") url != null then
      builtins.match (special + "[/\\\\]*[^/?#\\\\]*@.*") url != null
    else
      builtins.match (prefix + "([a-z][a-z0-9+.-]*:)?//[^/?#]*@.*") url != null;
  hasUrlJwt = value:
    builtins.match "[^?#]*\\?([^#]*&)?([jJ]|%[46][aA])([wW]|%[57]7)([tT]|%[57]4)([=&#].*|,cert=.*|[[:cntrl:] ]*)" value != null;
  hasUrlCredentials = value:
    lib.isString value && (
      let cleaned = cleanUrl value;
      in hasUrlUserinfo cleaned || hasUrlJwt cleaned
    );

  # In a dial mapping the text after the bind address is a path, not
  # authority userinfo. Do not grant this exception to other URL inputs.
  unsafeArg = index: arg:
    let
      previous = if index == 0 then "" else builtins.elemAt cfg.extraArgs (index - 1);
      dial = lib.hasPrefix "--dial=" arg || previous == "--dial";
      control = lib.hasPrefix "--control=" arg || previous == "--control";
      cleaned = cleanUrl arg;
      mapping = builtins.match "(--dial=)?(tcp|udp)://[]0-9A-Fa-f.:%[]+=.*" arg != null;
    in (control && lib.hasInfix "?" arg)
      || hasUrlJwt cleaned || (!(dial && mapping) && hasUrlUserinfo cleaned);

  hasInlineTokenArg = arg:
    arg == "--token"
    || lib.hasPrefix "--token=" arg
    || arg == "--control-token"
    || lib.hasPrefix "--control-token=" arg;

  credentialUrls = path: value:
    if lib.isList value then lib.concatMap (credentialUrls path) value
    else if isTable value then
      lib.concatLists (lib.mapAttrsToList (name: credentialUrls (path ++ [ name ])) value)
    else
      lib.optional (hasUrlCredentials value) (lib.concatStringsSep "." path);
  urlCredentials = lib.unique (credentialUrls [ ] cfg.settings);

  configFile =
    if cfg.settings != { } then toml.generate "kixel.toml" cfg.settings else cfg.configFile;

  # Escape user and Nix values for systemd while leaving the `%d` credentials
  # directory specifier unescaped for systemd to expand at runtime.
  command = lib.concatStringsSep " " (
    map utils.escapeSystemdExecArg (
      [ "${cfg.package}/bin/kixel" ]
      ++ lib.optionals (configFile != null) [ "--config" configFile ]
      ++ lib.optionals (cfg.control != null) [ "--control" cfg.control ]
    )
    ++ lib.optionals (cfg.controlTokenFile != null) [
      "--control-token-file"
      "%d/control-token"
    ]
    ++ map utils.escapeSystemdExecArg cfg.extraArgs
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
      { assertion = cfg.control == null || !hasUrlCredentials cfg.control; message = "services.kixel.control must not contain URL credentials (userinfo or jwt query parameter)"; }
      { assertion = cfg.control == null || hasUrlCredentials cfg.control || !lib.hasInfix "?" cfg.control; message = "services.kixel.control must not contain a query string"; }
      { assertion = lib.all outsideStore cfg.extraArgs; message = "services.kixel.extraArgs must not name files in the world-readable Nix store"; }
      { assertion = !(lib.any lib.id (lib.imap0 unsafeArg cfg.extraArgs)); message = "services.kixel.extraArgs must not contain URL credentials or a control query"; }
      { assertion = lib.all (arg: !hasInlineTokenArg arg) cfg.extraArgs; message = "services.kixel.extraArgs must not pass inline token flags (--token or --control-token)"; }
      { assertion = exposed == [ ]; message = "services.kixel.settings must name secrets by absolute path outside the Nix store: ${lib.concatStringsSep ", " exposed}"; }
      { assertion = inline == [ ]; message = "services.kixel.settings must not set inline credential fields: ${lib.concatStringsSep ", " inline}"; }
      { assertion = urlCredentials == [ ]; message = "services.kixel.settings must not contain URL credentials (userinfo or jwt query parameter): ${lib.concatStringsSep ", " urlCredentials}"; }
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
        LimitNOFILE = 524288;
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
