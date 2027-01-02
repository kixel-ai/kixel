# Evaluates services.kixel with invalid settings. Each guard must report its own
# message and nothing else, so removing any one of them fails this check.
{ nixpkgs, pkgs, module }:

let
  inherit (nixpkgs) lib;

  # The module only sets these options. Declaring them alone evaluates a case
  # in milliseconds; `builds` below covers a complete NixOS system.
  evaluate = settings: (lib.evalModules {
    specialArgs = {
      inherit pkgs;
      utils = import "${nixpkgs}/nixos/lib/utils.nix" { inherit lib pkgs; config = { }; };
    };
    modules = [
      module
      {
        options = lib.genAttrs [ "assertions" "systemd" "users" ]
          (_: lib.mkOption { type = lib.types.anything; });
        config.services.kixel = { enable = true; package = pkgs.hello; } // settings;
      }
    ];
  }).config;
  failures = settings:
    map (guard: guard.message) (lib.filter (guard: !guard.assertion) (evaluate settings).assertions);

  control = "https://control.example.com/v1/projects/p/sites/s/nodes/n";
  secret = "/run/secrets/kixel";
  stored = "${builtins.storeDir}/00000000000000000000000000000000-secret";

  files = [ "configFile" "controlTokenFile" "environmentFile" ];
  each = names: case: lib.listToAttrs (map case names);

  # Every place the configuration names a path-valued secret.
  secrets = {
    "auth_key" = value: { auth_key = value; };
    "peer_key" = value: { peer_key = value; };
    "token_file" = value: { token_file = value; };
    "listen.tls.key" = value: { listen.tls.key = [ secret value ]; };
    "listen.lb.forward.key" = value: { listen.lb.forward.key = value; };
    "listen.reset.secret" = value: { listen.reset.secret = value; };
    "cluster.listen.key" = value: { cluster.listen.key = value; };
    "connect.tls.key" = value: { connect.tls.key = value; };
    "upstream.token_file" = value: { upstream = [ { url = "https://a"; } { token_file = value; } ]; };
    "peer.token_file" = value: { peer = [ { token_file = value; } ]; };
  };
  exposures = {
    stored = stored;
    alias = "/${stored}";
    path = /. + secret;
    derivation = pkgs.hello;
    inline = "-----BEGIN PRIVATE KEY-----";
    attrset = { inline = "-----BEGIN PRIVATE KEY-----"; };
  };

  # Inline token fields are rejected even when they look like absolute paths.
  inlineFields = {
    "token" = value: { token = value; };
    "control_token" = value: { control_token = value; };
    "cluster.token" = value: { cluster.token = value; };
    "connect.tokens" = value: { connect.tokens = [ value ]; };
  };
  inlineValues = {
    inline = "header.payload.signature";
    leading-slash = "/secret";
    secret-path = secret;
  };

  badUrls = {
    userinfo = "https://user:pass@relay.example/root";
    userinfo-user-only = "moqt://user@relay.example/root";
    userinfo-password-only = "https://:pass@relay.example/root";
    userinfo-domain = "moqt://domain\\user:pass@relay.example/root";
    userinfo-control = (builtins.fromJSON ''"\u0001"'') + "https://user:pass@relay.example/root";
    userinfo-network-path = "//user:pass@relay.example/root";
    userinfo-space = "https://user :pass@relay.example/root";
    userinfo-tab = "https://user\t:pass@relay.example/root";
    userinfo-newline = "https://user\n:pass@relay.example/root";
    userinfo-leading-space = " https://user:pass@relay.example/root";
    userinfo-special-no-slashes = "https:user:pass@relay.example/root";
    userinfo-special-one-slash = "https:/user:pass@relay.example/root";
    userinfo-special-backslash = "https:\\\\user:pass@relay.example/root";
    jwt-query = "https://relay.example/root?jwt=dummy-token";
    jwt-second-param = "https://relay.example/root?a=1&jwt=dummy-token";
    jwt-empty = "https://relay.example/root?a=1&jwt";
    jwt-tab = "https://relay.example/root?j\twt=dummy-token";
    jwt-special-no-slashes = "https:relay.example/root?jwt=dummy-token";
    jwt-schemeless = "relay.example/root?jwt=dummy-token";
    jwt-dial-like = "udp://127.0.0.1:80=path?jwt=dummy-token";
    jwt-encoded-upper = "https://relay.example/root?%6Awt=dummy-token";
    jwt-encoded-all = "https://relay.example/root?a=1&%6a%77%74=dummy-token";
    jwt-encoded-mid = "https://relay.example/root?j%77t=dummy-token";
    jwt-encoded-end = "https://relay.example/root?jw%74=dummy-token";
  };

  inlineTokenArgs = {
    token-eq = [ "--token=dummy-token" ];
    token-sep = [ "--token" "dummy-token" ];
    control-token-eq = [ "--control-token=dummy-token" ];
    control-token-sep = [ "--control-token" "dummy-token" ];
  };

  cases = {
    valid-settings = {
      settings = {
        control = "https://control.example.com/v1/projects/a%20project/sites/s/nodes/n";
        controlTokenFile = secret;
        environmentFile = secret;
        # Certificates are public and may live in the store.
        settings = lib.foldl' lib.recursiveUpdate {
          listen.tls.cert = stored;
        } (map (set: set secret) (lib.attrValues secrets));
        extraArgs = [
          "--allow-non-loopback"
          "--peer=https://peer.example/a%20b?x=jwt&jwt2=1,cert=00"
          "--dial=udp://127.0.0.1:8080=alice@example.com"
          "--dial"
          "udp://[::1]:8081=alice@example.com"
        ];
      };
      expected = [ ];
    };
    # Separate from recursiveUpdate above, which replaces whole lists.
    valid-urls = {
      settings.settings = {
        upstream = [
          "https://relay.example/users/alice@example.com?x=jwt&jwt2=1&%256Awt=1&%6awt%3D=1"
          "https://relay.example\\alice@example.com?jwt other=1&jwt,other=2"
        ];
        peer = [ { url = "moql://peer.example/path?email=a@b#jwt=ignored"; } ];
      };
      expected = [ ];
    };
    derivation-table = {
      settings.settings.cluster = { type = "derivation"; token = "/secret"; };
      expected = [ "services.kixel.settings must not set inline credential fields: cluster.token" ];
    };
    valid-file = {
      settings = { configFile = "/etc/kixel.toml"; };
      expected = [ ];
    };
    file-and-settings = {
      settings = { configFile = "/etc/kixel.toml"; settings.kixel = true; };
      expected = [ "services.kixel.configFile and services.kixel.settings are mutually exclusive" ];
    };
    token-without-control = {
      settings = { controlTokenFile = secret; };
      expected = [ "services.kixel.controlTokenFile requires services.kixel.control" ];
    };
    control-query = {
      settings = { control = "${control}?token=dummy-token"; };
      expected = [ "services.kixel.control must not contain a query string" ];
    };
    stored-argument = {
      settings = { extraArgs = [ "--peer-key=${stored}" ]; };
      expected = [ "services.kixel.extraArgs must not name files in the world-readable Nix store" ];
    };
  } // lib.mapAttrs' (name: args: lib.nameValuePair "unsafe-argument-${name}" {
    settings.extraArgs = args;
    expected = [ "services.kixel.extraArgs must not contain URL credentials or a control query" ];
  }) {
    control-query = [ "--control" "${control}?token=dummy-token" ];
    control-query-eq = [ "--control=${control}?token=dummy-token" ];
    dial-jwt = [ "--dial" "udp://127.0.0.1:80=path?jwt=dummy-token" ];
    non-dial = [ "--upstream" "tcp://127.0.0.1:80=user@relay.example" ];
  } // each files (name: lib.nameValuePair "relative-${name}" {
    settings = { inherit control; ${name} = "secret"; };
    expected = [ "services.kixel.${name} must be an absolute path" ];
  }) // each files (name: lib.nameValuePair "stored-${name}" {
    settings = { inherit control; ${name} = stored; };
    expected = [ "services.kixel.${name} must not be in the world-readable Nix store" ];
  }) // each files (name: lib.nameValuePair "alias-${name}" {
    settings = { inherit control; ${name} = "/${stored}"; };
    expected = [ "services.kixel.${name} must not be in the world-readable Nix store" ];
  }) // lib.concatMapAttrs (name: set: lib.mapAttrs' (kind: value: lib.nameValuePair "${kind}-${name}" {
    settings = { settings = set value; };
    expected = [ "services.kixel.settings must name secrets by absolute path outside the Nix store: ${name}" ];
  }) exposures) secrets
  // lib.concatMapAttrs (name: set: lib.mapAttrs' (kind: value: lib.nameValuePair "inline-${kind}-${name}" {
    settings = { settings = set value; };
    expected = [ "services.kixel.settings must not set inline credential fields: ${name}" ];
  }) inlineValues) inlineFields
  // lib.mapAttrs' (kind: url: lib.nameValuePair "control-url-${kind}" {
    settings = { control = url; };
    expected = [ "services.kixel.control must not contain URL credentials (userinfo or jwt query parameter)" ];
  }) badUrls
  // lib.mapAttrs' (kind: url: lib.nameValuePair "extraArgs-url-${kind}" {
    settings = { extraArgs = [ "--peer=${url},cert=00" ]; };
    expected = [ "services.kixel.extraArgs must not contain URL credentials or a control query" ];
  }) badUrls
  // lib.mapAttrs' (kind: args: lib.nameValuePair "extraArgs-inline-${kind}" {
    settings = { extraArgs = args; };
    expected = [ "services.kixel.extraArgs must not pass inline token flags (--token or --control-token)" ];
  }) inlineTokenArgs
  // lib.mapAttrs' (kind: url: lib.nameValuePair "settings-list-url-${kind}" {
    settings = { settings.upstream = [ url ]; };
    expected = [ "services.kixel.settings must not contain URL credentials (userinfo or jwt query parameter): upstream" ];
  }) badUrls
  // lib.mapAttrs' (kind: url: lib.nameValuePair "settings-attr-url-${kind}" {
    settings = { settings.peer = [ { inherit url; } ]; };
    expected = [ "services.kixel.settings must not contain URL credentials (userinfo or jwt query parameter): peer.url" ];
  }) badUrls;

  mismatches = lib.filterAttrs (_: case: case.actual != case.expected)
    (lib.mapAttrs (_: case: { inherit (case) expected; actual = failures case.settings; }) cases);

  valid = (evaluate cases.valid-settings.settings).systemd.services.kixel.serviceConfig;
  withoutControl = (evaluate cases.valid-file.settings).systemd.services.kixel.serviceConfig;
  escapedCredential = (evaluate {
    inherit control;
    controlTokenFile = "/run/secrets/a%20b%token";
  }).systemd.services.kixel.serviceConfig;
  builds = settings: (builtins.tryEval (nixpkgs.lib.nixosSystem {
    modules = [
      module
      {
        nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
        boot.isContainer = true;
        system.stateVersion = lib.trivial.release;
        services.kixel = { enable = true; inherit control; } // settings;
      }
    ];
  }).config.system.build.toplevel.drvPath).success;
in

assert lib.assertMsg (mismatches == { })
  "services.kixel guards: ${builtins.toJSON mismatches}";
# A Nix path would copy the token into the store before any assertion runs.
assert lib.assertMsg (lib.all (name: !(builtins.tryEval (failures { inherit control; ${name} = /. + secret; })).success) files)
  "services.kixel file options must refuse Nix path values";
assert lib.assertMsg (valid.LoadCredential == [ "control-token:${secret}" ] && !builtins.hasContext (toString valid.LoadCredential))
  "services.kixel.controlTokenFile must reach systemd as a bare path";
assert lib.assertMsg (escapedCredential.LoadCredential == [ "control-token:/run/secrets/a%%20b%%token" ])
  "services.kixel.controlTokenFile must escape % as %% in LoadCredential";
assert lib.assertMsg (lib.hasInfix "--control-token-file %d/control-token" valid.ExecStart
  && !lib.hasInfix "/run/credentials/" valid.ExecStart
  && lib.hasInfix "a%%20project" valid.ExecStart
  && lib.hasInfix "a%%20b" valid.ExecStart)
  "services.kixel ExecStart must use unescaped %d/control-token while escaping % in user arguments";
assert lib.assertMsg (lib.elem "AF_NETLINK" valid.RestrictAddressFamilies)
  "services.kixel must include AF_NETLINK when control is configured";
assert lib.assertMsg (!(lib.elem "AF_NETLINK" withoutControl.RestrictAddressFamilies))
  "services.kixel must exclude AF_NETLINK when control is not configured";
assert lib.assertMsg (builds { controlTokenFile = secret; } && !builds { controlTokenFile = stored; })
  "a failed services.kixel guard must stop the system build";

pkgs.runCommand "kixel-nixos-guards" { } "touch $out"
