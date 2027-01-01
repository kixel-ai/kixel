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

  # Every place the configuration names a secret, or `tokens`, holds one.
  secrets = {
    "auth_key" = value: { auth_key = value; };
    "peer_key" = value: { peer_key = value; };
    "token_file" = value: { token_file = value; };
    "listen.tls.key" = value: { listen.tls.key = [ secret value ]; };
    "listen.lb.forward.key" = value: { listen.lb.forward.key = value; };
    "listen.reset.secret" = value: { listen.reset.secret = value; };
    "cluster.listen.key" = value: { cluster.listen.key = value; };
    "cluster.token" = value: { cluster.token = value; };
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
  };

  cases = {
    valid-settings = {
      settings = {
        inherit control;
        controlTokenFile = secret;
        environmentFile = secret;
        # Certificates are public and may live in the store.
        settings = lib.foldl' lib.recursiveUpdate { listen.tls.cert = stored; }
          (map (set: set secret) (lib.attrValues secrets));
        extraArgs = [ "--allow-non-loopback" ];
      };
      expected = [ ];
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
    stored-argument = {
      settings = { extraArgs = [ "--peer-key=${stored}" ]; };
      expected = [ "services.kixel.extraArgs must not name files in the world-readable Nix store" ];
    };
    inline-tokens = {
      settings = { settings.connect.tokens = [ "header.payload.signature" ]; };
      expected = [ "services.kixel.settings must name secrets by absolute path outside the Nix store: connect.tokens" ];
    };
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
  }) exposures) secrets;

  mismatches = lib.filterAttrs (_: case: case.actual != case.expected)
    (lib.mapAttrs (_: case: { inherit (case) expected; actual = failures case.settings; }) cases);

  valid = (evaluate cases.valid-settings.settings).systemd.services.kixel.serviceConfig;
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
assert lib.assertMsg (builds { controlTokenFile = secret; } && !builds { controlTokenFile = stored; })
  "a failed services.kixel guard must stop the system build";

pkgs.runCommand "kixel-nixos-guards" { } "touch $out"
