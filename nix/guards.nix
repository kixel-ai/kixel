# Evaluates services.kixel with invalid settings. Each guard must report its own
# message and nothing else, so removing any one of them fails this check.
{ nixpkgs, pkgs, module }:

let
  inherit (nixpkgs) lib;

  # The module only sets these options. Declaring them alone evaluates a case
  # in milliseconds; `aborts` below covers a complete NixOS system.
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

  static = {
    authKey = secret;
    meshCA = [ secret ];
    peerCert = secret;
    peerKey = secret;
    tokenFile = secret;
    kixel = false;
    upstreams = [ "https://relay.example.com" ];
    peers = [ "https://10.0.0.9:4443" ];
    revokedCerts = [ "00" ];
  };

  cases = {
    valid-control = {
      settings = {
        inherit control;
        controlTokenFile = secret;
        environmentFile = secret;
        configFile = "/etc/kixel.toml";
        listen = "0.0.0.0:4433";
        listenCert = secret;
        listenKey = secret;
        clusterListen = "10.0.0.8:4443";
      };
      expected = [ ];
    };
    valid-static = {
      settings = static // { environmentFile = stored; };
      expected = [ ];
    };
    token-relative = {
      settings = { inherit control; controlTokenFile = "secret"; };
      expected = [ "services.kixel.controlTokenFile must be an absolute path" ];
    };
    token-in-store = {
      settings = { inherit control; controlTokenFile = stored; };
      expected = [ "services.kixel.controlTokenFile must not be in the world-readable Nix store" ];
    };
    token-in-store-alias = {
      settings = { inherit control; controlTokenFile = "/${stored}"; };
      expected = [ "services.kixel.controlTokenFile must not be in the world-readable Nix store" ];
    };
    token-without-control = {
      settings = { controlTokenFile = secret; };
      expected = [ "services.kixel.controlTokenFile requires services.kixel.control" ];
    };
    environment-in-store = {
      settings = { inherit control; environmentFile = stored; };
      expected = [ "services.kixel.environmentFile must not be in the world-readable Nix store with services.kixel.control" ];
    };
  } // lib.mapAttrs' (name: value: lib.nameValuePair "static-${name}" {
    settings = { inherit control; ${name} = value; };
    expected = [ "services.kixel.control conflicts with: ${name}" ];
  }) static;

  mismatches = lib.filterAttrs (_: case: case.actual != case.expected)
    (lib.mapAttrs (_: case: { inherit (case) expected; actual = failures case.settings; }) cases);

  valid = (evaluate cases.valid-control.settings).systemd.services.kixel.serviceConfig;
  builds = settings: (builtins.tryEval (nixpkgs.lib.nixosSystem {
    modules = [
      module
      {
        nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
        boot.isContainer = true;
        system.stateVersion = lib.trivial.release;
        services.kixel = { enable = true; package = pkgs.hello; inherit control; } // settings;
      }
    ];
  }).config.system.build.toplevel.drvPath).success;
in

assert lib.assertMsg (mismatches == { })
  "services.kixel guards: ${builtins.toJSON mismatches}";
# A Nix path would copy the token into the store before any assertion runs.
assert lib.assertMsg (!(builtins.tryEval (failures { inherit control; controlTokenFile = ./guards.nix; })).success)
  "services.kixel.controlTokenFile accepted a Nix path";
assert lib.assertMsg (valid.LoadCredential == [ "control-token:${secret}" ] && !builtins.hasContext (toString valid.LoadCredential))
  "services.kixel.controlTokenFile must reach systemd as a bare path";
assert lib.assertMsg (builds { controlTokenFile = secret; } && !builds { controlTokenFile = stored; })
  "a failed services.kixel guard must stop the system build";

pkgs.runCommand "kixel-nixos-guards" { } "touch $out"
