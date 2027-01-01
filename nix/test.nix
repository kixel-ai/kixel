{ pkgs, module, package, src, lockFile }:

let
  testClient = pkgs.rustPlatform.buildRustPackage {
    pname = "kixel-test-client";
    version = "0.1.0";
    inherit src;
    cargoLock = {
      lockFile = lockFile;
      outputHashes = {
        "kio-0.8.0" = "sha256-AOJ0wde0yiNgdEj/FWt63R8ZHCdSpGDn81iKGLJJciU=";
      };
    };
    cargoBuildFlags = [ "--package" "kixel-test-client" ];
    doCheck = false;
    installPhase = ''
      install -Dm755 "$(find target -type f -path '*/release/kixel-test-client' -perm -0100 | head -n 1)" $out/bin/kixel-test-client
    '';
  };
in

pkgs.testers.nixosTest {
  name = "kixel-service";

  nodes.machine = { lib, pkgs, ... }:
    {
      imports = [ module ];

      services.kixel = {
        enable = true;
        inherit package;
        configFile = "/etc/kixel-test.toml";
        authKey = "/etc/kixel-public.jwk";
      };

      systemd.services.kixel.wantedBy = lib.mkForce [ ];

      environment.etc."kixel-test.toml".text = ''
        [listen]
        bind = "127.0.0.1:4443"

        [listen.tls]
        cert = "/etc/kixel-cert.pem"
        key = "/etc/kixel-key.pem"

        [listen.tcp]
        bind = "127.0.0.1:4444"
        tls = false
      '';

      environment.systemPackages = [ pkgs.iproute2 pkgs.openssl testClient ];
      virtualisation.graphics = false;
    };

  testScript = ''
    start_all()
    machine.succeed("openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/kixel-key.pem -out /etc/kixel-cert.pem -subj /CN=localhost -days 1")
    machine.succeed("chown kixel:kixel /etc/kixel-key.pem /etc/kixel-cert.pem && chmod 0640 /etc/kixel-key.pem /etc/kixel-cert.pem")
    machine.succeed("kixel-test-client prepare /etc/kixel-public.jwk /etc/kixel-token.jwt")
    machine.succeed("chown kixel:kixel /etc/kixel-public.jwk /etc/kixel-token.jwt && chmod 0640 /etc/kixel-public.jwk /etc/kixel-token.jwt")
    machine.systemctl("start kixel.service")
    machine.wait_for_unit("kixel.service")
    machine.wait_for_open_port(4444)
    machine.succeed("ss -H -lun 'sport = :4443' | grep -q .")
    machine.succeed("kixel-test-client run /etc/kixel-token.jwt")
    machine.succeed("systemctl is-active --quiet kixel.service")
  '';
}
