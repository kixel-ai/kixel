{ pkgs, module, package, src, lockFile, outputHashes }:

let
  testClient = pkgs.rustPlatform.buildRustPackage {
    pname = "kixel-test-client";
    version = "0.1.0";
    inherit src;
    cargoLock = {
      inherit lockFile outputHashes;
    };
    cargoBuildFlags = [ "--package" "kixel-test-client" ];
    doCheck = false;
    installPhase = ''
      install -Dm755 "$(find target -type f -path '*/release/kixel-test-client' -perm -0100 | head -n 1)" $out/bin/kixel-test-client
    '';
  };

  # A CA and the server certificate it signs, which is no CA itself: rustls
  # refuses a CA certificate as a server's own. The client trusts only the CA.
  # `other-ca.pem` signed nothing.
  issueCertificates = ''
    for ca in ["kixel-ca", "other-ca"]:
        machine.succeed(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout /root/{ca}.key -out /etc/{ca}.pem -subj /CN={ca} -days 1 -addext basicConstraints=critical,CA:TRUE")
    machine.succeed("openssl req -newkey rsa:2048 -nodes -keyout /etc/kixel-key.pem -out /root/kixel.csr -subj /CN=localhost")
    machine.succeed("printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > /root/kixel.ext")
    machine.succeed("openssl x509 -req -in /root/kixel.csr -CA /etc/kixel-ca.pem -CAkey /root/kixel-ca.key -out /etc/kixel-cert.pem -days 1 -extfile /root/kixel.ext")
    machine.succeed("chown kixel:kixel /etc/kixel-key.pem /etc/kixel-cert.pem && chmod 0640 /etc/kixel-key.pem /etc/kixel-cert.pem")
  '';
in

{
  nixos = pkgs.testers.nixosTest {
    name = "kixel-service";

    nodes.machine = { lib, pkgs, ... }:
      {
        imports = [ module ];

        services.kixel = {
          enable = true;
          inherit package;
          configFile = "/etc/kixel-test.toml";
        };

        systemd.services.kixel.wantedBy = lib.mkForce [ ];

        environment.etc."kixel-test.toml".text = ''
          auth_key = "/etc/kixel-public.jwk"

          # Both addresses of localhost, so a client hears its refusal from each
          # of them instead of waiting one out.
          [listen]
          bind = "[::]:4443"

          [listen.tls]
          cert = "/etc/kixel-cert.pem"
          key = "/etc/kixel-key.pem"
        '';

        environment.systemPackages = [ pkgs.iproute2 pkgs.openssl testClient ];
        virtualisation.graphics = false;
      };

    testScript = ''
      start_all()
      ${issueCertificates}
      machine.succeed("kixel-test-client prepare /etc/kixel-public.jwk /etc/kixel-token.jwt")
      machine.succeed("chown kixel:kixel /etc/kixel-public.jwk /etc/kixel-token.jwt && chmod 0640 /etc/kixel-public.jwk /etc/kixel-token.jwt")
      machine.systemctl("start kixel.service")
      machine.wait_for_unit("kixel.service")
      machine.wait_until_succeeds("ss -H -lun 'sport = :4443' | grep -q .")
      machine.succeed("kixel-test-client run /etc/kixel-token.jwt /etc/kixel-ca.pem")
      # The same node and token are refused by a client that trusts another CA.
      refusal = machine.fail("kixel-test-client run /etc/kixel-token.jwt /etc/other-ca.pem 2>&1")
      assert "UnknownIssuer" in refusal, refusal
      machine.succeed("systemctl is-active --quiet kixel.service")
    '';
  };

  nixos-control = pkgs.testers.nixosTest {
    name = "kixel-control";

    nodes.machine = { lib, pkgs, ... }:
      {
        imports = [ module ];

        services.kixel = {
          enable = true;
          inherit package;
          settings = {
            # Exercise private IP selection under the service sandbox.
            cluster_listen = "0.0.0.0:4445";
            listen = {
              bind = "127.0.0.1:4443";
              tls.cert = "/etc/kixel-cert.pem";
              tls.key = "/etc/kixel-key.pem";
            };
          };
          # The escape must survive systemd's specifier expansion.
          control = "http://127.0.0.1:8080/v1/projects/a%20project/sites/site/nodes/node";
          controlTokenFile = "/run/secrets/control-token";
        };

        systemd.services.kixel.wantedBy = lib.mkForce [ ];

        systemd.services.mock-control.serviceConfig.ExecStart =
          "${testClient}/bin/kixel-test-client control 127.0.0.1:8080 /run/secrets/control-token /etc/kixel-public.jwk";

        environment.systemPackages = [ pkgs.iproute2 pkgs.openssl testClient ];
        virtualisation.graphics = false;
      };

    testScript = ''
      # Compare grep's status exactly: an error must not pass for "no match".
      def absent(what):
          machine.succeed(f"status=0; grep -rqFf /root/tokens {what} || status=$?; test $status -eq 1")

      def check_secrets():
          machine.succeed("journalctl --sync && rm -rf /tmp/seen && mkdir /tmp/seen")
          machine.succeed("journalctl -b --no-pager -o export > /tmp/seen/journal")
          machine.succeed("systemctl cat kixel.service > /tmp/seen/unit")
          machine.succeed("systemctl show kixel.service > /tmp/seen/properties")
          machine.succeed("grep -q 'Started kixel live-networking node' /tmp/seen/journal")
          machine.succeed("grep -q '^LoadCredential=control-token:/run/secrets/control-token$' /tmp/seen/unit")
          absent("/tmp/seen")

      def check_running():
          machine.wait_until_succeeds("ss -H -lun 'sport = :4443' | grep -q .")
          machine.succeed("ss -H -lun4 'src 0.0.0.0:4445' | grep -q .")
          machine.succeed("kixel-test-client run /etc/kixel-token.jwt /etc/kixel-ca.pem")
          machine.succeed("systemctl is-active --quiet kixel.service")
          pid = machine.succeed("systemctl show -P MainPID kixel.service").strip()
          machine.succeed(f"tr '\\0' ' ' < /proc/{pid}/cmdline | grep -qF -- '--control-token-file /run/credentials/kixel.service/control-token'")
          absent(f"/proc/{pid}/cmdline /proc/{pid}/environ")
          check_secrets()
          return pid

      start_all()
      ${issueCertificates}
      machine.succeed("kixel-test-client prepare /etc/kixel-public.jwk /etc/kixel-token.jwt")

      # Generated here so the token exists in no derivation, and never echoed.
      machine.succeed("install -d -m 0755 /run/secrets && umask 377 && openssl rand -hex 32 > /run/secrets/control-token")
      machine.succeed("umask 77 && cp /run/secrets/control-token /root/tokens && grep -qxE '[0-9a-f]{64}' /root/tokens")
      machine.succeed("test \"$(stat -c '%U %a' /run/secrets/control-token)\" = 'root 400'")
      machine.fail("runuser -u kixel -- cat /run/secrets/control-token")

      with subtest("enroll with a root-only token"):
          machine.succeed("systemctl start mock-control.service")
          machine.wait_for_open_port(8080)
          machine.succeed("systemctl start kixel.service")
          first = check_running()
          # The credential really holds what the leak checks search for.
          machine.succeed("grep -qxFf /root/tokens /run/credentials/kixel.service/control-token")

      with subtest("the token is in no store path of the service"):
          machine.succeed("nix-store -qR \"$(readlink -f /etc/systemd/system/kixel.service)\" > /tmp/closure")
          machine.succeed("grep -q -- '-kixel-' /tmp/closure")
          absent("$(cat /tmp/closure)")

      with subtest("keep state private"):
          state = machine.succeed("find /var/lib/kixel -mindepth 1 -maxdepth 1").split()
          assert len(state) == 1, state
          # Both the test VLAN and the default route have private addresses.
          route = machine.succeed("ip -4 route get 192.0.2.1").split()
          source = route[route.index("src") + 1]
          san = machine.succeed(f"openssl x509 -in {state[0]}/leaf.pem -noout -ext subjectAltName")
          assert san.splitlines()[-1].strip() == f"IP Address:{source}", san
          for path, mode in [("/var/lib/kixel", "700"), (state[0], "700"), (f"{state[0]}/key.pem", "600"), (f"{state[0]}/snapshot.json", "600")]:
              actual = machine.succeed(f"stat -c '%U %a' {path}").strip()
              assert actual == f"kixel {mode}", f"{path}: {actual}"
          absent("/var/lib/kixel")
          key = machine.succeed(f"sha256sum {state[0]}/key.pem")

      with subtest("restart from cached state during an outage"):
          machine.succeed("systemctl stop mock-control.service")
          machine.wait_for_closed_port(8080)
          machine.succeed("systemctl restart kixel.service")
          assert check_running() != first
          machine.succeed("journalctl -u kixel.service | grep -q 'connection failed'")
          assert machine.succeed(f"sha256sum {state[0]}/key.pem") == key

      with subtest("a refused token stops startup despite the cache"):
          # A node that reached the new mock would cache its new CA, and then
          # have no usable cache to start from.
          machine.succeed("systemctl stop kixel.service")
          machine.succeed("systemctl start mock-control.service")
          machine.wait_for_open_port(8080)
          machine.succeed("umask 377 && openssl rand -hex 32 > /run/secrets/next && mv -f /run/secrets/next /run/secrets/control-token")
          machine.succeed("cat /run/secrets/control-token >> /root/tokens && test \"$(sort -u /root/tokens | wc -l)\" = 2")
          machine.succeed("systemctl start kixel.service")
          # Printed as the node exits. Both waits come before the stop below,
          # which would end a node that kept running.
          machine.wait_until_succeeds("journalctl -u kixel.service | grep -q 'Error: control sync refused with HTTP 401'")
          machine.wait_until_succeeds("sockets=$(ss -H -lun 'sport = :4443') && test -z \"$sockets\"")
          machine.succeed("systemctl stop kixel.service")
          check_secrets()
    '';
  };
}
