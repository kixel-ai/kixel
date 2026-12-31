{ pkgs, module, package }:

pkgs.testers.nixosTest {
  name = "kixel-service";

  nodes.machine = { pkgs, ... }:
    {
      imports = [ module ];

      services.kixel = {
        enable = true;
        inherit package;
        configFile = "/etc/kixel-test.toml";
      };

      environment.etc."kixel-test.toml".text = ''
        [listen]
        bind = "127.0.0.1:4443"

        [listen.tls]
        generate = ["localhost"]

        [listen.tcp]
        bind = "127.0.0.1:4444"
      '';

      environment.systemPackages = [ pkgs.iproute2 ];
      virtualisation.graphics = false;
    };

  testScript = ''
    start_all()
    machine.wait_for_unit("kixel.service")
    machine.wait_for_open_port(4444)
    machine.succeed("ss -H -lun 'sport = :4443' | grep -q .")
    machine.succeed("systemctl is-active --quiet kixel.service")
  '';
}
