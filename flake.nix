{
  description = "kixel live-networking node";

  inputs.quest.url = "github:kixel-ai/quest";
  inputs.nixpkgs.follows = "quest/nixpkgs";
  inputs.snek.url = "github:kixel-ai/snek";
  inputs.snek.inputs.quest.follows = "quest";

  outputs = { self, nixpkgs, quest, snek }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      # Only what cargo reads, so other edits do not rebuild the Rust packages.
      rustSource = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./crates
          (nixpkgs.lib.fileset.fileFilter (file: file.name == "Cargo.toml" || file.hasExt "rs") ./rattle)
        ];
      };
      outputHashes = {
        "kio-0.8.0" = "sha256-AOJ0wde0yiNgdEj/FWt63R8ZHCdSpGDn81iKGLJJciU=";
      };
      packageFor = system:
        let
          pkgs = import nixpkgs { inherit system; };
          rustPlatform = if nixpkgs.lib.hasSuffix "-linux" system
            then pkgs.pkgsStatic.rustPlatform
            else pkgs.rustPlatform;
        in
        rustPlatform.buildRustPackage {
          pname = "kixel";
          version = (builtins.fromTOML (builtins.readFile ./crates/kixel/Cargo.toml)).package.version;
          src = rustSource;
          cargoLock = {
            lockFile = ./Cargo.lock;
            inherit outputHashes;
          };
          cargoBuildFlags = [ "--package" "kixel" ];
          # Cargo tests run once in the Check workflow. Keep this build focused
          # on verifying the reproducible static package.
          doCheck = false;
        };
    in
    {
      packages = forAllSystems (system: {
        kixel = packageFor system;
        default = self.packages.${system}.kixel;
      });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustup
              just
              cargo-nextest
              snek.packages.${system}.default
              openssl
              pkg-config
            ];
            shellHook = quest.lib.mbxShellHook;
          };
        });

      nixosModules.default = import ./nix/nixos.nix { inherit self; };

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        if nixpkgs.lib.hasSuffix "-linux" system then import ./nix/test.nix {
          inherit pkgs outputHashes;
          module = self.nixosModules.default;
          package = self.packages.${system}.kixel;
          src = rustSource;
          lockFile = ./Cargo.lock;
        } // {
          nixos-guards = import ./nix/guards.nix {
            inherit nixpkgs pkgs;
            module = self.nixosModules.default;
          };
        } else {});
    };
}
