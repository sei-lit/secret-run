{
  description = "Pass secrets only to the commands that declare them, and redact them from output and written files";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      project = (builtins.fromTOML (builtins.readFile ./pyproject.toml)).project;
    in
    {
      packages = nixpkgs.lib.genAttrs systems (
        system:
        let
          python = nixpkgs.legacyPackages.${system}.python312;
        in
        rec {
          secret-run = python.pkgs.buildPythonApplication {
            pname = project.name;
            version = project.version;
            pyproject = true;
            src = ./.;
            build-system = [ python.pkgs.setuptools ];
            # The tests start /bin/sh and programs in /usr/bin, which the Linux build sandbox does not have; CI runs them.
            doCheck = false;
            pythonImportsCheck = [ "secret_run" ];
            meta.mainProgram = "secret-run";
          };
          default = secret-run;
        }
      );
    };
}
