{
  description = "cephalo-cve: CVE detection and resolution for cephalo net, and its status page";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;
      status = lib.fileset.toSource {
        root = ./.;
        fileset = ./cephalo_cve_status;
      };
    in
    {
      packages.${system} = {
        # The harness. git, gh, nix and claude come from the user's PATH: they carry the login and the
        # version of the machine it runs on.
        cephalo-cve = pkgs.writeShellApplication {
          name = "cephalo-cve";
          runtimeInputs = with pkgs; [
            bubblewrap
            coreutils
            gawk
            gnugrep
            gnused
            gnutar
            jq
            python3
            util-linux # flock
            vulnix
          ];
          text = ''
            export CVE_HARNESS=${./harness}
            exec bash ${./harness}/cve.sh "$@"
          '';
        };

        cephalo-cve-status = pkgs.writeShellApplication {
          name = "cephalo-cve-status";
          runtimeInputs = [ pkgs.python3 ];
          text = ''
            export PYTHONPATH=${status}
            export PYTHONDONTWRITEBYTECODE=1
            exec python3 -P -m cephalo_cve_status "$@"
          '';
        };
      };

      cephalo.services.cephalo-cve-status = {
        description = "Every tracked CVE of cephalo net, its pull request and its agent session";
        kind = "exec";
        exec.command = "bin/cephalo-cve-status";
        # A few requests per refresh; GitHub allows 60 an hour without a token.
        exec.env.REFRESH_INTERVAL = "600";
        health.path = "/healthz";
        expose.level = "tailnet";
        state.backup = false;
        state.reason = "a cache of public GitHub issues";
        resources.memoryMax = "256M";
      };

      checks.${system} = {
        inherit (self.packages.${system}) cephalo-cve cephalo-cve-status;
        tests =
          pkgs.runCommand "cephalo-cve-tests"
            {
              nativeBuildInputs = [
                pkgs.python3
                pkgs.shellcheck
              ];
            }
            ''
              cp -r ${self} src && chmod -R u+w src && cd src
              shellcheck harness/cve.sh
              python3 -m unittest discover -s tests
              touch $out
            '';
      };

      formatter.${system} = pkgs.nixfmt;
    };
}
