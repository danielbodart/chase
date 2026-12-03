# Git signing's agent in a tier's container: a session is given frisket's
# agent for the tier, and a shell in the container that starts with a fresh
# environment -- as a login shell an sshd there starts does -- takes it only
# when it was given no agent of its own. A forwarded agent stays the
# shell's, so an sshd in the container, a project's own tests among them,
# forwards as ssh -A does anywhere. A tier without signing gives none.
#
# The agent behind frisket's is never reached: what is tested is where
# SSH_AUTH_SOCK points, not what signs.
{ self, home-manager }:
{ lib, hostPkgs, ... }:

let
  pkgs = hostPkgs;
  signedWs = "/home/alice/signed";
  plainWs = "/home/alice/plain";

  # What the session says, a line each: its own SSH_AUTH_SOCK, and a login
  # bash's started with nothing of the session's environment, with no
  # agent and with one of its own.
  report = pkgs.writeText "report.sh" ''
    bash=$(command -v bash)
    echo "session=''${SSH_AUTH_SOCK-}"
    echo "fresh=$(env -i HOME="$HOME" "$bash" -lc 'echo "''${SSH_AUTH_SOCK-}"')"
    echo "given=$(env -i HOME="$HOME" SSH_AUTH_SOCK=/some/other "$bash" -lc 'echo "''${SSH_AUTH_SOCK-}"')"
  '';
in
{
  name = "chase-agent-socket-session";

  nodes.machine = { config, pkgs, ... }: {
    imports = [ self.nixosModules.default home-manager.nixosModules.home-manager ];

    virtualisation.memorySize = 2048;
    virtualisation.diskSize = 4096;
    virtualisation.cores = 2;

    security.sudo.enable = false;
    environment.systemPackages = with pkgs; [ git ];

    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
      group = "users";
      linger = true;
      autoSubUidGidRange = false;
      subUidRanges = [{ startUid = 100000; count = 65536; }];
      subGidRanges = [{ startGid = 100000; count = 65536; }];
    };
    home-manager = {
      useGlobalPkgs = true;
      useUserPackages = true;
      users.alice.home.stateVersion = "26.05";
    };

    chase = {
      user = "alice";
      uid = 1000;
      gid = 100;
      fallback = "plain";
      order = [ "signed" ];
      apps = {
        claude.package = pkgs.hello;
        codex.package = pkgs.hello;
        # Never there: nothing here signs.
        ssh.agentSocket = "/run/user/1000/agent";
      };
      tiers.signed = {
        match = [{ paths = [ signedWs ]; }];
        egress = "direct";
        allow = [ "*" ];
        apps.git = { enable = true; sign = true; };
      };
      tiers.plain = {
        egress = "direct";
        allow = [ "*" ];
        apps.git.enable = true;
      };
    };
  };

  testScript = { nodes, ... }:
    let
      signed = lib.getExe nodes.machine.flong.chase-signed.launcher;
      plain = lib.getExe nodes.machine.flong.chase-plain.launcher;
    in
    ''
      import shlex

      def as_user(script):
          inner = "export PATH=/run/wrappers/bin:/run/current-system/sw/bin; " + script
          return ("systemd-run -M alice@ --user --wait --pipe --quiet --collect "
                  f"--expand-environment=no -- /run/current-system/sw/bin/bash -c {shlex.quote(inner)} </dev/null")

      def launch(launcher, ws):
          machine.succeed(f"runuser -u alice -- sh -c 'mkdir -p {ws} && cd {ws} && git init -q -b main'")
          out = machine.succeed(as_user(f"cd {ws} && {launcher} shell -c 'bash ${report}'"))
          print(out)
          return dict(l.split("=", 1) for l in out.splitlines() if "=" in l)

      start_all()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("frisket.service")
      machine.wait_for_unit("user@1000.service")

      with subtest("a signing tier's session has frisket's agent, and a fresh shell keeps the agent it was given"):
          said = launch("${signed}", "${signedWs}")
          agent = "/run/frisket-sign/signed/agent"
          assert said["session"] == agent, said
          assert said["fresh"] == agent, said
          assert said["given"] == "/some/other", said

      with subtest("a tier without signing gives no agent"):
          said = launch("${plain}", "${plainWs}")
          assert (said["session"], said["fresh"], said["given"]) == ("", "", "/some/other"), said
    '';
}
