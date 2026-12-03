# git over HTTPS: clone, fetch and push, and what github.com serves beside
# them -- release downloads, archives, Git LFS. An app apart from github, which
# is GitHub's API and gh, so the two can be answered differently: a tier can
# let git push while gh's writes still ask (PLAN.md, decision 18). git's
# credential is GitHub's, `chase.apps.github.credentialFile`, unless it is
# given one of its own.
#
# Its operations are the protocol's, not GitHub's: a fetch is a read, a push
# is a write, and frisket's git rule tells them apart by the request line. A
# push asked about is asked about once, showing the refs it would update.
{ config, options, lib, pkgs, ... }:

let
  inherit (lib) mkEnableOption mkIf mkMerge mkOption types;
  cfg = config.chase;
  ops = import ../lib/operations.nix { inherit lib; };
  apps = import ../lib/apps.nix { inherit lib; };
  machine = options.chase.apps.git;
  host = "github.com";

  # A checkout's remotes stay git@github.com: git rewrites them to HTTPS, so
  # they go through frisket, and no key is needed.
  https = {
    url."https://${host}/".insteadOf = [ "git@${host}:" "ssh://git@${host}/" ];
  };

  # What github.com serves besides git's own requests, which frisket's git
  # rule decides before any of these. Written by hand: there is no
  # description to generate them from.
  operations = [
    {
      methods = [ "GET" "HEAD" ];
      prefix = "/";
      operation = {
        id = "github-download";
        summary = "Download from github.com";
        description = "A release asset, an archive, a raw file or a page: whatever github.com serves to a GET.";
        class = "read";
      };
    }
    # Git LFS's batch API says in its body whether it is a download or an
    # upload, and frisket does not yet look: until it does, both are writes.
    {
      methods = [ "POST" ];
      path = "/*/*/info/lfs/objects/batch";
      operation = {
        id = "lfs-batch";
        summary = "Transfer Git LFS objects";
        description = "Asks for URLs to download or upload the listed LFS objects; which, the body says.";
        class = "write";
        category = "lfs";
      };
    }
    {
      methods = [ "POST" ];
      prefix = "/*/*/info/lfs/locks";
      operation = {
        id = "lfs-locks";
        summary = "Lock, unlock or list Git LFS file locks";
        class = "write";
        category = "lfs";
      };
    }
  ];

  # Where a clone's other bytes come from: archives, raw files, release
  # assets and LFS objects. Allowed by name and spliced, never intercepted.
  hosts = [ host "codeload.github.com" "*.githubusercontent.com" ];

  signing = lib.filterAttrs (_: t: !t.bare && t.apps.git.enable && t.apps.git.sign) cfg.tiers;
  signDir = name: "/run/frisket-sign/${name}";
in
{
  options.chase.apps.git = {
    package = mkOption {
      type = types.package;
      default = pkgs.git;
      defaultText = lib.literalExpression "pkgs.git";
      description = "The git a session gets.";
    };
    config = mkOption {
      type = types.listOf (types.strMatching "/.*");
      default = [ "${cfg.home}/.gitconfig" "${cfg.home}/.config/git" ];
      defaultText = lib.literalExpression ''[ "''${config.chase.home}/.gitconfig" "''${config.chase.home}/.config/git" ]'';
      description = ''
        The user's own git configuration -- files or directories, each of
        which must exist on the host -- bound read-only at the same paths
        into a tier whose git is `authenticated`, so git in a session is the
        git the user set up: who commits, aliases, filters, defaults. Not
        into any other: a git config can carry a credential in a URL, and
        those tiers run other people's code. Empty: none.
      '';
    };
    credentialFile = mkOption {
      type = types.nullOr types.path;
      default = cfg.apps.github.credentialFile;
      defaultText = lib.literalExpression "config.chase.apps.github.credentialFile";
      description = ''
        A file holding the token git's requests to ${host} carry, as
        Basic auth's password. GitHub's own, unless git is given another.
      '';
    };
  };

  options.chase.tiers = mkOption {
    type = types.attrsOf (types.submodule ({ config, ... }: {
      options.apps.git = ops.appOptions config // apps.overrides machine [ "package" "config" "credentialFile" ] // {
        enable = mkEnableOption ''
          git over HTTPS to github.com in this tier: public clones and
          fetches, and no push, unless it is `authenticated`'';
        authenticated = mkEnableOption ''
          git with the credential: a clone or fetch goes straight through,
          and a push -- a write -- is answered as `writes` says'';
        sign = mkOption {
          type = types.bool;
          default = config.apps.git.authenticated;
          defaultText = lib.literalExpression "config.apps.git.authenticated";
          description = ''
            Sign commits: SSH_AUTH_SOCK in a session, and in a shell in the
            container given no agent, is frisket's agent at
            /run/frisket-sign/<tier>/agent, which signs git's SSHSIGs with
            `chase.apps.ssh.agentSocket`'s keys and refuses anything else.
            Which key, and that git signs at all, is the user's git config's
            to say.
          '';
        };
      };
    }));
  };

  config = {
    assertions = apps.credentialAssertions cfg.tiers "git"
      ++ lib.mapAttrsToList (name: _: {
        assertion = cfg.apps.ssh.agentSocket != null;
        message = "chase.tiers.${name}.apps.git.sign is on, and chase.apps.ssh.agentSocket names no agent to sign with.";
      }) signing;

    services.frisket.gitSigning.agent = mkIf (signing != { }) cfg.apps.ssh.agentSocket;

    containers = lib.mapAttrs' (name: tier: lib.nameValuePair "chase-${name}" (mkIf tier.apps.git.enable {
      # Read-only: a session uses the user's configuration and cannot change
      # it.
      bindMounts = mkMerge [
        (mkIf tier.apps.git.authenticated (lib.listToAttrs (map
          (p: lib.nameValuePair p { hostPath = p; isReadOnly = true; })
          tier.apps.git.config)))
        (mkIf (signing ? ${name}) { ${signDir name} = { hostPath = signDir name; isReadOnly = true; }; })
      ];
      config = mkMerge [
        # git-lfs on the PATH: a repository's LFS hooks look for it there.
        { programs.git = { enable = true; inherit (tier.apps.git) package; config = https; }; environment.systemPackages = [ pkgs.git-lfs ]; }
        # git hands the placeholder over as Basic auth's password, which is
        # where frisket puts the token.
        (mkIf tier.apps.git.authenticated {
          programs.git.config.credential."https://${host}".helper =
            "!f() { if [ \"$1\" = get ]; then printf 'username=x-access-token\\npassword=%s\\n' ${lib.escapeShellArg cfg.placeholder}; fi; }; f";
        })
        # frisket's agent for a shell given no agent, never in place of
        # one it was given. environment.variables would be an unconditional
        # export in /etc/set-environment, which every shell that starts
        # with a fresh environment sources -- a login shell an sshd in the
        # container starts among them -- and so would replace the agent
        # that sshd forwarded. shellInit runs after it, in bash's
        # /etc/profile (and zsh's /etc/zshenv and fish's config.fish, where
        # the container has them); not in extraInit, which is /etc/set-environment's too, and whose lines
        # flong reads without a shell and refuses a conditional of. A
        # session is given the socket by exec instead (session.tiers.env,
        # below), and so has it before any shell starts.
        #
        # A default weakens nothing: what keeps the user's keys safe is that
        # neither they nor the user's own agent are reachable in the
        # container, and frisket's signs only git's SSHSIGs. SSH_AUTH_SOCK
        # only points at a socket, and any process in a session can already
        # set it to another.
        (mkIf (signing ? ${name}) {
          environment.shellInit = ''
            if [ -z "$SSH_AUTH_SOCK" ]; then
              export SSH_AUTH_SOCK=${signDir name}/agent
            fi
          '';
        })
      ];
    })) cfg.tiers;

    chase.internal.config.session.tiers = lib.mapAttrs (name: _: {
      env.SSH_AUTH_SOCK = "${signDir name}/agent";
    }) signing;

    services.frisket.policies = lib.mapAttrs (name: _: { gitSigning = true; }) signing;

    chase.internal.policies = lib.mapAttrs (name: tier: mkIf tier.apps.git.enable (
      let s = ops.mark tier (ops.settings tier.apps.git); in
      {
        # For a tier with an allowlist of names; one allowing `*` has it already.
        allow = ops.allowOf hosts;
        routes.git = ops.route s operations // {
          inherit host;
          upstream = "https://${host}";
          # Any repository: which ones a session may reach is the token's to
          # say. A push, git-receive-pack, is a write, answered as the tier
          # and the app say.
          git.repos."*" = true;
        } // lib.optionalAttrs tier.apps.git.authenticated {
          # Not authenticated, intercepted with no credential, so the scope
          # holds: a token the session brings still reaches GitHub, but only
          # to read. Otherwise the credential, which git takes only as Basic
          # auth's password.
          credentialFile = tier.apps.git.credentialFile;
          placeholder = cfg.placeholder;
          basicUser = "x-access-token";
        };
      })) cfg.tiers;
  };
}
