{
  description = "Agent policy: which sandbox a checkout gets, and which credential each app is given";

  inputs = {
    # nixos-unstable, which nix-config builds every host from. The
    # package needs little from it (a derivation that installs one file);
    # the module, the dev shell and the checks need the rest.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # flong runs the sessions, frisket is their network and holds their
    # credentials. Both are REAL inputs, not test-only: chase's module imports
    # them, so a consumer importing chase gets all three wired together rather
    # than having to know the order they go in.
    #
    # `follows` on both, for the reason nix-config gives: the output taken from
    # flong is a NixOS module, which is a path and not a derivation, so it is
    # evaluated against whichever nixpkgs the consumer brings. frisket's
    # package is its release's static binary, so there is no glibc to
    # relink against. Following costs nothing either way and keeps one nixpkgs, and
    # one flong, in the lock. Each is pinned to a release tag, a commit its
    # CI passed, which scripts/pin.sh moves.
    flong = {
      url = "github:danielbodart/flong/v0.172.138";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    frisket = {
      url = "github:danielbodart/frisket/v0.207.134";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.flong.follows = "flong";
      inputs.quoin.follows = "quoin";
    };

    # quoin, the host's gatekeepers: the signer a project's chase.json is
    # signed through, the courier that writes it, and the sudo gate that
    # reads its sudo section. chase's binary compiles quoin's public
    # packages -- projpolicy, policysign, execrule, hostpattern, sudo --
    # from the version go.mod requires, and the quoin-pin check holds the
    # two to one release tag, which scripts/pin.sh sets in both. Its modules the module does not import (they are
    # the host's, see ./module.nix); the checks and the VM tests do. frisket
    # follows this one, so the lock holds one quoin.
    quoin = {
      url = "github:danielbodart/quoin/v0.141.46";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # TEST-ONLY. Nothing outside `checks` reads this. chase writes
    # `home-manager.users.<user>.*` -- the agent wrappers go on the user's
    # PATH, and Claude Code's settings are the user's -- so those options have
    # to exist, but they are the CONSUMER's to provide: a consumer already
    # running home-manager as a NixOS module has them, and chase importing a
    # second copy would fight the one they have. Its master branch, which
    # home-manager pairs with nixos-unstable.
    home-manager = {
      url = "github:nix-community/home-manager/master";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, home-manager, frisket, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      # THE PACKAGE IS THE RELEASE BINARY, not a build from source (Dan,
      # 2026-11-15: "if we've got a normal mise build for it then that's
      # good enough"): CI's build job builds it once, with the Go mise.toml
      # pins (scripts/build.sh), tests it and publishes it, and building it
      # again here only made a second binary that was not the one released.
      # So a release's tag is a commit of its own, a child of the released
      # trunk commit, that adds nix/release.json: the version, and for each
      # system the asset's URL and hash (scripts/release-json.sh writes it;
      # ci.yml's release job commits and tags it). A flake fetched as
      # github:danielbodart/chase/v<V> cannot see its tag, only its commit,
      # which is why the version is in the file.
      #
      # On trunk there is no such file and no package: pin a release tag.
      # Absent rather than an error, so `nix flake check` and the dev shell
      # still work on trunk; the module's package option defaults to this
      # flake's package lazily, so only a configuration that runs chase asks
      # for it.
      releaseFile = ./nix/release.json;
      release =
        if builtins.pathExists releaseFile
        then nixpkgs.lib.importJSON releaseFile
        else null;

      # THE BINARY. Everything the module runs rather than evaluates: every
      # hook flong is given and every unit systemd is. A STATIC BINARY
      # (scripts/build.sh: CGO_ENABLED=0), as frisket's is: cgo would bring
      # glibc's NSS, which resolves names by whatever the host's
      # nsswitch.conf says. Installed as bin/chase byte for byte the file
      # `binary` names: no stripping or patching, which a static Go binary
      # does not need on NixOS, and which would make it differ from the
      # release's SHA256SUMS.
      mkChase = pkgs: { version, binary }: pkgs.stdenvNoCC.mkDerivation {
        pname = "chase";
        inherit version;
        src = binary;
        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;
        installPhase = ''
          runHook preInstall
          install -Dm0755 $src $out/bin/chase
          runHook postInstall
        '';
        dontFixup = true;
        meta = {
          description = "Which sandbox a checkout gets, and which credential each app is given";
          homepage = "https://github.com/danielbodart/chase";
          license = nixpkgs.lib.licenses.mit;
          mainProgram = "chase";
          platforms = if release == null then [ ] else builtins.attrNames release.assets;
          sourceProvenance = [ nixpkgs.lib.sourceTypes.binaryNativeCode ];
        };
      };

      # The release's package for each system it has an asset for.
      # chase-generate is no package: it regenerates the apps' tables and
      # derives CI's version, run as `go run ./cmd/chase-generate`, and is
      # never on a host.
      releasePackages =
        nixpkgs.lib.mapAttrs
          (system: asset:
            let
              pkgs = nixpkgs.legacyPackages.${system};
              chase = mkChase pkgs {
                inherit (release) version;
                binary = pkgs.fetchurl { inherit (asset) url hash; };
              };
            in
            { inherit chase; default = chase; })
          release.assets;
    in
    {
      packages = if release == null then { } else releasePackages;

      # Curried on `self` so the module can reach the flake's own inputs --
      # flong's and frisket's modules -- without a consumer having to pass
      # them in or import them first. See ./module.nix.
      nixosModules.chase = import ./module.nix self;
      nixosModules.default = self.nixosModules.chase;

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};

          # The release tag go.mod requires of one of Dan's modules against
          # the tag flake.lock pins the input of the same name to, which it
          # records as the input's ref beside the commit. Both are a tag the
          # module's CI cut once its checks passed, so neither half takes a
          # commit CI has not passed, and a tag never moves. scripts/pin.sh
          # sets both.
          pin = name:
            let
              node = (builtins.fromJSON (builtins.readFile ./flake.lock)).nodes.${name};
              tag = node.original.ref or "no tag";
              required = builtins.head (builtins.match ".*\n[[:space:]]*github.com/danielbodart/${name} (v[^[:space:]]+).*" (builtins.readFile ./go.mod));
            in
            assert nixpkgs.lib.assertMsg (builtins.match ".*replace[[:space:]].*" (builtins.readFile ./go.mod) == null)
              "go.mod replaces a module, so what it builds is not what it requires";
            assert nixpkgs.lib.assertMsg (builtins.match "v[0-9]+\\.[0-9]+\\.[0-9]+" required != null)
              "go.mod requires ${name} ${required}, which is not a release tag: scripts/pin.sh ${name} vX.Y.Z";
            assert nixpkgs.lib.assertMsg (tag == required)
              "go.mod requires ${name} ${required}, but flake.lock pins ${tag}: scripts/pin.sh ${name} ${required}";
            pkgs.writeText "${name}-pin" node.locked.rev;

          # A system with ./examples/tiers.nix and CHASE (more of the chase
          # section), for what a check needs of its configuration.
          exampleConfig = chase:
            let lib = nixpkgs.lib; in
            (lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.default
                home-manager.nixosModules.home-manager
                ./examples/tiers.nix
                {
                  boot.isContainer = true;
                  system.stateVersion = "26.05";
                  users.users.alice = { isNormalUser = true; uid = 1000; group = "users"; };
                  home-manager.users.alice.home.stateVersion = "26.05";
                  chase = lib.recursiveUpdate {
                    user = "alice";
                    uid = 1000;
                    gid = 100;
                    apps = {
                      claude.package = pkgs.hello;
                      codex.package = pkgs.hello;
                      github.credentialFile = "/run/secrets/gh_token";
                    };
                  } chase;
                }
              ];
            }).config;

        in
        {
          # Without a package, on trunk, only what needs none: the pins. With
          # one, on a release tag and in CI's nix job
          # (scripts/nix-local-release.sh), the rest, every one of which
          # evaluates the module, whose hooks and units name the package, or
          # runs the binary: the assertions, the configuration it loads, the
          # docker tables through frisket, and the VM tests, so they run the
          # binary the release carries. gofmt, go vet, the tests and the
          # race detector are mise's (mise run check, mise run race), which
          # CI runs on the runner with the Go the release is built with.

          # ONE FRISKET. The module and the checks take frisket from
          # flake.lock, and the binary compiles frisket's public packages from
          # the version go.mod requires. Were they two commits, chase would
          # build documents and name projects with one frisket's code while
          # another serves them. Both name the same release tag.
          frisket-pin = pin "frisket";

          # ONE QUOIN, for the same reason: chase verifies and signs a
          # chase.json with one quoin's projpolicy and policysign, and the
          # signer, the courier and the VM tests' modules are another's
          # unless the two agree. The lock's quoin is frisket's too, by
          # follows; frisket's own binary is built from its go.mod's.
          quoin-pin = pin "quoin";
        } // nixpkgs.lib.optionalAttrs (self.packages ? ${system}) ({
          # The release's package: on a tag, fetched; in CI, this run's.
          inherit (self.packages.${system}) chase;

          # A refusal happens at evaluation, so it is checked by evaluating.
          # This is also the only thing that proves the module stands alone:
          # it is instantiated here with nothing of nix-config's around it, so
          # a coupling that crept back in fails the check rather than waiting
          # to fail on somebody's machine. Evaluation only -- no system is
          # built, which is what keeps it in seconds.
          assertions =
            let
              lib = nixpkgs.lib;
              configWith = extra:
                (lib.nixosSystem {
                  inherit system;
                  modules = [
                    self.nixosModules.default
                    home-manager.nixosModules.home-manager
                    # chase ships no tiers: the example's are the baseline.
                    ./examples/tiers.nix
                    {
                      boot.isContainer = true;
                      system.stateVersion = "26.05";
                      users.users.alice = {
                        isNormalUser = true;
                        uid = 1000;
                        group = "users";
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
                        apps = {
                          claude.package = nixpkgs.legacyPackages.${system}.hello;
                          codex.package = nixpkgs.legacyPackages.${system}.hello;
                          github.credentialFile = "/run/secrets/gh_token";
                          ssh.agentSocket = lib.mkDefault "/run/user/1000/gcr/ssh";
                        };
                      };
                    }
                    extra
                  ];
                }).config;
              chaseFailures = extra:
                let config = configWith extra; in
                lib.filter (m: lib.hasInfix "chase." m)
                  (map (a: lib.trim a.message)
                    (lib.filter (a: ! a.assertion) config.assertions));
              refused = what: extra: needle:
                let failures = chaseFailures extra; in
                lib.any (lib.hasInfix needle) failures
                || throw "assertions: ${what} was not refused; chase said: ${builtins.toJSON failures}";
            in
            assert chaseFailures { } == [ ]
              || throw "assertions: the baseline is refused: ${builtins.toJSON (chaseFailures { })}";
            # THE TIERS ARE THE CONSUMER'S, and what cannot work is refused:
            # a fallback that is not a tier, or is bare; a tier whose rules
            # are never asked; a rule that would hold for everything; a
            # sandbox with no network said; a bare tier given an app.
            assert refused "a fallback that is not a tier" { chase.fallback = lib.mkForce "nope"; } "chase.fallback is 'nope'";
            assert refused "a bare fallback" { chase.fallback = lib.mkForce "host"; } "which is bare";
            assert refused "a tier missing from the order" { chase.order = lib.mkForce [ "host" "strict" ]; } "not in chase.order";
            assert refused "a rule with no predicate" { chase.tiers.strict.match = [ { } ]; } "sets no predicate";
            assert refused "a sandbox with no egress" { chase.tiers.extra.apps.git.enable = true; } "sets no `egress`";
            assert refused "a bare tier with an app" { chase.tiers.host.apps.claude.enable = true; } "is bare";
            # TRUST IS A TIER'S TO SAY, and off unless it does: trusted's
            # sessions trust their checkout, strict's do not, and a bare
            # tier that says so has the wrapper trust it on the host,
            # without becoming a sandbox.
            assert
              (let
                config = configWith { chase.tiers.host.apps = { claude.trust = true; codex.trust = true; mise.trust = true; }; };
                c = config.chase.internal.config;
              in
              lib.all (a: a.assertion) config.assertions
              && c.session.tiers.trusted.claude.trust && c.session.tiers.trusted.codex.trust
              && ! c.session.tiers.strict.claude.trust && ! c.session.tiers.strict.codex.trust
              && c.selector.tiers.host.trust == { claude = true; codex = true; env = [ "MISE_TRUSTED_CONFIG_PATHS" ]; }
              && ! c.selector.tiers.trusted ? trust
              && ! c.session.tiers ? host)
              || throw "assertions: trust was not where the tiers say";
            # DEEPSEC is an agent of a tier's own, its models reached through
            # the tier's Claude Code or codex: refused without either, and on
            # a bare tier, which runs the host's, or with no package. Where
            # the tier has Claude Code, `deepsec init` is given it, and
            # deepsec runs the tier's Claude Code with its own sandboxes off;
            # on the host, `deepsec` runs deepsec-raw, and a machine with no
            # package has none.
            assert refused "deepsec with no agent to reach its models"
              { chase.apps.deepsec.package = pkgs.hello; chase.tiers.strict.apps = { deepsec.enable = true; claude.enable = lib.mkForce false; codex.enable = lib.mkForce false; }; }
              "neither claude nor codex is";
            assert refused "deepsec on a bare tier"
              { chase.apps.deepsec.package = pkgs.hello; chase.tiers.host.apps.deepsec.enable = true; }
              "chase.tiers.host.apps.deepsec is enabled, and the tier is bare";
            assert refused "deepsec with no package"
              { chase.tiers.strict.apps.deepsec.enable = true; }
              "chase.tiers.strict.apps.deepsec is enabled, and there is no deepsec to run";
            assert
              (let
                config = configWith { chase.apps.deepsec.package = pkgs.hello; chase.tiers.strict.apps.deepsec.enable = true; };
                codexOnly = configWith { chase.apps.deepsec.package = pkgs.hello; chase.tiers.strict.apps = { deepsec.enable = true; claude.enable = lib.mkForce false; }; };
                c = config.chase.internal.config;
                env = c.session.tiers.strict.environment;
              in
              lib.all (a: a.assertion) config.assertions
              && c.session.tiers.strict.deepsec == { agent = "claude"; }
              && codexOnly.chase.internal.config.session.tiers.strict.deepsec == { }
              && ! c.session.tiers.trusted ? deepsec
              && env.DEEPSEC_INSIDE_SANDBOX == "1"
              && lib.hasSuffix "/bin/claude" env.CLAUDE_CODE_EXECUTABLE
              && ! codexOnly.chase.internal.config.session.tiers.strict.environment ? CLAUDE_CODE_EXECUTABLE
              && ! c.session.tiers.trusted.environment ? DEEPSEC_INSIDE_SANDBOX
              && lib.hasSuffix "-deepsec-raw/bin/deepsec" (lib.head c.wrappers.deepsec.hostCommand)
              && ! (configWith { }).chase.internal.config.wrappers ? deepsec)
              || throw "assertions: deepsec is not where the tiers say";
            # Codex's homes are chase's state, and the codex commands move
            # them from where an earlier chase kept them, with sqlite3 to
            # repoint their thread indexes.
            assert
              (let c = (configWith { }).chase.internal.config.codex; in
              c.stateDir == "/home/alice/.local/state/chase/codex"
              && c.placeholder == "/home/alice/.local/state/chase/codex/auth-placeholder.json"
              && c.formerStateDir == "/home/alice/.local/state/agents/codex"
              && nixpkgs.lib.hasSuffix "/bin/sqlite3" c.sqlite)
              || throw "assertions: codex's state is not chase's";
            # A bare tier is no container, launcher or policy; every other is.
            assert
              (let config = configWith { }; in
              ! config.containers ? chase-host && ! config.flong ? chase-host
              && ! config.services.frisket.policies ? host && ! config.chase.internal.policies ? host
              && config.containers ? chase-strict && config.flong ? chase-trusted
              && config.services.frisket.policies ? strict && config.chase.internal.policies ? strict
              # A tier taking no grant is served chase's version 2 document as it
              # is; one that takes grants, the one exec writes for each session.
              && config.services.frisket.flong.chase-strict.policyFile == "/etc/chase/policies/strict.json"
              && config.services.frisket.flong.chase-trusted.policyFile == "/run/user/1000/chase/{machine}/policy.json"
              && lib.elem "/etc/chase/policies" config.services.frisket.policyRoots
              && config.chase.internal.config.grant.policies == "/etc/chase/policies")
              || throw "assertions: a bare tier was given a sandbox, or a sandbox was not";
            # THE LOCAL NETWORK is closed to a direct tier unless it says
            # otherwise: its private ranges steered to frisket, in the
            # service set, and in its record launcher's `all`, which steers
            # them anyway; `direct` only where egress is, never a frisket
            # tier's nor a bare one's.
            assert refused "lan direct in a frisket tier" { chase.tiers.strict.lan = "direct"; } "chase.tiers.strict.lan is `direct`, but the tier's egress is not direct";
            assert refused "lan direct in a bare tier" { chase.tiers.host.lan = "direct"; } "chase.tiers.host.lan is `direct`, but the tier is bare";
            assert
              (let
                f = (configWith { chase.tiers.trusted.record.enable = true; }).services.frisket.flong;
                open = (configWith { chase.tiers.trusted.lan = "direct"; }).services.frisket.flong;
              in
              f.chase-trusted.steering == { lan = "frisket"; }
              && f.chase-trusted-record.steering == f.chase-trusted.steering
              && open.chase-trusted.steering == { lan = "direct"; }
              && ! f.chase-strict.steering ? lan)
              || throw "assertions: a direct tier's steering does not say its lan";
            # GIT SIGNING follows authenticated: trusted's sessions sign
            # through frisket's agent for the tier, strict's have none. A
            # session is given it by exec; a shell in the container takes it
            # only as a default, so an agent an sshd there forwarded stays.
            assert refused "signing with no agent"
              { chase.apps.ssh.agentSocket = null; }
              "chase.tiers.trusted.apps.git.sign is on, and chase.apps.ssh.agentSocket names no agent";
            assert
              (let
                config = configWith { };
                off = configWith { chase.tiers.trusted.apps.git.sign = false; };
                p = config.services.frisket.policies;
                c = config.containers;
                dir = "/run/frisket-sign/trusted";
                session = config.chase.internal.config.session.tiers;
                defaults = c: lib.hasInfix "SSH_AUTH_SOCK" c.config.environment.shellInit;
              in
              p.trusted.gitSigning && ! p.strict.gitSigning
              && config.services.frisket.gitSigning.agent == "/run/user/1000/gcr/ssh"
              && c.chase-trusted.bindMounts.${dir} == { hostPath = dir; isReadOnly = true; mountPoint = dir; }
              && lib.hasInfix ''
                if [ -z "$SSH_AUTH_SOCK" ]; then
                  export SSH_AUTH_SOCK=${dir}/agent
                fi
              '' c.chase-trusted.config.environment.shellInit
              && ! c.chase-trusted.config.environment.variables ? SSH_AUTH_SOCK
              && session.trusted.env.SSH_AUTH_SOCK == "${dir}/agent"
              && ! session.trusted.environment ? SSH_AUTH_SOCK
              && lib.any (p: p.pname or "" == "openssh") c.chase-trusted.config.environment.systemPackages
              && ! lib.any (lib.hasPrefix "/run/frisket-sign") (lib.attrNames c.chase-strict.bindMounts)
              && ! defaults c.chase-strict && ! session.strict ? env
              && ! off.services.frisket.policies.trusted.gitSigning
              && off.services.frisket.gitSigning.agent == null
              && ! off.containers.chase-trusted.bindMounts ? ${dir}
              && ! defaults off.containers.chase-trusted
              && ! off.chase.internal.config.session.tiers.trusted ? env)
              || throw "assertions: git signing is not where the tiers say";
            # A chase.json's signer is the caller's SSH_AUTH_SOCK, never the
            # agent frisket logs in with, unless the host names one.
            assert
              (let
                agent = c: (configWith c).chase.internal.config.grant.signerAgent;
              in
              agent { chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } == ""
              && agent { chase.signer.agentSocket = "/run/quoin-signer/agent"; } == "/run/quoin-signer/agent")
              || throw "assertions: a chase.json's signer is not the caller's agent by default";
            # RECORDING (record.nix) is a tier's own second launcher: on its
            # container, with its guard, binds and filter, but every
            # connection steered to frisket and chase's record hooks in
            # place of approve and exec; the selector knows it, and only a
            # tier whose seccompPolicy and document chase writes records.
            assert refused "recording a tier that takes no grant" { chase.tiers.strict.record.enable = true; } "strict takes no grant";
            assert refused "recording a bare tier" { chase.tiers.host.record.enable = true; } "host is bare";
            assert
              (let
                config = configWith { chase.tiers.trusted.record.enable = true; };
                l = config.flong.chase-trusted-record;
                t = config.flong.chase-trusted;
                f = config.services.frisket.flong;
                c = config.chase.internal.config;
              in
              lib.all (a: a.assertion) config.assertions
              && l.container == "chase-trusted" && l.network == null && t.network != null
              && l.guard == t.guard && l.binds == t.binds && l.workspace == t.workspace && l.seccomp == t.seccomp
              && lib.elem [ "internal" "hook" "record-approve" "trusted" ] (map (h: lib.drop 1 h) l.approve)
              && lib.elem [ "internal" "hook" "seccomp" "trusted" ] (map (h: lib.drop 1 h) l.seccompPolicy)
              && lib.drop 1 l.exec == [ "internal" "hook" "record-exec" "trusted" ]
              && f.chase-trusted-record.set == "all" && f.chase-trusted.set == "service"
              && f.chase-trusted-record.policyFile == f.chase-trusted.policyFile
              && lib.hasSuffix "/bin/chase-trusted-record" c.selector.tiers.trusted.recordLauncher
              && ! c.selector.tiers.strict ? recordLauncher
              && c.grant.recordDir == "/var/lib/frisket/records"
              && lib.hasSuffix "/bin/flong-seccomp" c.record.seccomp
              && lib.hasSuffix "/bin/journalctl" c.record.journalctl
              && lib.hasPrefix "/nix/store/" c.record.names.trusted
              && ! config.flong ? chase-strict-record)
              || throw "assertions: trusted's record launcher is not the tier's own, steered whole";
            # A tier's syscalls map is flong's, its record launcher's too, and
            # what it logs reaches a recording, which proposes none of it.
            assert
              (let
                config = configWith {
                  chase.tiers.trusted = { record.enable = true; seccomp.syscalls = { io_uring_setup = "allow"; userfaultfd = "log"; }; };
                };
              in
              lib.all (a: a.assertion) config.assertions
              && config.flong.chase-trusted.seccomp.syscalls == { io_uring_setup = "allow"; userfaultfd = "log"; }
              && config.flong.chase-trusted-record.seccomp.syscalls == config.flong.chase-trusted.seccomp.syscalls
              && lib.hasPrefix "/nix/store/" config.chase.internal.config.record.logged.trusted)
              || throw "assertions: a tier's syscalls map did not reach flong";
            # A TIER IS A LAYER: its frisket and flong sections are merged
            # over what its other options and its apps make, as RFC 7396
            # says -- an object key by key, null deleting, a list replacing
            # -- and may set what only the host may, a route's ceiling; its
            # signer and sudo sections are kept beside, as a chase.json
            # holds them. A bare tier takes none of the sandbox's.
            assert
              (let
                config = configWith {
                  chase.tiers.trusted = {
                    record.enable = true;
                    frisket = {
                      allow = { "**" = null; "pypi.org" = true; };
                      routes.github = { ceiling.guarded = "refuse"; operations."category:pulls" = "allow"; };
                      routes.git.writes = null;
                    };
                    flong = { seccomp.syscalls.ptrace = "deny"; limits.MemoryMax = "8G"; };
                    signer.ssh.hosts.gateway = "allow";
                  };
                };
                p = config.chase.internal.policies.trusted;
                f = config.flong.chase-trusted;
                base = configWith { };
              in
              lib.all (a: a.assertion) config.assertions
              && ! p.allow ? "**" && p.allow."pypi.org" && p.allow."github.com"
              && p.routes.github.ceiling == { guarded = "refuse"; }
              && p.routes.github.operations == { "category:pulls" = "allow"; }
              && p.routes.github.paths == base.chase.internal.policies.trusted.routes.github.paths
              && ! p.routes.git ? writes && p.routes.git.guarded == base.chase.internal.policies.trusted.routes.git.guarded
              && f.seccomp.debug && f.seccomp.syscalls == { ptrace = "deny"; }
              && f.limits.MemoryMax == "8G"
              && config.flong.chase-trusted-record.seccomp == f.seccomp
              && f.network == base.flong.chase-trusted.network
              && config.environment.etc."chase/layers".enable
              && ! base.environment.etc ? "chase/layers"
              && base.chase.internal.policies.trusted.allow."**")
              || throw "assertions: a tier's sections were not merged over what it makes";
            assert refused "a bare tier's frisket section" { chase.tiers.host.frisket.allow."pypi.org" = true; } "host is bare";
            # mergePatch is RFC 7396's: its appendix's cases.
            assert
              (let mp = import ./lib/merge-patch.nix { inherit lib; }; in
              mp { a = "b"; } { a = "c"; } == { a = "c"; }
              && mp { a = "b"; } { b = "c"; } == { a = "b"; b = "c"; }
              && mp { a = "b"; } { a = null; } == { }
              && mp { a = "b"; b = "c"; } { a = null; } == { b = "c"; }
              && mp { a = [ "b" ]; } { a = "c"; } == { a = "c"; }
              && mp { a = "c"; } { a = [ "b" ]; } == { a = [ "b" ]; }
              && mp { a.b = "c"; } { a = { b = "d"; c = null; }; } == { a.b = "d"; }
              && mp { a = [ { b = "c"; } ]; } { a = [ 1 ]; } == { a = [ 1 ]; }
              && mp [ "a" "b" ] [ "c" "d" ] == [ "c" "d" ]
              && mp { a = "b"; } [ "c" ] == [ "c" ]
              && mp { a = "foo"; } null == null
              && mp { a = "foo"; } "bar" == "bar"
              && mp { e = null; } { a = 1; } == { e = null; a = 1; }
              && mp [ 1 2 ] { a = "b"; c = null; } == { a = "b"; }
              && mp { } { a.bb.ccc = null; } == { a.bb = { }; })
              || throw "assertions: mergePatch is not RFC 7396's";
            # The old selector options say where their replacement is.
            assert refused "a removed selector option" { chase.trustedOrgs = [ "alice" ]; } "chase.tiers.<name>.match";
            # DECLARED BUT UNBOUND REFUSES (PLAN.md, decision 4). trusted's
            # github is authenticated, so a null credential file is a route
            # frisket would serve with no credential at all.
            assert refused "an unbound github credential"
              { chase.apps.github.credentialFile = lib.mkForce null; }
              "chase.tiers.trusted.apps.github is authenticated, but has no credentialFile";
            # ... and is fine when no tier is authenticated for github or git.
            assert chaseFailures {
              chase.apps.github.credentialFile = lib.mkForce null;
              chase.tiers.trusted.apps = { github.authenticated = lib.mkForce false; git.authenticated = lib.mkForce false; };
            } == [ ]
              || throw "assertions: an unauthenticated github still demanded a credential";
            # git's credential is github's unless it has its own: one that
            # pushes without it is refused just the same ...
            assert refused "an unbound credential for git alone"
              { chase.apps.github.credentialFile = lib.mkForce null; chase.tiers.trusted.apps.github.authenticated = lib.mkForce false; }
              "chase.tiers.trusted.apps.git is authenticated, but has no credentialFile";
            # ... and a tier's own is its own: strict, given one, holds it,
            # and trusted still holds the machine's.
            assert
              (let p = (configWith {
                chase.tiers.strict.apps.github = { authenticated = true; credentialFile = "/run/secrets/strict_gh"; };
              }).chase.internal.policies; in
              p.strict.routes.github.credentialFile == "/run/secrets/strict_gh"
              && p.trusted.routes.github.credentialFile == "/run/secrets/gh_token")
              || throw "assertions: a tier's own credential was not its own";
            # A PUSH IS A WRITE (decision 18), git-receive-pack answered as
            # git's writes say: asked about in trusted by default, allowed
            # where git says so whatever gh's writes are, and refused in
            # strict, where nothing a project says lifts it (its ceiling).
            # gh's GraphQL is by operation: a query is a read, a mutation of
            # its class, answered as github's writes or guarded say, and what
            # frisket cannot classify as github's unmatched does.
            assert
              (let
                policies = extra: (configWith extra).chase.internal.policies;
                byDefault = policies { };
                gitAllows = policies { chase.tiers.trusted.apps.git.writes = "allow"; };
                ghAllows = policies { chase.tiers.trusted.apps.github = { writes = "allow"; unmatched = "allow"; }; };
                graphql = p: p.trusted.routes.github.graphql."/graphql";
                class = p: field: (graphql p).mutations.${field}.operation.class;
                refuseAll = { writes = "refuse"; guarded = "refuse"; unmatched = "refuse"; };
              in
              byDefault.trusted.routes.git.writes == "ask" && byDefault.trusted.routes.git.git == { repos."*" = true; }
              && gitAllows.trusted.routes.git.writes == "allow" && gitAllows.trusted.routes.github.writes == "ask"
              && byDefault.strict.routes.git.writes == "refuse" && byDefault.strict.routes.git.ceiling == refuseAll
              && ! byDefault.strict.routes.git ? credentialFile && ! byDefault.trusted.routes.github ? ceiling
              && (graphql byDefault).query.operation.class == "read"
              && class byDefault "closePullRequest" == "write" && class byDefault "deleteIssue" == "guarded"
              && ghAllows.trusted.routes.github.writes == "allow" && ghAllows.trusted.routes.github.guarded == "refuse"
              && byDefault.trusted.routes.github.unmatched == "ask" && ghAllows.trusted.routes.github.unmatched == "allow"
              && ! lib.any (lib.hasSuffix " /graphql") (lib.attrNames byDefault.trusted.routes.github.paths)
              || throw "assertions: git's push or gh's GraphQL was not answered as their writes say");
            # ALWAYS (decision 18): frisket offers it on the routes a project
            # answers that have a credential, and on every SSH machine, in a
            # tier that takes grants and asks someone; never on an anonymous
            # app's route, nor in a tier that refuses everything -- strict,
            # even given grants -- nor where the tier says no.
            assert
              (let
                key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHp6lanvRi86XJnpME3lUbtyAWnykpE7SwLQXBzaXa/F";
                config = extra: configWith {
                  imports = [ extra ];
                  chase.tiers.strict.grants = true;
                  chase.tiers.trusted.apps = {
                    cloudflare.enable = true;
                    huggingface = { enable = true; authenticated = true; };
                    gcloud.enable = true;
                    ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ key ]; }; };
                  };
                  chase.tiers.strict.apps.ssh.enable = true;
                  chase.apps.huggingface.credentialFile = "/run/secrets/hf_token";
                };
                on = config { };
                anonymous = (config { chase.tiers.trusted.apps.git.authenticated = lib.mkForce false; chase.tiers.trusted.apps.git.sign = false; }).chase.internal.policies;
                off = config { chase.tiers.trusted.always = false; };
                p = on.chase.internal.policies;
                g = on.chase.internal.config.grant;
                marked = route: route.always or false;
                unmarked = c: ! lib.any (r: r ? always) (lib.attrValues c.chase.internal.policies.trusted.routes)
                  && ! c.chase.internal.config.grant.gcloud.tiers.trusted ? always
                  && ! c.chase.internal.config.grant.ssh.tiers.trusted ? always
                  && ! c.chase.internal.config.grant.apps.cloudflare.routes.trusted.cloudflare ? always;
              in
              lib.all (a: a.assertion) on.assertions
              && on.chase.tiers.trusted.always && ! on.chase.tiers.strict.always
              && lib.all marked [ p.trusted.routes.git p.trusted.routes.github p.trusted.routes.huggingface g.apps.cloudflare.routes.trusted.cloudflare ]
              && g.gcloud.tiers.trusted.always && g.ssh.tiers.trusted.always
              && ! lib.any marked (lib.attrValues p.strict.routes)
              && ! g.ssh.tiers.strict ? always && ! g.apps.cloudflare.routes.strict.cloudflare ? always
              && ! marked anonymous.trusted.routes.git && marked anonymous.trusted.routes.github
              && unmarked off)
              || throw "assertions: Always was not marked where the tier and the app say";
            assert refused "always in a tier that takes no grant"
              { chase.tiers.strict.always = true; } "chase.tiers.strict.always is set, and the tier takes no grant";
            # FRISKET'S ALWAYS OVER QUOIN'S SIGNER AND COURIER, only when
            # chase.signer.always asks for it: then frisket is given quoin's
            # paths and chase.json, and quoin trusts frisket.service to sign
            # and to write. Off, frisket's Always stays off and quoin is told
            # nothing, though its modules are on; asked for without them, or
            # with them for another user or another file, it is refused.
            assert
              (let
                quoin = extra: configWith {
                  imports = [ self.inputs.quoin.nixosModules.signer self.inputs.quoin.nixosModules.policy extra ];
                  services.quoin.signer = { enable = true; forUser = "alice"; };
                  services.quoin.policy.courier = { enable = true; forUser = "alice"; };
                };
                on = quoin { chase.signer.always = true; };
                off = quoin { };
                plain = configWith { };
              in
              lib.all (a: a.assertion) on.assertions
              && on.services.frisket.always == {
                enable = true;
                signer = "/run/quoin-signer/agent";
                courier = "/run/quoin-courier/sock";
                allowedSigners = "/etc/quoin/allowed_signers";
                fileName = "chase.json";
              }
              && on.services.quoin.signer.policySigners == [ "frisket.service" ]
              && on.services.quoin.policy.courier.peers == { "frisket.service" = "alice"; "quoin-signer.service" = "quoin-signer"; }
              && on.services.quoin.policy.fileName == "chase.json"
              && on.chase.signer.allowedSigners == "/etc/quoin/allowed_signers"
              && lib.all (a: a.assertion) off.assertions
              && ! off.services.frisket.always.enable
              && off.services.quoin.signer.policySigners == [ ]
              && ! off.services.quoin.policy.courier.peers ? "frisket.service"
              && ! plain.services.frisket.always.enable)
              || throw "assertions: chase.signer.always did not wire frisket's Always to quoin as it should";
            assert refused "Always with no quoin"
              { chase.signer.always = true; } "chase.signer.always needs quoin's nixosModules.signer and nixosModules.policy imported";
            assert refused "Always with quoin's signer off"
              { imports = [ self.inputs.quoin.nixosModules.signer self.inputs.quoin.nixosModules.policy ]; chase.signer.always = true; services.quoin.policy.courier.enable = true; services.quoin.policy.courier.forUser = "alice"; }
              "chase.signer.always needs services.quoin.signer enabled for chase.user (alice)";
            assert refused "Always with quoin's courier for another user"
              { imports = [ self.inputs.quoin.nixosModules.signer self.inputs.quoin.nixosModules.policy ]; chase.signer.always = true; services.quoin.signer = { enable = true; forUser = "alice"; }; services.quoin.policy.courier.enable = true; services.quoin.policy.courier.forUser = "root"; }
              "chase.signer.always needs services.quoin.policy.courier enabled for chase.user (alice)";
            assert refused "Always over another policy file"
              { imports = [ self.inputs.quoin.nixosModules.signer self.inputs.quoin.nixosModules.policy ]; chase.signer.always = true; services.quoin.signer = { enable = true; forUser = "alice"; }; services.quoin.policy = { fileName = "other.json"; courier = { enable = true; forUser = "alice"; }; }; }
              "chase.signer.always needs services.quoin.policy.fileName to be chase.json";
            # Cloudflare needs no token of the tier's own -- a project brings
            # one -- and unless it is authenticated the tier has no
            # Cloudflare route, whatever the machine binds.
            assert
              (let config = configWith {
                chase.tiers.trusted.apps.cloudflare.enable = true;
                chase.apps.cloudflare.credentialFile = "/run/secrets/cloudflare-token";
              }; in
              lib.all (a: a.assertion) config.assertions
              && ! (config.chase.internal.policies.trusted.routes ? cloudflare))
              || throw "assertions: cloudflare without a token of the tier's own did not hold together";
            # Authenticated, it holds together: no assertion fails, chase's or
            # frisket's, and frisket's configuration -- every generated
            # operation, through frisket's own option types -- is written.
            # Forcing the unit's restart triggers forces the files it reads,
            # its config and its policies.
            assert
              (let
                config = configWith {
                  chase.tiers.trusted.apps.cloudflare = { enable = true; authenticated = true; };
                  chase.apps.cloudflare.credentialFile = "/run/secrets/cloudflare-token";
                };
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
              in
              failed == [ ] && lib.hasInfix ''"-config" "/etc/frisket/config.json"'' config.systemd.services.frisket.serviceConfig.ExecStart
                && lib.all (t: lib.hasPrefix "/nix/store/" (toString t)) config.systemd.services.frisket.restartTriggers
                || throw "assertions: a bound cloudflare did not hold together: ${builtins.toJSON failed}");
            # Hugging Face as github is: a tier authenticated with a
            # credential it was not given is refused ...
            assert refused "an unbound huggingface credential"
              { chase.tiers.trusted.apps.huggingface = { enable = true; authenticated = true; }; }
              "chase.tiers.trusted.apps.huggingface is authenticated, but has no credentialFile";
            # ... and one that is not needs none, holds none, and refuses
            # the token Xet would write with.
            assert
              (let
                config = configWith { chase.tiers.strict.apps.huggingface.enable = true; };
                route = config.chase.internal.policies.strict.routes.huggingface;
              in
              lib.all (a: a.assertion) config.assertions
              && ! route ? credentialFile
              && lib.any (lib.hasSuffix " /api/models/*/*/xet-write-token/*") (lib.attrNames route.paths)
              && route.writes == "refuse" && route.guarded == "refuse" && route.unmatched == "refuse"
              && route.ceiling == { writes = "refuse"; guarded = "refuse"; unmatched = "refuse"; })
              || throw "assertions: an unauthenticated huggingface did not hold together";
            # Its downloads are kept as the tier's caches are unless it says:
            # trusted's for the tier, in a store of its own, and strict's in
            # the session, named so XDG_CACHE_HOME never moves them; `host`
            # binds the host's.
            assert
              (let
                config = configWith {
                  chase.tiers.trusted.apps.huggingface.enable = true;
                  chase.tiers.strict.apps.huggingface.enable = true;
                };
                hostScope = configWith { chase.tiers.trusted.apps.huggingface = { enable = true; scope = "host"; }; };
                session = config.chase.internal.config.session.tiers;
              in
              session.trusted.stores.huggingface.scope == "tier"
              && ! session.strict.stores ? huggingface
              && config.containers.chase-strict.config.environment.variables.HF_HUB_CACHE == "/home/alice/.cache/huggingface/hub"
              && ! config.containers.chase-trusted.config.environment.variables ? HF_HUB_CACHE
              && hostScope.containers.chase-trusted.bindMounts ? "/home/alice/.cache/huggingface/hub"
              && ! hostScope.chase.internal.config.session.tiers.trusted.stores ? huggingface)
              || throw "assertions: huggingface's downloads were not kept where its scope says";
            # Linear as github is: a tier authenticated with a credential it
            # was not given is refused ...
            assert refused "an unbound linear credential"
              { chase.tiers.trusted.apps.linear = { enable = true; authenticated = true; }; }
              "chase.tiers.trusted.apps.linear is authenticated, but has no credentialFile";
            # ... one bound puts its key bare in Authorization, and the
            # session holds the placeholder; GraphQL is all its route has,
            # a query read, issueDelete guarded and issueCreate a write. One
            # not authenticated holds no key.
            assert
              (let
                bound = configWith {
                  chase.tiers.trusted.apps.linear = { enable = true; authenticated = true; };
                  chase.apps.linear.credentialFile = "/run/secrets/linear";
                };
                anonymous = configWith { chase.tiers.strict.apps.linear.enable = true; };
                route = bound.chase.internal.policies.trusted.routes.linear;
                gql = route.graphql."/graphql";
              in
              lib.all (a: a.assertion) bound.assertions
              && route.host == "api.linear.app" && route.bare
              && route.credentialFile == "/run/secrets/linear"
              && ! route ? paths
              && gql.query.operation.class == "read"
              && gql.mutations.issueDelete.operation.class == "guarded"
              && gql.mutations.issueCreate.operation.class == "write"
              && gql.mutations.issueCreate.operation.category == "issue"
              && gql.mutations.webhookCreate.operation.class == "guarded"
              && bound.containers.chase-trusted.config.environment.variables.LINEAR_API_KEY == bound.chase.placeholder
              && bound.containers.chase-trusted.config.environment.variables.LINEAR_IGNORE_ENV_FILE == "1"
              && ! anonymous.chase.internal.policies.strict.routes.linear ? credentialFile
              && ! anonymous.containers.chase-strict.config.environment.variables ? LINEAR_API_KEY)
              || throw "assertions: linear's route did not hold together";
            # mise's installs follow the tier's caches as Hugging Face's do:
            # trusted's for the tier, in a store, with its shims on PATH;
            # strict's overlaid from the host. Its state is the host's,
            # overlaid, in every scope; `host` binds the installs.
            assert
              (let
                config = configWith {
                  chase.tiers.trusted.apps.mise.enable = true;
                  chase.tiers.strict.apps.mise.enable = true;
                };
                hostScope = configWith { chase.tiers.trusted.apps.mise = { enable = true; scope = "host"; }; };
                session = config.chase.internal.config.session.tiers;
                trusted = config.containers.chase-trusted.config.environment;
              in
              lib.all (a: a.assertion) config.assertions
              && session.trusted.stores.mise.env.MISE_DATA_DIR == "data"
              && lib.hasInfix "/home/alice/.cache/chase/mise/trusted/all/data/shims" trusted.extraInit
              && ! trusted.variables ? MISE_DATA_DIR
              && trusted.variables.MISE_STATE_DIR == "/home/alice/.local/state/mise"
              && config.flong.chase-trusted.overlays ? "/home/alice/.local/state/mise"
              && ! config.flong.chase-trusted.overlays ? "/home/alice/.local/share/mise"
              && config.flong.chase-strict.overlays ? "/home/alice/.local/share/mise"
              && config.containers.chase-strict.config.environment.variables.MISE_DATA_DIR == "/home/alice/.local/share/mise"
              && hostScope.containers.chase-trusted.bindMounts ? "/home/alice/.local/share/mise"
              && ! hostScope.containers.chase-trusted.bindMounts ? "/home/alice/.local/state/mise")
              || throw "assertions: mise was not kept where its scope says";
            # A CHECKOUT'S DEVSHELL (PLAN.md, decision 21): what exec
            # realises it with; the setuid wrappers first on every sandbox's
            # PATH, mise's shims next where it has mise, a devShell's behind
            # both; no nix where no tier enables it; a grant's to turn on in
            # every tier, which must take grants; offline where egress is
            # not direct and unfiltered; and none in a bare tier.
            assert refused "nix in a tier whose egress is not direct, which takes no grants"
              { chase.tiers.strict.apps.nix.enable = true; } "chase.tiers.strict.apps.nix is enabled, but the tier takes no grants";
            assert refused "nix in a tier of one's own code, which takes no grants"
              { chase.tiers.trusted.grants = lib.mkForce false; } "chase.tiers.trusted.apps.nix is enabled, but the tier takes no grants";
            assert
              (let
                strict = configWith { chase.tiers.strict = { apps.nix.enable = true; grants = true; }; };
                filtered = configWith { chase.tiers.trusted.allow = lib.mkForce [ "github.com" ]; };
              in
              lib.all (a: a.assertion) strict.assertions
              && strict.chase.internal.config.session.tiers.strict.nix.offline
              && ! strict.chase.internal.config.session.tiers.trusted.nix ? offline
              && lib.all (a: a.assertion) filtered.assertions
              && filtered.chase.internal.config.session.tiers.trusted.nix.offline)
              || throw "assertions: nix where egress is not direct and unfiltered, in a tier that takes grants, is not offline";
            assert refused "nix in a bare tier"
              { chase.tiers.host.apps.nix.enable = true; } "chase.tiers.host.apps.nix is enabled, but the tier is bare";
            assert
              (let
                config = configWith { chase.tiers.trusted.apps.mise.enable = true; };
                c = config.chase.internal.config;
                none = (configWith { chase.tiers.trusted.apps.nix.enable = lib.mkForce false; }).chase.internal.config.session.tiers;
              in
              lib.all (a: a.assertion) config.assertions
              && c.session.tiers.trusted.nix == {
                inherit (c.selector) git emptySha1 emptySha256;
                timeout = 1200;
                nix = lib.getExe config.nix.package;
                nixpkgs = "${pkgs.path}";
                inherit system;
                bwrap = lib.getExe pkgs.bubblewrap;
                caBundle = "${config.security.pki.caBundle}";
              }
              && ! c.session.tiers.strict ? nix
              && c.session.tiers.strict.pathFront == [ "/run/wrappers/bin" ]
              && c.session.tiers.trusted.pathFront == [ "/run/wrappers/bin" "/home/alice/.cache/chase/mise/trusted/all/data/shims" ]
              && lib.all (t: ! t ? nix) (lib.attrValues none))
              || throw "assertions: a checkout's devShell did not hold together";
            # Claude Code's managed settings are each sandbox container's,
            # never the host's: the container the only boundary, a key a
            # tier sets kept beside the others, and none at all when forced
            # empty.
            assert
              (let
                managed = config: name:
                  builtins.fromJSON (builtins.readFile
                    config.containers."chase-${name}".config.environment.etc."claude-code/managed-settings.json".source);
                config = configWith { chase.tiers.strict.apps.claude.managedSettings.permissions.defaultMode = "plan"; };
                none = configWith { chase.tiers.trusted.apps.claude.managedSettings = lib.mkForce { }; };
              in
              managed config "trusted" == { allowManagedPermissionRulesOnly = true; permissions.defaultMode = "auto"; }
              && managed config "strict" == { allowManagedPermissionRulesOnly = true; permissions.defaultMode = "plan"; }
              && ! config.environment.etc ? "claude-code/managed-settings.json"
              && ! none.containers.chase-trusted.config.environment.etc ? "claude-code/managed-settings.json")
              || throw "assertions: Claude Code's managed settings were not each container's";
            # home-manager's ~/.claude/skills, each entry from its store
            # source and read-only, less those kept on the host: never the
            # folder itself, which holds what Claude Code keeps there.
            assert
              (let
                skill = pkgs.writeTextDir "SKILL.md" "---\nname: s\ndescription: d\n---\n";
                config = configWith {
                  home-manager.users.alice.home.file = {
                    ".claude/skills/shared".source = skill;
                    ".claude/skills/kvm".source = skill;
                    ".claude/skills/note/SKILL.md".text = "x";
                    ".claude/elsewhere".source = skill;
                  };
                  chase.apps.claude.hostOnlySkills = [ "kvm" ];
                };
                binds = config.containers.chase-strict.bindMounts;
                skills = builtins.filter (lib.hasPrefix "/home/alice/.claude/skills") (builtins.attrNames binds);
              in
              skills == [ "/home/alice/.claude/skills/note/SKILL.md" "/home/alice/.claude/skills/shared" ]
              && binds."/home/alice/.claude/skills/shared".hostPath == "${skill}"
              && binds."/home/alice/.claude/skills/shared".isReadOnly
              && config.containers.chase-trusted.bindMounts ? "/home/alice/.claude/skills/shared")
              || throw "assertions: home-manager's Claude Code skills were not each container's, less the host's own";
            # Google Cloud is only ever a project's (PLAN.md, decision 9): a
            # tier that takes no grant cannot enable it, an API it names
            # must exist, and a tier that has it gets gcloud and nothing in
            # its own document.
            assert refused "gcloud in a tier that takes no grant"
              { chase.tiers.strict.apps.gcloud.enable = true; } "takes no grant";
            assert refused "an unknown Google API"
              { chase.tiers.trusted.apps.gcloud = { enable = true; apis = [ "bigquery" "nope" ]; }; } "names no Google API: nope";
            assert
              (let
                config = configWith { chase.tiers.trusted.apps.gcloud = { enable = true; apis = [ "bigquery" ]; }; };
                env = config.containers.chase-trusted.config.environment;
                policy = config.chase.internal.policies.trusted;
              in
              lib.all (a: a.assertion) config.assertions
              && lib.any (p: lib.getName p == lib.getName pkgs.google-cloud-sdk) env.systemPackages
              && env.variables.CLOUDSDK_CONFIG == "/run/user/1000/gcloud"
              && env.variables.CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE == "/etc/frisket/ca-bundle.crt"
              && env.variables.GRPC_DEFAULT_SSL_ROOTS_FILE_PATH == "/etc/frisket/ca-bundle.crt"
              && ! lib.any (lib.hasPrefix "gcloud") (lib.attrNames policy.routes)
              && ! policy.allow ? "**.googleapis.com"
              && ! config.containers.chase-strict.config.environment.variables ? CLOUDSDK_CONFIG)
              || throw "assertions: gcloud in trusted did not hold together";
            # Docker is only ever a project's, and only where a session has
            # the network a container on the host's daemon has anyway.
            assert refused "Docker in a tier with no network but frisket"
              { chase.tiers.strict = { grants = true; apps.docker.enable = true; }; } "chase.tiers.strict.apps.docker is enabled, but the tier's egress is not direct";
            assert refused "Docker in a tier that takes no grant"
              { chase.tiers.open = { egress = "direct"; apps.docker.enable = true; }; } "chase.tiers.open.apps.docker is enabled, but the tier takes no grant";
            # trusted publishes what a session listens on ("auto"), which
            # Docker's relay is not refused over: it listens on nothing a
            # session's pasta would see. The tier gets the CLI and the CA it
            # verifies frisket by, and nothing in its own document: the
            # route is made per launch, for a project.
            assert
              (let
                config = configWith { chase.tiers.trusted.apps.docker.enable = true; };
                env = config.containers.chase-trusted.config.environment;
                policy = config.chase.internal.policies.trusted;
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
              in
              failed == [ ]
              && config.chase.tiers.trusted.forwardPorts == "auto"
              && lib.any (p: lib.getName p == "docker") env.systemPackages
              && env.etc."chase/docker/ca.pem".source == "/etc/frisket/ca.crt"
              && ! policy.routes ? docker
              && ! policy.allow ? "docker.frisket.internal"
              && ! lib.any (p: lib.getName p == "docker") config.containers.chase-strict.config.environment.systemPackages
              && ! config.containers.chase-strict.config.environment.etc ? "chase/docker/ca.pem")
              || throw "assertions: Docker in trusted did not hold together";
            # SSH is only ever a project's, through frisket, which holds the
            # one credential the machine names: an agent's socket or a key
            # file, by a path the daemon reaches, never the store's.
            assert refused "SSH in a tier that takes no grant"
              { chase.tiers.strict.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.tiers.strict.apps.ssh is enabled, but the tier takes no grant";
            assert refused "SSH in a bare tier"
              { chase.tiers.host.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.tiers.host.apps.ssh is enabled, but the tier is bare";
            assert refused "SSH with nothing to log in with"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.agentSocket = null; chase.tiers.trusted.apps.git.sign = false; } "chase.apps.ssh needs exactly one of agentSocket and keyFile";
            assert refused "SSH with two things to log in with"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh = { agentSocket = "/run/user/1000/gcr/ssh"; keyFile = "/home/alice/.ssh/k"; }; } "exactly one of agentSocket and keyFile";
            assert refused "an agent under /tmp, which the daemon's PrivateTmp hides"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/tmp/ssh-XXXX/agent.1"; } "chase.apps.ssh.agentSocket is '/tmp/ssh-XXXX/agent.1', which is under a /tmp";
            assert refused "a key file in the store"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.keyFile = "${pkgs.hello}/key"; } "is in the store";
            assert refused "a relative key file"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.keyFile = "home/alice/k"; } "is not an absolute path";
            assert refused "a key file that is not clean"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.keyFile = "/home/alice/../bob/k"; } "is not a clean path";
            assert refused "an identity with no agent"
              { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh = { agentSocket = null; keyFile = "/home/alice/.ssh/k"; identity = "SHA256:${lib.fixedWidthString 43 "A" ""}"; }; } "identity names a key of an agent's";
            # A Nix path is no string: it would copy the key into the store.
            assert ! (builtins.tryEval (configWith { chase.apps.ssh.keyFile = ./flake.nix; }).chase.apps.ssh.keyFile).success
              || throw "assertions: a key file given as a Nix path was taken";
            # An env name is a name, or the start of one and a *: never a
            # lone *, which would be every name.
            assert ! (builtins.tryEval (builtins.deepSeq (configWith { chase.tiers.trusted.apps.ssh = { enable = true; env = [ "*" ]; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; }).chase.tiers.trusted.apps.ssh.env true)).success
              || throw "assertions: a lone * was taken as an env name";
            # trusted's sessions point ssh at what frisket mounts, ahead of
            # NixOS's own settings and with no store path included; their
            # machines and rules are made per launch, from the grant, so
            # nothing of them is in the tier's document.
            assert
              (let
                config = configWith { chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; };
                env = config.containers.chase-trusted.config.environment;
                text = env.etc."ssh/ssh_config".text;
                c = config.chase.internal.config.grant;
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
              in
              failed == [ ]
              && lib.hasPrefix "Include /etc/frisket/ssh_config\nGlobalKnownHostsFile /etc/frisket/ssh_known_hosts /etc/ssh/ssh_known_hosts\n" text
              && ! lib.hasInfix "Include ${builtins.storeDir}" text
              && ! lib.hasInfix "/etc/frisket/ssh_config" config.containers.chase-strict.config.environment.etc."ssh/ssh_config".text
              && c.ssh.tiers == { trusted = { writes = "ask"; guarded = "refuse"; unmatched = "ask"; always = true; env = [ "LANG" "LC_*" "TZ" "COLUMNS" "LINES" "NO_COLOR" "SYSTEMD_COLORS" ]; }; }
              && c.ssh.agent == "/run/user/1000/gcr/ssh" && ! c.ssh ? keyFile && ! c.ssh ? identity
              && lib.hasPrefix builtins.storeDir c.ssh.catalogue
              && c.apps.ssh.credential == false
              && ! config.chase.internal.policies.trusted ? ssh)
              || throw "assertions: SSH in trusted did not hold together";
            # A TIER'S OWN MACHINES, each logging in with its own credential
            # or the machine's, by a path frisket reads and the session never
            # sees; a tier with them needs no grant, and is launched for them.
            assert
              (let
                key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHp6lanvRi86XJnpME3lUbtyAWnykpE7SwLQXBzaXa/F";
                config = configWith {
                  chase.apps.ssh.agentSocket = null;
                  chase.tiers.trusted.apps.git.sign = false;
                  chase.tiers.strict.apps.ssh = {
                    enable = true;
                    hosts.modem = { address = "192.168.1.1"; user = "admin"; hostKeys = [ key ]; passwordFile = "/run/secrets/modem-password"; shell = true; interactive = "ask"; };
                  };
                };
                c = config.chase.internal.config;
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
                inside = builtins.toJSON config.containers.chase-strict.config.environment.etc;
              in
              failed == [ ]
              && c.grant.ssh.tiers.strict.hosts == { modem = { address = "192.168.1.1"; user = "admin"; hostKeys = [ key ]; passwordFile = "/run/secrets/modem-password"; shell = true; interactive = "ask"; }; }
              && ! c.grant.ssh ? agent
              && c.grant.ungranted == [ "strict" ] && lib.elem "strict" c.grantTiers
              && config.flong.chase-strict.seccompPolicy != [ ]
              && lib.hasInfix "Include /etc/frisket/ssh_config" config.containers.chase-strict.config.environment.etc."ssh/ssh_config".text
              && ! lib.hasInfix "modem-password" inside)
              || throw "assertions: a tier's own machines did not hold together";
            assert refused "tier machines with SSH off"
              { chase.tiers.trusted.apps.ssh.hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.tiers.trusted.apps.ssh.hosts names machines, and apps.ssh is not enabled";
            assert refused "a tier machine with two credentials"
              { chase.tiers.trusted.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; keyFile = "/home/alice/k"; passwordFile = "/run/secrets/p"; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.tiers.trusted.apps.ssh.hosts.m names keyFile and passwordFile";
            assert refused "a tier machine's password under /tmp"
              { chase.tiers.trusted.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; passwordFile = "/tmp/p"; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.tiers.trusted.apps.ssh.hosts.m.passwordFile is '/tmp/p', which is under a /tmp";
            assert refused "a tier machine's identity with no agent of its own"
              { chase.tiers.trusted.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; identity = "SHA256:${lib.fixedWidthString 43 "A" ""}"; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "hosts.m.identity names a key of the host's own agent";
            assert refused "a tier machine with no key"
              { chase.tiers.trusted.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ ]; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "hosts.m.hostKeys is empty";
            assert refused "a tier machine with an upper-case name"
              { chase.tiers.trusted.apps.ssh = { enable = true; hosts.M = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "'M' is not a host's name";
            assert refused "a tier machine logging in with the machine's credential, which it has not"
              { chase.apps.ssh.agentSocket = null; chase.tiers.strict.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; }; }; } "a tier's that names none of its own";
            # A MACHINE'S OWN CATALOGUE: a name the machine offers, each in
            # the store, and the machine's build checks every one, and every
            # tier's own machines, as a launch would.
            assert
              (let
                key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHp6lanvRi86XJnpME3lUbtyAWnykpE7SwLQXBzaXa/F";
                config = configWith {
                  chase.apps.ssh.catalogues.zyxel = ./apps/ssh/operations.json;
                  chase.tiers.strict.apps.ssh = {
                    enable = true;
                    hosts.modem = { address = "192.168.1.1"; user = "admin"; hostKeys = [ key ]; passwordFile = "/run/secrets/modem-password"; shell = true; catalogue = "zyxel"; expect."cat /etc/passwd" = "allow"; };
                  };
                };
                c = config.chase.internal.config;
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
              in
              failed == [ ]
              && c.grant.ssh.tiers.strict.hosts.modem.catalogue == "zyxel"
              && c.grant.ssh.tiers.strict.hosts.modem.expect == { "cat /etc/passwd" = "allow"; }
              && lib.hasPrefix "${builtins.storeDir}/" c.grant.ssh.catalogues.zyxel
              && lib.any (d: lib.getName d == "chase-ssh-check") config.system.checks)
              || throw "assertions: a machine's own catalogue did not hold together";
            assert refused "a tier machine naming a catalogue the machine does not offer"
              { chase.apps.ssh.catalogues.draytek = ./apps/ssh/operations.json; chase.tiers.trusted.apps.ssh = { enable = true; hosts.m = { address = "10.0.0.9"; user = "u"; hostKeys = [ "k" ]; catalogue = "zyxel"; }; }; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "hosts.m.catalogue is 'zyxel', which is no catalogue chase.apps.ssh.catalogues offers: it offers draytek";
            assert refused "a catalogue named as no machine could name it"
              { chase.apps.ssh.catalogues.Zyxel = ./apps/ssh/operations.json; chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "chase.apps.ssh.catalogues.Zyxel: a catalogue is named in kebab-case";
            assert refused "a catalogue outside the store"
              { chase.apps.ssh.catalogues.zyxel = "/home/alice/zyxel.json"; chase.tiers.trusted.apps.ssh.enable = true; chase.apps.ssh.agentSocket = "/run/user/1000/gcr/ssh"; } "is a file in the store";
            # A CLASS IS ANSWERED AS THE TIER AND THE APP SAY (PLAN.md,
            # decision 18). By default a read is allowed, a write asks and a
            # guarded operation is refused; the tier's settings are every
            # app's, and an app's own override them.
            assert
              (let
                answers = extra:
                  let
                    config = configWith {
                      imports = [ extra ];
                      chase.tiers.trusted.apps.cloudflare = { enable = true; authenticated = true; };
                      chase.apps.cloudflare.credentialFile = "/run/secrets/cloudflare-token";
                    };
                    route = config.chase.internal.policies.trusted.routes.cloudflare;
                    classes = lib.unique (map (p: p.operation.class) (lib.attrValues route.paths));
                  in
                  { inherit (route) writes guarded unmatched; classes = lib.sort lib.lessThan classes; };
                byDefault = answers { };
                tierAllows = answers { chase.tiers.trusted.writes = "allow"; };
                appRefuses = answers { chase.tiers.trusted = { writes = "allow"; apps.cloudflare.writes = "refuse"; guarded = "ask"; unmatched = "allow"; }; };
              in
              byDefault == { writes = "ask"; guarded = "refuse"; unmatched = "ask"; classes = [ "guarded" "read" "write" ]; }
              && tierAllows.writes == "allow" && tierAllows.guarded == "refuse"
              && appRefuses == { writes = "refuse"; guarded = "ask"; unmatched = "allow"; classes = [ "guarded" "read" "write" ]; }
              || throw "assertions: classes were not answered as the tier and the app say: ${builtins.toJSON [ byDefault tierAllows appRefuses ]}");
            # The example's strict says refuse for all three, and an app in it
            # that sets nothing asks about nothing.
            assert
              (let tier = (configWith { }).chase.tiers.strict; in
              tier.writes == "refuse" && tier.guarded == "refuse" && tier.unmatched == "refuse"
              && tier.apps.huggingface.writes == "refuse")
              || throw "assertions: strict does not refuse what it does not allow";
            # NO PRIVILEGE ANYWHERE (PLAN.md, decision 2). flong runs every
            # session as its caller, nothing is granted through sudo, and flong
            # accepts what chase declares: none of flong's own assertions fail.
            assert
              (let
                config = configWith { };
                sandboxes = lib.filterAttrs (n: _: lib.hasPrefix "chase-" n) config.flong;
                failed = map (a: a.message) (lib.filter (a: ! a.assertion) config.assertions);
              in
              sandboxes != { }
              && ! lib.any (r: lib.elem "alice" (r.users or [ ])) config.security.sudo.extraRules
              && failed == [ ]
                || throw "assertions: a session is granted sudo, or flong refused them: ${builtins.toJSON failed}");
            # The example tiers' filters: trusted can debug, strict cannot;
            # only a tier that takes grants asks the checkout for more.
            assert
              (let config = configWith { }; in
              config.flong.chase-trusted.seccomp.debug
              && config.flong.chase-trusted.seccompPolicy != [ ]
              && config.flong.chase-strict.seccomp.tier == "strict"
              && ! config.flong.chase-strict.seccomp.debug
              && config.flong.chase-strict.seccompPolicy == [ ])
              || throw "assertions: the tiers' seccomp is not what they say";
            # Built, so a tier's signer and sudo sections are put in their
            # canonical form and checked by chase as a chase.json's are.
            pkgs.runCommand "assertions"
              {
                layers = (configWith {
                  chase.tiers.trusted = {
                    signer.ssh.hosts.gateway = "allow";
                    sudo.exec."/run/current-system/sw/bin/true" = { runAs = "root"; answer = "allow"; };
                  };
                }).environment.etc."chase/layers".source;
              } ''
              grep -q '"gateway": "allow"' "$layers/trusted.json"
              touch $out
            '';

          # THE MODULE AND THE BINARY AGREE: the configuration the module
          # writes for the example tiers is one the binary loads, strictly,
          # and answers from -- every section, the grant's included. The
          # binary's own tests cover what it does with one; this covers the
          # module writing it.
          module-config =
            let
              config = exampleConfig { };
              file = config.environment.etc."chase/config.json".source;
            in
            pkgs.runCommand "module-config" { nativeBuildInputs = [ self.packages.${system}.chase pkgs.jq pkgs.check-jsonschema ]; } ''
              fail() { echo "module-config: $*" >&2; exit 1; }
              # What the module writes is what `chase schema -config` describes, and
              # what `chase check -config` refuses -- a key misspelt, a scope no
              # option has -- the schema refuses too.
              chase schema -config > schema.json
              check-jsonschema --schemafile schema.json ${file} > out 2>&1 || fail "the schema refuses the module's: $(cat out)"
              chase check -config ${file} || fail "chase check refuses the module's"
              jq '.session.tiers.strict.claude.scope = "everything"' ${file} > bad.json
              ! chase check -config bad.json 2> out || fail "chase check took a scope no option has"
              grep -q 'session: tiers.strict.claude.scope is "everything"' out || fail "chase check said $(cat out)"
              ! check-jsonschema --schemafile schema.json bad.json > /dev/null 2>&1 || fail "the schema took a scope no option has"
              jq '.selector.tierz = {}' ${file} > bad.json
              ! chase check -config bad.json 2> /dev/null || fail "chase check took an unknown key"
              ! check-jsonschema --schemafile schema.json bad.json > /dev/null 2>&1 || fail "the schema took an unknown key"
              # A project's chase.json is what `chase schema` describes, made
              # of frisket's own schema and chase's types, and `chase check`
              # reads it as a launch does, refusing what only the host says.
              chase schema > project-schema.json
              cat > chase.json <<'EOF'
              {"version": 2,
               "frisket": {"allow": {"pypi.org": true}, "routes": {"github": {"operations": {"pulls/create": "allow", "category:issues": "ask"}}}},
               "flong": {"seccomp": {"syscalls": {"io_uring_setup": "allow", "ptrace": "deny"}, "allow": ["@keyring"]}},
               "signer": {"ssh": {"hosts": {"gateway": "allow"}}},
               "chase": {"apps": {"docker": {"project": "owner/repo", "images": {"postgres:18": true}, "ports": {"5432": true}}, "nix": {"devShell": true}}}}
              EOF
              chase fmt chase.json > /dev/null || fail "chase fmt refused a chase.json"
              check-jsonschema --schemafile project-schema.json chase.json > out 2>&1 || fail "the schema refuses a chase.json: $(cat out)"
              chase check chase.json || fail "chase check refuses a chase.json"
              jq -S '.frisket.routes.github.host = "evil.example"' chase.json > bad.json
              ! chase check bad.json 2> out || fail "chase check took a route's host"
              grep -q "frisket.routes.github.host: the host's alone" out || fail "chase check said $(cat out)"
              jq -S '.chase.apps.docker.imagez = {}' chase.json > bad.json
              ! check-jsonschema --schemafile project-schema.json bad.json > /dev/null 2>&1 || fail "the schema took an unknown key"
              chase -config ${file} tier --dry-run / > out || fail "the tier could not be decided: $(cat out)"
              grep -q ' strict ' out || fail "/ is not the fallback's: $(cat out)"
              # The payload strict's exec prints, from the session section the
              # apps wrote: Claude Code with the tier's settings and the one
              # writable bind, an isolated codex's home, and the placeholder
              # login and trust seeded into the home.
              workspace=/w binds=$'/p:rw\n/q:ro' chase -config ${file} internal hook exec strict claude -p hi > payload \
                || fail "strict's exec printed no payload"
              tr '\0' '\n' < payload > fields
              settings=$(jq -r .session.tiers.strict.claude.settings ${file})
              [[ $settings == /nix/store/*-claude-strict-settings.json ]] || fail "strict's settings are $settings"
              want=$(printf 'arg:%s\n' claude --add-dir /p --settings "$settings" --allow-dangerously-skip-permissions -p hi)
              [ "$(grep '^arg:' fields)" = "$want" ] || fail "strict runs $(grep '^arg:' fields)"
              grep -qx 'env:CODEX_HOME=/home/alice/.local/state/chase/codex/strict/-w' fields || fail "strict's codex has no home: $(cat fields)"
              ! grep -q '^env:XDG_CACHE_HOME=' fields || fail "strict keeps caches: $(cat fields)"
              # trusted keeps them, for the tier, its tools pointed there.
              jq -e '.session.tiers.trusted.stores.caches | .scope == "tier" and .root == "/home/alice/.cache/chase/caches" and .env.XDG_CACHE_HOME == "cache"' ${file} > /dev/null \
                || fail "trusted keeps no caches: $(jq -c .session.tiers.trusted.stores ${file})"
              grep -qx 'file:0600:/home/alice/.claude/.credentials.json' fields || fail "strict's Claude Code has no login"
              grep -qx 'file:0600:/home/alice/.claude.json' fields || fail "strict's Claude Code does not trust its workspace"
              # The container's environment is flong's computation of it, a
              # profile's variables and the launch's own references among
              # it, not environment.variables alone.
              jq -e '.session.tiers.strict.environment.XDG_DATA_DIRS | contains("''${HOME}/.nix-profile/share")' ${file} > /dev/null \
                || fail "strict's environment is not flong's: $(jq -c .session.tiers.strict.environment ${file})"
              # Any program runs as it is, its words its own; no program
              # at all is refused.
              workspace=/w chase -config ${file} internal hook exec strict sh -c id > program 2> said || fail "strict did not run sh: $(cat said)"
              tr '\0' '\n' < program | grep -qx 'arg:sh' || fail "sh ran as $(tr '\0' ' ' < program)"
              ! workspace=/w chase -config ${file} internal hook exec strict "" > /dev/null 2>&1 || fail "strict ran no program"
              for section in selector session grant wrappers claude codex; do
                jq -e --arg s "$section" 'has($s)' ${file} >/dev/null || fail "no $section section"
              done
              touch $out
            '';

          # WHAT A DOCKER BODY MAY HOLD (docs/docker.md): the hand-written
          # tables in apps/docker/fields.json, one per body admit.json names,
          # each judging every field the pinned spec knows. A field the spec
          # gained on a bump, and the table does not name, would be refused
          # at the first request that sets it, so a bump that leaves one out
          # fails here instead, where a person reads the new row.
          #
          # A known path is either a row, or lies under a row whose spec
          # has no fields of its own -- a zero, such as NetworkCreate's IPAM
          # -- which judges everything beneath it at once. frisket refuses a
          # row under such a spec, so those paths cannot be rows; the rows
          # left, less the `*` rows under a map, which the spec never names,
          # are exactly the known paths.
          #
          # The tables are frisket's internal/dockerapi/testdata/fields.json,
          # byte for byte, at the frisket this flake locks. frisket's own
          # tests judge the bodies Compose really sent, and every refusal its
          # floor makes, against that copy, so the tables chase serves are
          # the ones those tests passed; a change is made there first and
          # reaches chase with the input.
          #
          # Last, frisket itself loads a session's document built from the
          # files, with the address and names `chase project-address` gives, so
          # a table weaker than frisket's floor, or names frisket would not
          # derive, fails here rather than when a session will not start.
          docker-fields =
            let
              frisketPackage = frisket.packages.${system}.default;
            in
            pkgs.runCommand "docker-fields" { nativeBuildInputs = [ self.packages.${system}.chase frisketPackage pkgs.jq ]; } ''
              fail() { echo "docker-fields: $*" >&2; exit 1; }
              app=t/apps/docker
              fresh() { rm -rf t && mkdir -p t/apps && cp -r ${./apps/docker} $app && chmod -R u+w t; }
              edit() { jq "$2" "$app/$1" > $TMPDIR/edit && mv $TMPDIR/edit "$app/$1"; }

              # What a jq judgement prints is why it refused. A jq that could
              # not run prints nothing too, so it ends the build rather than
              # passing as a judgement with nothing to say.
              said() { [ -z "$1" ] || { echo "$1" >&2; return 1; }; }

              # Each admitted body has a table, and each table is a body
              # admit.json names: a table nobody names is one nobody reviews
              # as in use.
              tables() {
                local msg
                msg=$(jq -r -n --slurpfile admit $app/admit.json --slurpfile fields $app/fields.json '
                  ([$admit[0][] | .docker.body // empty] | unique) as $bodies
                  | ($bodies - ($fields[0] | keys)) as $none
                  | (($fields[0] | keys) - $bodies) as $spare
                  | if $none != [] then "admitted with no table: \($none | join(", "))"
                    elif $spare != [] then "a table no admitted operation names: \($spare | join(", "))"
                    else empty end') || fail "admit.json and fields.json could not be read"
                said "$msg"
              }

              # Per table, the known paths not under a leaf row are exactly
              # the rows that are not under a map's `*`.
              total() {
                local msg
                msg=$(jq -r -n --slurpfile known $app/known.json --slurpfile fields $app/fields.json '
                  [ ($fields[0] | keys[]) as $t
                    | ($fields[0][$t]) as $rows
                    | [$rows | to_entries[] | select(.value != "struct" and ((.value | type) != "string" or (.value | startswith("map/") | not))) | .key] as $leaves
                    | [($known[0][$t] // [])[] | . as $p | select(any($leaves[]; . as $l | $p | startswith($l + ".")) | not)] as $judged
                    | [$rows | keys[] | select(split(".") | index("*") | not)] as $named
                    | ($judged - $named | sort) as $missing
                    | ($named - $judged | sort) as $unknown
                    | if $missing != [] then "\($t) has no row for \($missing | join(", "))"
                      elif $unknown != [] then "\($t) has a row the pinned spec does not know: \($unknown | join(", "))"
                      else empty end
                  ] | if . == [] then empty else join("; ") end') || fail "known.json and fields.json could not be read"
                said "$msg"
              }

              # The route chase-docker-prepare will write, for one project,
              # with every rule operations.json generates and the table for
              # each body admit.json names.
              sample() {
                local who
                who=$(chase project-address example/shop) || fail "shop was given no address"
                jq -n --argjson who "$who" \
                  --slurpfile ops $app/operations.json --slurpfile admit $app/admit.json \
                  --slurpfile fields $app/fields.json --slurpfile source $app/source.json '{
                    version: 2,
                    name: "trusted",
                    allow: {"docker.frisket.internal": true},
                    routes: {docker: {
                      host: "docker.frisket.internal",
                      upstream: "unix:///run/user/1000/docker.sock",
                      writes: "refuse", guarded: "refuse", unmatched: "refuse",
                      refusal: {contentType: "application/json", body: "{\"message\":\"{{message}}\"}"},
                      paths: ($ops[0] | map({key: ((.methods | join(",")) + " " + .path), value: ({operation: .operation} + (if .docker then {docker: .docker} else {} end))}) | from_entries),
                      operations: ($ops[0] | map({key: .operation.id, value: (if .refuse then "refuse" else "allow" end)}) | from_entries),
                      docker: {
                        project: $who.project,
                        apiVersions: $source[0].apiVersions,
                        images: ["postgres:18", "library/postgres:18", "docker.io/postgres:18", "docker.io/library/postgres:18"],
                        address: $who.address,
                        ports: [64320, 64321],
                        names: $who.names,
                        maxBody: 262144,
                        bodies: ([$admit[0][] | .docker.body // empty] | unique | map({key: ., value: $fields[0][.]}) | from_entries)
                      }
                    }}
                  }'
              }
              loads() { frisket check "$1" 2>$TMPDIR/err; }

              judge() {
                tables 2>$TMPDIR/err && total 2>$TMPDIR/err && sample > $TMPDIR/sample.json && loads $TMPDIR/sample.json
              }
              refuses() {
                local why=$1; shift
                ! judge || fail "judged anyway: $why"
                grep -qF -- "$1" $TMPDIR/err || fail "$why, refused otherwise: $(cat $TMPDIR/err)"
              }

              cmp -s ${./apps/docker/fields.json} ${frisket}/internal/dockerapi/testdata/fields.json \
                || fail "apps/docker/fields.json is not frisket's internal/dockerapi/testdata/fields.json: change it there, and take the input"
              # A key given twice would be read as its last by jq and by
              # frisket's decoder of the route, while a reviewer may read the
              # first; and one row per line is what a bump's diff shows.
              f=${./apps/docker/fields.json}
              [ "$(jq -c --stream . $f | wc -l)" = "$(jq -c tostream $f | wc -l)" ] || fail "fields.json gives a key twice in one object"
              [ "$(grep -cE '^    "[^"]+": ' $f)" = "$(jq '[.[] | length] | add' $f)" ] || fail "fields.json is not one row per line"

              fresh
              judge || fail "the tables were not judged whole: $(cat $TMPDIR/err)"
              [ "$(jq -c '.routes.docker.docker | [.address, .names]' $TMPDIR/sample.json)" = '["127.101.170.171",["shop.example.internal"]]' ] \
                || fail "the sample is not shop's address and names: $(jq -c '.routes.docker.docker' $TMPDIR/sample.json | head -c 300)"
              [ "$(jq -c '.routes.docker.docker.bodies | keys' $TMPDIR/sample.json)" = '["ContainerCreate","ExecCreate","ExecStart","NetworkCreate","VolumeCreate"]' ] \
                || fail "the sample does not carry every admitted body's table"

              fresh; edit fields.json 'del(.ContainerCreate["HostConfig.Memory"])'
              refuses "a table missing a field the spec knows" "ContainerCreate has no row for HostConfig.Memory"
              fresh; edit fields.json 'del(.NetworkCreate.IPAM)'
              refuses "a table missing the zero that judged the fields under it" "NetworkCreate has no row for IPAM, IPAM.Config, IPAM.Driver, IPAM.Options"
              fresh; edit fields.json '.ExecStart.Stream = "zero"'
              refuses "a row the spec does not know" "ExecStart has a row the pinned spec does not know: Stream"
              fresh; edit known.json '.VolumeCreate += ["Status"]'
              refuses "a field a bump added that no row judges" "VolumeCreate has no row for Status"
              fresh; edit fields.json 'del(.ExecStart)'
              refuses "an admitted body with no table" "admitted with no table: ExecStart"
              fresh; edit admit.json '.ExecStart.docker.body = "ExecStartConfig"'
              refuses "an admitted body named for no table" "admitted with no table: ExecStartConfig"
              fresh; edit fields.json '.ContainerUpdate = {"Memory": "any"}'
              refuses "a table no admitted operation names" "a table no admitted operation names: ContainerUpdate"

              # frisket loads what chase would write, and not what is weaker
              # than its floor, or at another project's address or names.
              fresh; edit fields.json '.VolumeCreate.Name = "any"'
              refuses "a table weaker than frisket's floor" "table VolumeCreate is weaker than frisket's floor"
              fresh
              sample > $TMPDIR/good.json
              unloaded() {
                local why=$1 edit=$2 said=$3
                jq "$edit" $TMPDIR/good.json > $TMPDIR/bad.json
                ! loads $TMPDIR/bad.json || fail "frisket loaded $why"
                grep -qF -- "$said" $TMPDIR/err || fail "$why, refused otherwise: $(cat $TMPDIR/err)"
              }
              own="are not [\"shop.example.internal\"], the project's own"
              unloaded "names beyond what it derives" '.routes.docker.docker.names += ["shop.internal"]' "$own"
              unloaded "names short of what it derives" '.routes.docker.docker.names = []' "$own"
              unloaded "another project's names" '.routes.docker.docker.names = ["billing.example.internal"]' "$own"
              unloaded "an address it does not derive" '.routes.docker.docker.address = "127.101.170.172"' "is not 127.101.170.171, the project's own"

              touch $out
            '';

          gcloud-session = pkgs.testers.runNixOSTest (import ./tests/gcloud-session.nix { inherit self home-manager; });
          ssh-session = pkgs.testers.runNixOSTest (import ./tests/ssh-session.nix { inherit self home-manager; });
          record-session = pkgs.testers.runNixOSTest (import ./tests/record-session.nix { inherit self home-manager; });
          devshell-session = pkgs.testers.runNixOSTest (import ./tests/devshell-session.nix { inherit self home-manager; });
          agent-socket-session = pkgs.testers.runNixOSTest (import ./tests/agent-socket-session.nix { inherit self home-manager; });
        } // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          # Only where the pinned postgres:18 runs: the image is amd64's.
          docker-session = pkgs.testers.runNixOSTest (import ./tests/docker-session.nix { inherit self home-manager; });
        }));

      # Go, as mise.toml pins its major.minor, for a shell without mise; the
      # git and protoc the gcloud generator and its tests run
      # (`go run ./cmd/chase-generate gcloud`); sqlite3, which the codex
      # tests hold a thread index in; frisket, the package of the release
      # flake.lock pins, whose `check` some tests hold what chase writes to.
      devShells = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system}; in
        {
          default = pkgs.mkShell {
            packages = [ pkgs.go_1_27 pkgs.gopls pkgs.git pkgs.protobuf (nixpkgs.lib.getBin pkgs.sqlite) pkgs.shellcheck frisket.packages.${system}.default ];
            CHASE_REQUIRE_FRISKET = "1";
            # Static, as the releases are (scripts/build.sh), rather than a
            # dynamically linked binary that works here and nowhere else.
            CGO_ENABLED = "0";
          };
        });

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixpkgs-fmt);
    };
}
