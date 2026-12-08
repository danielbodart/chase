# chase's entry point. Curried on `self` so it can import flong's and
# frisket's modules from its own inputs: a consumer imports chase and gets
# all three, rather than having to know that frisket's adapter goes in and
# frisket's own module does not. quoin's modules -- the signer, the sudo
# gate, the courier -- it does not import: they are the host's gatekeepers,
# whether chase is there or not, and the host imports them; chase only
# wires frisket's Always to them when they are there and it is asked to
# (chase.signer.always).
self:
{ config, lib, pkgs, options, ... }:

let
  inherit (lib) mkOption types;
  cfg = config.chase;
  # Every tier that is a container. A bare one is only a name the selector
  # can answer with.
  sandboxes = lib.filterAttrs (_: t: !t.bare) cfg.tiers;
  # Each tier's sections no part of chase applies, for a tier with one.
  layers = lib.mapAttrs (_: t: { version = 2; } // lib.filterAttrs (_: v: v != { }) { inherit (t) signer sudo; })
    (lib.filterAttrs (_: t: t.signer != { } || t.sudo != { }) cfg.tiers);
  operations = import ./lib/operations.nix { inherit lib; };
  mergePatch = import ./lib/merge-patch.nix { inherit lib; };
  json = pkgs.formats.json { };
  # "owner/name", as a remote URL carries it. Narrow because selector.nix
  # parses every entry as one, and a malformed slug would otherwise sit in the
  # configuration matching nothing until the day you wondered why. Compared
  # lower-cased, as the selector lower-cases the remote's.
  slug = types.strMatching "[^/[:space:]]+/[^/[:space:]]+";
  absPath = types.strMatching "/.*";

  # Whether the host imported quoin's signer and policy modules: their
  # options exist only then, and only then can chase set or read them.
  quoin = options.services ? quoin && options.services.quoin ? signer && options.services.quoin ? policy;
  # Where quoin's modules put the signer's agent, the courier's socket and
  # the allowed signers: fixed by those modules, never options of theirs.
  quoinPaths = {
    signer = "/run/quoin-signer/agent";
    courier = "/run/quoin-courier/sock";
    allowedSigners = "/etc/quoin/allowed_signers";
  };

  # WHAT PUTS A CHECKOUT IN A TIER. Each predicate is one question the
  # selector can ask of a directory, and says nothing about how far its answer
  # should be believed: that is the tier's author's to judge. A path is the
  # one signal a checkout cannot forge; a remote, an owner and the author of a
  # first commit are all strings any checkout can claim.
  ruleType = types.submodule {
    options = {
      paths = mkOption {
        type = types.listOf absPath;
        default = [ ];
        example = [ "/home/alice" ];
        description = ''
          Directories, matched EXACTLY against the one the agent was started
          in, with its links resolved -- never as a prefix. Asks git nothing.
        '';
      };
      checkouts = mkOption {
        type = types.attrsOf absPath;
        default = { };
        example = { "alice/nix-config" = "/home/alice/Projects/nix-config"; };
        description = ''
          Repositories keyed by "owner/name", matched against `origin`'s URL,
          and valued by where that checkout lives: the remote has to be one of
          these AND the checkout's root that path or under it. The same
          remote anywhere else does not match. The root is the nearest .git
          above the directory's resolved path, never git's --show-toplevel,
          which the checkout's own config can move; a layout that would send
          git elsewhere (core.worktree, a gitdir file, a linked .git, GIT_DIR),
          or a config that includes another file, which is never read,
          is not sorted. The repository has to be the one at the path: a
          linked worktree of it under the path matches, as .claude/worktrees
          do, as does one of a bare repository kept at <path>/.bare, and a
          submodule of it; a repository merely nested under the path (a
          clone, a `git init`) does not, since its own session writes its
          .git. Nor does a directory inside a submodule, as .gitmodules lists
          them, whose .git is gone, a submodule of a linked worktree, or a
          linked worktree of a submodule. A sandbox is refused a checkout
          nested in another that would be sorted into a tier other than its
          own, or the fallback, without its own .git, since its session
          could delete it. Every other predicate reads
          the same repository, so a layout not sorted here is not sorted
          by `repos`, `owners` or `rootAuthorDomains` either.
        '';
      };
      repos = mkOption {
        type = types.listOf slug;
        default = [ ];
        example = [ "someone/a-fork" ];
        description = ''
          Repositories by "owner/name" alone, matched against `origin`'s URL
          wherever the checkout is. A remote is a string any checkout can
          claim, so this is the predicate for a tier a checkout would not
          want to be in.
        '';
      };
      owners = mkOption {
        type = types.listOf (types.strMatching "[^/[:space:]]+");
        default = [ ];
        example = [ "alice" "her-employer" ];
        description = "Repository owners, the first half of `origin`'s \"owner/name\".";
      };
      rootAuthorDomains = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "example.com" ];
        description = ''
          Email domains, every one of the repository's FIRST commits having
          been authored at one of them. A fork's root commit is upstream's, so
          this is what gives a fork away when its remote looks like yours. A
          shallow clone, whose first commit is only where it was cut, never
          matches; nor does a repository whose refs are kept as reftable, as
          HEAD is resolved from files and packed-refs alone, or one whose
          history cannot be read within the selector's time and memory.
        '';
      };
    };
  };

  # WHERE THE BUNDLE IS is frisket's to say; which variables point at it is
  # not. frisket puts the session's CA at /etc/frisket/ca-bundle.crt and stops
  # there, because the list below is a fact about the TOOLS a sandbox runs --
  # it drifts as they come and go, and chase is what chose to run them.
  #
  # Each of these REPLACES a runtime's roots, bar NODE_EXTRA_CA_CERTS, which
  # adds to Node's own and takes the bundle as readily as the CA alone.
  caVariables =
    lib.genAttrs [
      "AWS_CA_BUNDLE"
      "CARGO_HTTP_CAINFO"
      "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"
      "CURL_CA_BUNDLE"
      "DENO_CERT"
      "GIT_SSL_CAINFO"
      "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"
      "HEX_CACERTS_PATH"
      "HTTPLIB2_CA_CERTS"
      "NIX_SSL_CERT_FILE"
      "NODE_EXTRA_CA_CERTS"
      "PIP_CERT"
      "REQUESTS_CA_BUNDLE"
      "SSL_CERT_FILE"
    ]
      (_: "/etc/frisket/ca-bundle.crt")
    // {
      DENO_TLS_CA_STORE = "system,mozilla";
      # uv's roots are compiled in; this makes it read the system's, which
      # SSL_CERT_FILE names.
      UV_NATIVE_TLS = "true";
    };

  # WHERE A SESSION'S TOOLS KEEP WHAT THEY DOWNLOAD, in a tier that keeps
  # it (`caches`): relative to the tier's caches directory, as caVariables
  # is a fact about the tools a sandbox runs. The XDG cache and data homes
  # cover most -- pip, uv, poetry, pnpm, yarn's first version, corepack,
  # node-gyp, deno, nix, mise, zig and Go's build cache -- and each tool
  # that keeps its downloads elsewhere in the home is named, every runtime
  # caVariables points at frisket's bundle among them. Never
  # XDG_CONFIG_HOME or XDG_STATE_HOME: a tool's settings, its logins and
  # what it has been told to trust stay the session's, and go with it.
  cacheVariables = {
    XDG_CACHE_HOME = "cache";
    XDG_DATA_HOME = "data";
    npm_config_cache = "cache/npm"; # ~/.npm
    YARN_GLOBAL_FOLDER = "data/yarn"; # yarn 2 and later: ~/.yarn/berry
    BUN_INSTALL_CACHE_DIR = "cache/bun"; # ~/.bun/install/cache
    CARGO_HOME = "data/cargo"; # ~/.cargo: the registry, git checkouts
    RUSTUP_HOME = "data/rustup"; # ~/.rustup: toolchains
    GOPATH = "data/go"; # ~/go: the module cache, toolchains
    MIX_HOME = "data/mix"; # ~/.mix: Mix's archives
    HEX_HOME = "data/hex"; # ~/.hex: Hex's packages
    GRADLE_USER_HOME = "data/gradle"; # ~/.gradle
  };

  tierType = types.submodule ({ config, ... }: {
    # writes, guarded and unmatched: how every app in the tier answers what
    # it does not allow outright (PLAN.md, decision 18).
    options = operations.tierOptions // {
      match = mkOption {
        type = types.listOf ruleType;
        default = [ ];
        description = ''
          What puts a checkout in this tier: any one of these rules, each
          holding only when every predicate it sets does. Tiers are asked in
          `chase.order`, and the first with a rule that holds is the
          checkout's; a rule that does not hold decides nothing, and the next
          is asked.
        '';
      };
      bare = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Run with no sandbox at all: no container, no frisket, no grant.
          For work a container cannot do -- real sudo, /dev/input, KVM, the
          network namespaces sessions are made of. Everything below is a
          sandbox's, and a bare tier sets none of it.
        '';
      };
      egress = mkOption {
        type = types.nullOr (types.enum [ "direct" "frisket" ]);
        default = null;
        description = ''
          `direct`: the container's own network (pasta), with frisket answering
          DNS. `frisket`: no network but frisket. Required unless the tier is
          `bare`.
        '';
      };
      lan = mkOption {
        type = types.enum [ "frisket" "direct" ];
        default = "frisket";
        description = ''
          For a tier whose egress is `direct`, whether its sessions reach the
          host's local network. `frisket`: TCP to a private address --
          RFC 1918's, a ULA, link-local, CGNAT -- is steered to frisket,
          which refuses it and logs it unless the policy document's `lan`
          names it, by name and port, as a grant's `frisket.lan` can; UDP to
          one is rejected. The internet is as `direct` gives it, and the SSH
          and Docker routes still work. `direct`: the local network as the
          host has it, for a tier that is trusted with it. Closed unless a
          tier says so. A tier whose egress is `frisket` has its private
          ranges refused already, and a bare tier sets none of a sandbox's
          settings, so only a direct tier may say `direct`.
        '';
      };
      allow = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Names frisket lets this tier resolve.";
      };
      apps = mkOption {
        type = types.submodule { };
        default = { };
        description = "Applications enabled in this tier; each app module declares its own.";
      };
      forwardPorts = mkOption {
        type = types.either (types.enum [ "auto" ]) (types.listOf types.attrs);
        default = [ ];
        description = ''
          For a tier with its own network: ports published on the host,
          flong's `network.forwardPorts`. `"auto"` publishes whatever TCP port
          a session listens on, at the same port, while it listens -- a dev
          server inside is reached from the host's browser. In a tier that
          takes grants, they are published at the checkout's project address
          (README, "Project addresses"), so two projects' dev servers on one
          port do not meet. The host's firewall still decides whether
          anything beyond the host reaches it.
        '';
      };
      seccomp = mkOption {
        type = types.attrsOf types.anything;
        default = { };
        example = { debug = true; };
        description = ''
          flong's `seccomp` for this tier's sessions: its tier, and the
          loosenings a tier's own work needs -- a call by name in its
          `syscalls` map (`{ ptrace = "allow"; }`), systemd's @groups in its
          `allow` and `deny` lists. Empty is flong's default, `strict`. Sugar
          for `flong.seccomp`, which is merged over it. A checkout's signed
          chase.json can add to it.
        '';
      };
      caches = mkOption {
        type = types.enum [ "session" "workspace" "tier" ];
        default = "session";
        description = ''
          Where what a session's tools download -- packages, toolchains,
          build caches -- is kept. `session`: in the session's home, which
          is memory, and goes with it. `workspace`: on the host, one
          directory for each workspace in the tier; `tier`: one for all of
          them, so a package is downloaded once. Under ~/.cache/chase/caches,
          and only the tools' caches and data, never their settings or
          state. What a tool runs from its cache is what an earlier session
          left there: `tier` shares that across every workspace in the tier.
        '';
      };
      grants = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Whether a checkout's own grant -- what its signed `chase.json`
          asks for -- is applied to its sessions in this tier. In a tier
          that runs other people's code, too, where it fits the tier to one
          checkout rather than moving it to a looser one (PLAN.md, decision
          13).
        '';
      };

      # THE TIER AS A LAYER (PLAN.md, decision 10): a section for each
      # component, of the same shape as a project's chase.json has, merged
      # with RFC 7396's merge patch over what the options above and the
      # tier's apps make of it -- as a project's section is merged over the
      # tier's at launch. So a tier can say anything a project can, and
      # what only the host may: a field a project's check refuses is the
      # tier's to set. The options above are sugar for the commonest of it.
      frisket = mkOption {
        type = types.attrsOf json.type;
        default = { };
        example = lib.literalExpression ''
          {
            allow."**.pythonhosted.org" = true;
            routes.github.operations."category:pulls" = "allow";
            routes.github.ceiling.guarded = "refuse";
          }
        '';
        description = ''
          frisket's policy document for this tier's sessions, version 2
          (frisket's docs/routes.md), merged over the one `allow`, `writes`,
          `guarded`, `unmatched` and the apps make: an object merges key by
          key, null deletes what it is under, and a list replaces. A
          route's `ceiling`, which no project may set, is a tier's to.
          Checked by `frisket check` when the system is built, and
          installed at /etc/chase/policies/<tier>.json, which a project's
          own `frisket` section is merged over in a tier that takes grants.
        '';
      };
      flong = mkOption {
        type = types.attrsOf json.type;
        default = { };
        example = { seccomp.syscalls.io_uring_setup = "allow"; limits.MemoryMax = "8G"; };
        description = ''
          flong's declaration for this tier's sessions, flong.chase-<tier>,
          merged over the one `seccomp`, `forwardPorts`, `egress` and chase
          make, as `frisket` is: its fields are flong's options, typed and
          checked as flong's module types and checks them. The record
          launcher's filter, binds and overlays follow it.
        '';
      };
      signer = mkOption {
        type = types.attrsOf json.type;
        default = { };
        example = { ssh.hosts.gateway = "allow"; };
        description = ''
          quoin's signer's section, `ssh.hosts` and `sshsig`, as a
          project's chase.json has it, for the tier's sessions. Checked as
          one when the system is built, and kept, with `sudo`, at
          /etc/chase/layers/<tier>.json: the signer reads only the host's
          configuration and a project's file so far, not a tier's.
        '';
      };
      sudo = mkOption {
        type = types.attrsOf json.type;
        default = { };
        description = ''
          The sudo gate's section, `exec`, as a project's chase.json has it:
          checked when the system is built, and kept with `signer` at
          /etc/chase/layers/<tier>.json. The gate reads a project's section
          and its host's own rules (services.quoin.sudo.exec), not a
          tier's: only a bare tier's sessions sudo at all, and theirs are
          the host's.
        '';
      };
      always = mkOption {
        type = types.bool;
        default = config.grants && lib.elem "ask" [ config.writes config.guarded config.unmatched ];
        defaultText = lib.literalExpression ''grants && lib.elem "ask" [ writes guarded unmatched ]'';
        description = ''
          Whether frisket offers Always on the questions this tier's
          sessions ask (frisket's docs/routes.md, Always): answered so, the
          one rule asked about is added to the checkout's chase.json, signed,
          and admits for the rest of the session. Marked on the routes a
          project answers -- cloudflare, gcloud, git, github, huggingface --
          that have a credential, the tier's or the project's, and on every
          SSH machine; never on an anonymous app's route, whose ceiling a
          project's file could not lift. Only in a tier that takes grants,
          and by default only in one whose own answers ask someone: a tier
          that refuses every write asks nobody on behalf of its code, and
          offers no Always (PLAN.md, decision 18). frisket offers it only
          where its own Always is on, as chase.signer.always turns it on.
        '';
      };
    };
  });
in
{
  imports = [
    self.inputs.flong.nixosModules.default
    # Imports frisket's daemon module too.
    self.inputs.frisket.nixosModules.flong
    ./selector.nix
    ./apps/git.nix
    ./apps/github.nix
    ./apps/claude.nix
    ./apps/codex.nix
    ./apps/deepsec.nix
    ./apps/cloudflare.nix
    ./apps/huggingface.nix
    ./apps/linear.nix
    ./apps/gcloud.nix
    ./apps/docker.nix
    ./apps/ssh.nix
    ./apps/mise.nix
    ./apps/nix.nix
    ./apps/gcloud-renew.nix
    ./grant.nix
    (import ./record.nix self)
  ] ++ map
    (name: lib.mkRemovedOptionModule [ "chase" name ] ''
      chase ships no tiers and no selector opinions: a tier says what puts a
      checkout in it, in `chase.tiers.<name>.match`, and `chase.order` says
      which is asked first. See chase's README.'')
    [ "strictRepos" "trustedRepos" "hostRepos" "hostPaths" "trustedOrgs" "trustedAuthorDomains" ];

  options.chase = {
    user = mkOption {
      type = types.str;
      example = "alice";
      description = ''
        Whose agents these are. The account the wrappers go on the PATH of,
        the account a session runs as inside its container, and the account
        frisket reads the credential files of -- the same name on both sides
        of the boundary, because a bind-mounted file has one owner.
      '';
    };
    uid = mkOption {
      type = types.ints.unsigned;
      example = 1000;
      description = ''
        `user`'s uid on the HOST, reused inside the container. The session's
        user namespace maps the caller to this same number, so a file
        bind-mounted in is owned by it on both sides and the session can read
        what it was given.
      '';
    };
    gid = mkOption {
      type = types.ints.unsigned;
      example = 100;
      description = "`user`'s primary gid on the host, reused inside the container, for the reason `uid` is.";
    };
    home = mkOption {
      type = types.strMatching "/.*";
      default = "/home/${cfg.user}";
      defaultText = lib.literalExpression ''"/home/''${config.chase.user}"'';
      description = ''
        `user`'s home, at the same path inside a session as outside: the
        agents' own state directories are bound through by absolute path, and
        a tool that writes one would otherwise write it somewhere else.
      '';
    };
    placeholder = mkOption {
      type = types.str;
      default = "proxy-injected";
      description = ''
        What a container holds in place of every credential, and the ONLY
        value frisket replaces: a request carrying anything else goes upstream
        as it was sent. Claude Code keeps a variable set to exactly this when
        it scrubs credentials from a subprocess's environment.
      '';
    };
    # The nixpkgs release the container guests are built against. Not the
    # host's: a container's stateVersion is a fact about the guest closure.
    stateVersion = mkOption {
      type = types.str;
      default = "26.05";
      example = "25.11";
      description = ''
        `system.stateVersion` for every tier's container. Separate from the
        host's, which is a fact about the machine rather than about these
        throwaway guests.
      '';
    };
    # HOW A CHECKOUT IS SORTED: tiers asked in `order`, each by its own
    # `match`, and `fallback` for whatever none of them claims. See
    # ./selector.nix, which is where the order is enforced.
    order = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "host" "strict" "trusted" ];
      description = ''
        The tiers the selector asks, first to last. The first with a rule in
        its `match` that holds is the checkout's, so a tier that should win
        over another is listed before it. Every tier with rules is here.
      '';
    };
    fallback = mkOption {
      type = types.str;
      example = "strict";
      description = ''
        The tier a checkout goes to when no tier's rules hold, and whenever
        sorting it fails at all. Never a bare one: what nothing vouched for
        runs in a sandbox.
      '';
    };
    workspaceGroups = mkOption {
      type = types.listOf (types.listOf absPath);
      default = [ ];
      example = [ [ "/home/alice/Projects/api" "/home/alice/Projects/web" ] ];
      description = ''
        Checkouts worked on together. Opening any member binds the others
        beside it, read-write, at the session's own tier -- for a service and
        the client generated from it, say.

        Not transitive, and the members are reported at launch rather than
        re-sorted: a group is a statement that these are one piece of work.
      '';
    };
    tiers = mkOption {
      type = types.attrsOf tierType;
      default = { };
      description = ''
        The tiers a checkout can be sorted into, by name. chase ships none:
        what each one is for, what puts a checkout in it and what it may do
        are the consumer's to say. Each that is not `bare` becomes a
        container, a flong launcher and a frisket policy of the same name.
      '';
    };
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.chase;
      defaultText = lib.literalExpression "chase.packages.\${system}.chase";
      description = ''
        The chase binary: what every hook flong is given, and every unit
        systemd is, runs.
      '';
    };
    # The chase binary's configuration, a section per part of chase that
    # needs one (internal/config): everything the module once spliced into
    # script text, as data. Installed at /etc/chase/config.json, where
    # every hook and unit reads it -- a runtime path rather than a store
    # one, because the selector's section names each tier's launcher, whose
    # declaration names the hooks.
    internal.config = mkOption {
      internal = true;
      type = types.submodule { freeformType = (pkgs.formats.json { }).type; };
      default = { };
    };
    # Each sandbox tier's frisket policy document, version 2, as the apps
    # and the tier make it: its allowlist, and each route with what its
    # requests are and how each class of them is answered. Installed at
    # /etc/chase/policies/<tier>.json and checked by frisket when the
    # system is built; a tier that takes grants merges a project's frisket
    # section over it at launch (internal/grant), and one that takes none
    # is served it as it is.
    #
    # The tier's own `frisket` section is merged over it here, last, so
    # what reads it reads the document the tier serves.
    internal.policies = mkOption {
      internal = true;
      type = types.attrsOf (types.submodule { freeformType = json.type; });
      default = { };
      apply = lib.mapAttrs (name: p: mergePatch p (cfg.tiers.${name}.frisket or { }));
    };

    signer = {
      allowedSigners = mkOption {
        type = types.strMatching "/.*";
        default = quoinPaths.allowedSigners;
        description = ''
          The allowed signers a project's chase.json.sig is verified
          against: quoin's, which `services.quoin.policy.allowedSigners`
          renders. A chase.json whose signature verifies, in the namespace
          quoin-policy:<its directory>, is launched with no dialog.
        '';
      };
      agentSocket = mkOption {
        type = types.nullOr (types.strMatching "/.*");
        default = null;
        description = ''
          quoin-signer's agent, which `chase sign`, and a launch whose
          project's chase.json does not verify, ask to sign it, through its
          policy-sign@quoin extension: the signer shows the change and,
          allowed, signs it. Null: the caller's SSH_AUTH_SOCK, so an ssh
          session that forwarded an agent asks at the machine it came from.
          Set it only where that is not quoin-signer's; it is then asked
          whatever SSH_AUTH_SOCK says. `chase.apps.ssh.agentSocket` is not
          its default: that is frisket's, a daemon with no caller.
        '';
      };
      # ALWAYS IS WIRED HERE, AND ONLY WHEN ASKED. frisket's Always signs
      # the rule a person answered Always through quoin's signer and writes
      # it into the checkout through quoin's courier; frisket knows them only
      # by the paths it is given, and quoin trusts frisket only where the
      # host names it. chase is what uses all three together, so it is the
      # one place that knows how they fit -- quoin's fixed paths, chase.json
      # as the file, frisket.service as the unit -- and says it once, here.
      # Whether a host gives its sandboxes' answers a way into its signed
      # files at all is the host's decision, so it is this option, off by
      # default, and never inferred from quoin's modules being on.
      always = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Turn on frisket's Always (services.frisket.always) over quoin's
          signer and courier, as quoin's own modules deploy them: frisket
          is given /run/quoin-signer/agent, /run/quoin-courier/sock,
          /etc/quoin/allowed_signers and chase.json, and quoin is told to
          trust frisket.service -- among the signer's policySigners, to sign
          the rule an Always answer approved, and among the courier's peers,
          as chase.user, to write it -- with services.quoin.policy.fileName
          chase.json by default. Needs quoin's nixosModules.signer and
          nixosModules.policy imported by the host, the signer and the
          courier enabled, both for chase.user. Off, a tier's `always` marks
          routes on which frisket offers Always only if services.frisket.always
          is set by hand.
        '';
      };
    };
  };

  config = lib.mkMerge [ {
    assertions =
      let
        names = lib.attrNames cfg.tiers;
        predicates = [ "paths" "checkouts" "repos" "owners" "rootAuthorDomains" ];
      in
      [
        {
          assertion = cfg.tiers ? ${cfg.fallback};
          message = "chase.fallback is '${cfg.fallback}', which is not one of chase.tiers: ${toString names}.";
        }
        {
          assertion = !(cfg.tiers.${cfg.fallback}.bare or false);
          message = "chase.fallback is '${cfg.fallback}', which is bare: what no rule vouched for must run in a sandbox.";
        }
        {
          assertion = lib.all (n: cfg.tiers ? ${n}) cfg.order && lib.allUnique cfg.order;
          message = "chase.order must name each of chase.tiers at most once, and nothing else: ${toString cfg.order}.";
        }
      ]
      ++ lib.concatLists (lib.mapAttrsToList (name: tier: [
        {
          assertion = tier.match == [ ] || lib.elem name cfg.order;
          message = "chase.tiers.${name} has rules in `match`, but is not in chase.order, so they would never be asked.";
        }
        {
          assertion = lib.all (rule: lib.any (p: rule.${p} != [ ] && rule.${p} != { }) predicates) tier.match;
          message = "chase.tiers.${name}.match has a rule that sets no predicate, which would hold for every checkout. That tier is chase.fallback's to be.";
        }
        {
          assertion = tier.bare || tier.egress != null;
          message = "chase.tiers.${name} is a sandbox and sets no `egress`: say `direct` or `frisket`.";
        }
        {
          assertion = tier.lan == "frisket" || (!tier.bare && tier.egress == "direct");
          message = "chase.tiers.${name}.lan is `direct`, but " + (if tier.bare
            then "the tier is bare, and sets none of a sandbox's settings: it runs on the host's network."
            else "the tier's egress is not direct: frisket is its only way out, and the local network is reached only where its document's `lan` names it.");
        }
        {
          assertion = !tier.bare || !(tier.grants
            || tier.frisket != { } || tier.flong != { }
            || config.containers ? "chase-${name}"
            || config.flong ? "chase-${name}"
            || cfg.internal.policies ? ${name});
          message = "chase.tiers.${name} is bare, and something gives it a sandbox's settings: an app enabled in it, `grants`, or a `frisket` or `flong` section. A bare tier runs with none.";
        }
        {
          assertion = !tier.always || tier.grants;
          message = "chase.tiers.${name}.always is set, and the tier takes no grant: an Always is written into the checkout's chase.json, which only a tier with `grants` reads.";
        }
      ]) cfg.tiers);

    # What each sandbox tier's sessions are given on the host before they
    # start (internal/session): its binds, and its payload, which flong's
    # exec prints, the apps adding what they run and seed.
    #
    # The container's environment is flong's own, read from the declaration
    # it renders: what the container's /etc/set-environment would set, one
    # final value per name -- environment.variables, profileRelativeEnvVars
    # spread over the profiles and joined with ':', extraInit's exports,
    # __NIXOS_SET_ENVIRONMENT_DONE, a reference to the launch's own HOME
    # kept as `''${HOME}` -- worked out by flong's module.nix at evaluation
    # (its environmentOf) and handed to its tests as the file's
    # passthru.declaration. flong refuses an exec that sets any name of it,
    # so exec is told exactly those, to say by name which of its own the
    # container already has rather than have flong refuse the launch. Not
    # environment.variables, which is only the first of them: a name set
    # through a profile or extraInit would go unjudged, and a value with a
    # `$HOME` in it would be compared as the text Nix holds rather than the
    # one flong gives.
    chase.internal.config.session = {
      inherit (cfg) home workspaceGroups placeholder;
      runtime = "/run/user/${toString cfg.uid}";
      tiers = lib.mapAttrs (name: tier: {
        environment = lib.listToAttrs
          config.environment.etc."flong/chase-${name}.json".source.declaration.environment;
        # A tier with a network publishes its ports on its project's own
        # address, which exec gives flong per launch (internal/grant's
        # Exec): 127.0.0.1 is only where a checkout with no project's go.
        forward = tier.egress == "direct";
        # NixOS's setuid wrappers, first on the container's PATH, and first
        # still with a devShell's: a devShell's sudo or ping is no setuid
        # program.
        pathFront = lib.mkBefore [ "/run/wrappers/bin" ];
      } // lib.optionalAttrs (tier.caches != "session") {
        stores.caches = {
          scope = tier.caches;
          root = "${cfg.home}/.cache/chase/caches";
          env = cacheVariables;
        };
      }) sandboxes;
    };

    # Checked as every hook and unit will read it, strictly, when the
    # system is built: a key chase does not know, or a word an enum does
    # not have, fails the build rather than a launch.
    environment.etc."chase/config.json".source = pkgs.runCommand "chase-config.json"
      {
        nativeBuildInputs = [ cfg.package ];
        config = (pkgs.formats.json { }).generate "chase-config-unchecked.json" cfg.internal.config;
      } ''
      cp "$config" "$out"
      chase check -config "$out"
    '';

    # Each sandbox tier's policy document, version 2: its own names, then
    # what its apps add.
    chase.internal.policies = lib.mapAttrs (_: tier: { allow = operations.allowOf tier.allow; }) sandboxes;

    # Checked as frisket reads them, when the system is built: a document
    # that does not hold together fails the build, rather than refusing
    # every session later.
    environment.etc."chase/policies".source = pkgs.runCommand "chase-policies"
      {
        nativeBuildInputs = [ config.services.frisket.package ];
        documents = lib.mapAttrs (name: p: builtins.toJSON ({ version = 2; inherit name; } // p)) cfg.internal.policies;
        __structuredAttrs = true;
      } ''
      mkdir -p "$out"
      for name in "''${!documents[@]}"; do
        printf '%s' "''${documents[$name]}" > "$out/$name.json"
      done
      if [ -n "$(ls -A "$out")" ]; then
        frisket check "$out"/*.json
      fi
    '';

    # The tier's sections no part of chase applies, the signer's and the
    # sudo gate's, as a chase.json holds them and checked as one: kept for
    # the components that will read a tier's, for each tier that has one.
    environment.etc."chase/layers" = lib.mkIf (layers != { }) {
      source = pkgs.runCommand "chase-layers"
        {
          nativeBuildInputs = [ cfg.package ];
          documents = lib.mapAttrs (_: builtins.toJSON) layers;
          __structuredAttrs = true;
        } ''
        mkdir -p "$out"
        for name in "''${!documents[@]}"; do
          printf '%s' "''${documents[$name]}" > "$out/$name.json"
          chase fmt "$out/$name.json" >/dev/null
          chase check "$out/$name.json"
        done
      '';
    };

    # The user whose credential files the routes read. frisket's own
    # documents for the tiers are empty: a session is served chase's,
    # /etc/chase/policies/<tier>.json or the one exec writes for it
    # (./grant.nix). Each is here for what frisket keys by the policy's
    # name, git's signing socket.
    services.frisket = {
      enable = true;
      user = cfg.user;
      policies = lib.mapAttrs (_: tier: { }) sandboxes;
      policyRoots = [ "/etc/chase/policies" ];
      flong = lib.mapAttrs' (name: tier: lib.nameValuePair "chase-${name}" ({
        policyFile = lib.mkDefault "/etc/chase/policies/${name}.json";
        policy = name;
        set = if tier.egress == "direct" then "service" else "all";
      } // lib.optionalAttrs (tier.egress == "direct") {
        # What of the local network a session with its own reaches: by
        # default nothing frisket's document does not name, its private
        # ranges steered to frisket as the `all` set steers everything.
        steering.lan = tier.lan;
      })) sandboxes;
    };

    containers = lib.mapAttrs' (name: tier: lib.nameValuePair "chase-${name}" {
      autoStart = false;
      privateNetwork = true;
      config = { pkgs, ... }: {
        system.stateVersion = cfg.stateVersion;
        # The host's uid, so bind-mounted files have the right owner.
        users.users.${cfg.user} = {
          isNormalUser = true;
          uid = cfg.uid;
          group = "users";
          home = cfg.home;
        };
        users.groups.users.gid = cfg.gid;
        services.openssh.enable = false;
        # NixOS's ssh_config includes a file the store owns, which reads as
        # nobody's inside a session, and ssh refuses a config it cannot trust.
        programs.ssh.systemd-ssh-proxy.enable = false;
        # Defaults: a container that wants one runtime pointed elsewhere says
        # so in its own declaration.
        environment.variables = lib.mapAttrs (_: lib.mkDefault) caVariables;
        environment.systemPackages = with pkgs; [ bun git coreutils gnugrep curl jq ];
      };
    }) sandboxes;

    # The tier's `flong` section merged over what chase and its other
    # options make of the declaration.
    flong = lib.mapAttrs' (name: tier: lib.nameValuePair "chase-${name}" (mergePatch ({
      inherit (tier) seccomp;
      user = cfg.user;
      # The payload, worked out on the host after seccompPolicy, from the
      # launcher's arguments -- the agent, one of a closed list, and its own
      # -- and printed for flong, which execs it in the workspace with
      # nothing between: its argument list, the variables it adds to the
      # container's environment, and the files seeded into its home, Claude
      # Code's placeholder login among them. Nothing of chase's runs in a
      # session but the agent (internal/session), and, where the checkout's
      # devShell is given (./apps/nix.nix), the bash that orders its PATH,
      # runs its shellHook and execs the agent, found on the container's
      # PATH. A tier that takes grants applies the approved one here first
      # (./grant.nix).
      exec = [ (lib.getExe cfg.package) "internal" "hook" "exec" name ];
      # The checkout's root, so all of it is mounted wherever you start;
      # otherwise the directory itself, which only a `paths` rule can place.
      # The root the selector sorted, never git's own answer, which a
      # session's core.worktree would steer. See internal/checkout.
      workspace = [ (lib.getExe cfg.package) "internal" "workspace" ];
      # What is bound beside the workspace: a group's other members, and
      # what the tier's apps make on the host for it (internal/session).
      binds = [ [ (lib.getExe cfg.package) "internal" "hook" "binds" name ] ];
    } // lib.optionalAttrs (tier.egress == "direct") {
      network = {
        inherit (tier) forwardPorts;
        # The host's localhost alone, never every address; a launch whose
        # checkout names a project puts it on that project's address
        # instead (exec's `forward:`).
        forwardAddress = "127.0.0.1";
        # What is published by `auto` is a dev server, and those listen on
        # 127.0.0.1: the host's localhost has to arrive on the session's.
        hostLoopbackToSession = tier.forwardPorts == "auto";
      };
    }) tier.flong)) sandboxes;
  }

  # chase.signer.always: frisket's Always over quoin's signer and courier.
  # quoin's options are set only where its modules declared them, so a host
  # without quoin evaluates as before.
  (lib.mkIf cfg.signer.always {
    assertions = [
      {
        assertion = quoin;
        message = "chase.signer.always needs quoin's nixosModules.signer and nixosModules.policy imported: Always signs through quoin's signer and writes through its courier.";
      }
    ] ++ lib.optionals quoin (
      let q = config.services.quoin; in [
        {
          assertion = q.signer.enable && q.signer.forUser == cfg.user;
          message = "chase.signer.always needs services.quoin.signer enabled for chase.user (${cfg.user}): it signs the rule an Always answer approved.";
        }
        {
          assertion = q.policy.courier.enable && q.policy.courier.forUser == cfg.user;
          message = "chase.signer.always needs services.quoin.policy.courier enabled for chase.user (${cfg.user}): it writes the signed rule into ${cfg.user}'s checkout.";
        }
        {
          assertion = q.policy.fileName == "chase.json";
          message = "chase.signer.always needs services.quoin.policy.fileName to be chase.json, the file chase reads, not ${q.policy.fileName}.";
        }
      ]);
    services.frisket.always = {
      enable = true;
      inherit (quoinPaths) signer courier allowedSigners;
      fileName = "chase.json";
    };
  })
  (lib.optionalAttrs quoin {
    services.quoin = lib.mkIf cfg.signer.always {
      signer.policySigners = [ "frisket.service" ];
      policy.fileName = lib.mkDefault "chase.json";
      policy.courier.peers."frisket.service" = config.services.frisket.user;
    };
  })
  ];
}
