# The wall

The proxy sees only programs that honour it. Without a wall, enforcement is cooperative:
a program that ignores the proxy variables is not seen.

A **wall** starts the runtime in a container with no route out except to the proxy. So
the rest fails, instead of going unseen. A program that ignores the proxy reaches
nothing.

The gateway sets a run's credentials with or without a wall, and the agent gets their
placeholders (see [credentials](credentials.md#without-a-wall)). Without a wall, a
program that ignores the proxy sends only the placeholder; behind one, its connection
fails. Tools, path rules and images need a wall.

## The proxy variables

The runtime's environment has `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, in upper and
lower case, and `NODE_USE_ENV_PROXY=1`, with or without a wall. Behind a wall, every
container the wall starts has them too: setup, steps and After. `NO_PROXY` is
`localhost,127.0.0.1,::1`.

Without `NODE_USE_ENV_PROXY=1`, Node's built-in `fetch` and `https` connect directly and
ignore the other variables, so behind a wall their requests to outside hosts fail. With
it, they use the proxy in Node 24.0 and later and in Node 22.21 and later, with these
limits:

- Node before 22.21 ignores the variable.
- Node 24.0 to 24.4 sends `fetch` through the proxy, and not `https`.
- Bun's `node:https` ignores the variable.
- A program that passes an agent of its choice to `https` uses that agent's proxy
  setting, not the variable.
- A container that the agent starts with nested Docker gets `HTTP_PROXY`, `HTTPS_PROXY`
  and `NO_PROXY` from the docker command's configuration, and not `NODE_USE_ENV_PROXY`:
  pass `--env NODE_USE_ENV_PROXY=1` to `docker run`.

Behind a wall, in a run with a route to its caller or a run API, the proxy URL of each
session has a password of that session, `http://qory:<password>@qory-proxy:3128`. A
session with `SessionSpec.Build` set, one that builds an image, gets
`http://qory-proxy:3128` with no password, so no password can reach the image it builds.
It reaches the hosts the policy allows, but not `host.qory.invalid`, and its requests to
the run API get the forwarder's `403` `run_api_no_session`: the run API takes a request
only from the agent's container of the session that runs, with that session's
password.

A value that the server, the run, the machine or the harness passes for any of these
names is denied: see the contract's
[denied names](../contracts/forager/v1/README.md#variables).

## How it works

```
 the node                                              elsewhere
┌─────────────────────────────────────────────────────┐
│ qory run, outside the wall                          │
│   the gateway: policy ─▶ proxy ─▶ decides, dials ───┼──▶ the hosts the policy allows
│   events ─▶ <runs directory>/<id>/events.jsonl      │
│          └▶ events, signed ─────────────────────────┼──▶ the server: Qory Apiary
│   the session ─▶ the gateway's link: run, events    │
│      ▲ proxy      ▲ hooks       ▲ terminal          │
│══════╪════════════╪═════════════╪════ the wall ═════│
│  ┌───┴───┐   ┌────┴─────────────┴────────────────┐  │
│  │ relay │◀──│ the agent's container: your image │  │
│  └───────┘   │ no route · no resolver · not root │  │
│              └───────────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

- The agent's container is on a network with no route out.
- On the inside network, the relay is the one peer the agent's container reaches; the
  engine's host is not one.
- The relay copies a fixed port to the run's forwarder, opening every connection with the
  run's hop token, and decides nothing. It forwards no packet between its networks.
- Neither the relay nor the agent's container runs the image's health check.
- The agent's user has a name inside, so `whoami`, `git`, `ssh` and Node's
  `os.userInfo()` work. When the image's `/etc/passwd` has no line for the wall's uid,
  the wall binds a read-only copy of it with the line `qory:x:<uid>:<gid>::<home>:/bin/sh`
  added, where the home is the container's `HOME`, else `/`. `/etc/group` gets
  `qory:x:<gid>:` the same way. The name is `qory-<uid>` or `qory-<gid>` when the image
  already has a `qory`. The image's lines stay as they are. The setup, step and After
  containers get the same lines. There is no line for a wall user given by name or as a
  uid alone. See the contract's
  [wall section](../contracts/forager/v1/README.md#the-wall).
- With `SessionSpec.After`, once the runtime exits the session removes the agent's
  container and starts After's: a container of the same image on the same inside
  network, run as the same user with the same hardening and no health check, that
  binds the mount that holds the workspace and a new socket directory, and has a proxy
  URL with no password. It has no route to the caller. The session removes it when
  After ends, and `Close` and `Reap` find it by the run's label. `(*session.Run).RunAfter`
  starts the same container outside every session.
- The relay listens on the wall's inside network alone, on its one address in each of
  its subnets, and takes a connection only from an address in those subnets.
- So every connection is the proxy's to decide and record.
- The checkout and the composed home are each mounted at the same path as on the
  machine, except in an image a run's policy names by reference, where the checkout is
  at `/workspace` ([Images](#images)). The workspace is the working directory inside. The run's record is mounted
  read-only, from a runs directory outside every mount.
- The runtime, such as Claude Code, does not come from the image. The node installs it,
  and the wall mounts its folder read-only at `/qory/runtime/<runtime>`. See
  [the runtime's folder](#the-runtimes-folder).
- In a git worktree the repository's data lies in the main checkout; git inside the
  container works only with that directory mounted.
- Nothing else of the node is visible inside.
- No mount comes from a place a walled agent can change: no name on the way to it is
  looked up inside a writable mount of the run's, or of another walled run still going.
  See
  [no bind from a place an agent can change](#no-bind-from-a-place-an-agent-can-change).
- A mount that is, contains or lies inside one of Forager's files is no run,
  `mount_contains_forager_files`: the directory of `forager.yaml` with the access key
  secret, the programs Forager starts outside the wall, their configuration. See
  [Forager's files](#foragers-files).
- The session and the gateway, with the policy, the credentials and the access key
  secret, stay outside, on the node. The record is written from outside.

What every wall guarantees is in the contract's
[wall section](../contracts/forager/v1/README.md#the-wall). The
[conformance suite](../e2e/e2e.go) checks it from inside the container, in this
repository's CI.

## Turn it on

In `qory`, turn it on with a `wall` section, or with
`qory run --wall docker --image <image>`:

```yaml
wall:
  adapter: docker
  image: example.com/agent:1            # yours: your toolchain; the runtime is the node's
  env: [AGENT_LOG_LEVEL]                # names; the agent gets this one as LOG_LEVEL
```

## Start a walled run

You need:

- the `docker` command, with an engine behind it; for [nested Docker](#nested-docker),
  Docker Engine 28 or later;
- the latest release of [`qory`](https://github.com/qoryai/qory);
- an image of yours that contains your toolchain. The wall builds none. The image does
  not need the runtime: the wall mounts the folder the runtime is installed in on the
  node, read-only ([the runtime's folder](#the-runtimes-folder)).

A minimal image:

```dockerfile
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# The container runs as the node's user, who has no home in the image.
ENV HOME=/tmp
```

The model key stays outside the container: the proxy sets it on the requests to the
endpoint. Define it in `~/.config/qory/forager.yaml`:

```yaml
apiVersion: qory.dev/v1alpha1
gateway:
  credentials:
    model:
      env: ANTHROPIC_API_KEY
      format: anthropic-messages
      endpoint: https://api.anthropic.com
      auth: {scheme: header, header: x-api-key}
```

For a token from `claude setup-token`, set `env: CLAUDE_CODE_OAUTH_TOKEN` and
`auth: {scheme: bearer, oauth: true}`. See [model keys](credentials.md#model-keys).

The run's policy selects the key. Keep it outside the checkout:

```yaml
# ~/pong-policy.yaml
version: 1
egress:
  mode: enforce
  allow: [api.anthropic.com]
credentials:
  - name: model
```

```sh
docker build -t agent:1 .
cd your-checkout && qory harness compose
export ANTHROPIC_API_KEY=...
qory run --wall docker --image agent:1 --policy ~/pong-policy.yaml claude -- -p "Reply pong"
```

The run is recorded in its run directory, as without a wall: `events.jsonl` and
`output.log`, in the directory `qory` prints, under its state directory and outside the
checkout. `dev.qory.run.started` contains the wall and the image. The exit status is the
agent's.

### On Linux and on a Mac

The helper and the hooks differ by machine:

- **On Linux**, `qory` mounts itself into the container as the relay and the hook
  forwarder. The agent's hooks reach the session.
- **On a Mac**, the container cannot run the Mac's binary. Download the Linux archive of
  the same `qory` release, for your engine's architecture. Set `wall.helper` to that
  binary.

On a Mac, the hook socket does not cross the engine's virtual machine. So a walled run
there has the log, the egress record and the structured output, and no hook events.

## Configure it

One file on the node defines it: `~/.config/qory/forager.yaml`. It is never in a
repository, so a checkout cannot set what it runs under. With a `wall` section, a bare
`qory run` is walled:

```yaml
apiVersion: qory.dev/v1alpha1
gateway:
  egress:                       # what the agent may reach; without it, everything, recorded
    mode: enforce               # or observe: record everything, deny only what deny names
    allow: [api.anthropic.com, github.com, "*.githubusercontent.com"]
  server:                       # how the node reports; without it, files only
    url: https://apiary.example.com
    access_key_id: ak_f1xt0re000000000  # or QORY_ACCESS_KEY_ID in the environment
    apiary_public_key:                  # the pin; or QORY_APIARY_PUBLIC_KEY, as JSON
      - {alg: ed25519, public_key: <the server's public key>}   # enrolment writes it
wall:
  adapter: docker
  image: agent:1                # or --image
  env: [AGENT_LOG_LEVEL]        # names; the values come from qory run's environment
  user: "1000:1000"             # only where qory runs as root, which a wall refuses
  helper: /opt/qory/qory-linux  # only where qory is not a Linux build
  command: podman               # only for another command than docker
```

- `gateway.egress` is the policy when the server's run configuration holds none, and
  it narrows the server's when it holds one. See [the policy](policy.md).
- `gateway.server` defines Qory Apiary. See [the server](server.md).
- `wall.env` is the whole of the node's environment that goes in, by name: the
  machine's variables. The agent gets only a name that starts with `AGENT_`, without
  that prefix. A server's value of the same name wins over one, and `--env` does too.
  A model key goes in `gateway.credentials`, not here. See
  [variables](server.md#variables) and [credentials](credentials.md).

With `mode: observe`, and with no `gateway.egress`, [the guard](#the-guard) still
applies. The proxy denies a connection to the node itself, such as `localhost`, or to a
private network address, such as `10.0.0.5`, unless `gateway.egress.allow` lists the
host by name, not by a `*.` entry. When the server sends a policy, its `allow` must
match the host as well. No entry opens a link-local or cloud metadata address. The
runtime gets `403` with the line `qory: egress to <host>:<port> denied by the gateway:
…`, and the run's record has a `dev.qory.run.egress` with `decision: denied` and the
rule `wall:own-address`. For example, to reach a model endpoint at `models.corp.example`
on `10.0.0.5`, add `models.corp.example` to `allow`. Under `observe`, that entry changes
nothing for other hosts.

Two flags change one run:

| Flag                        | What it does                                     |
| --------------------------- | ------------------------------------------------ |
| `--wall none`               | Runs once without the wall                       |
| `--wall docker --image ...` | Runs once behind a wall, where `wall` is not set |

## The guard

In this section, an IPv6 address contains an IPv4 address in its last 32 bits in
`::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96` and `64:ff9b::/96`, and in bits 16 to 47 in
`2002::/16` (6to4). An address in `64:ff9b:1::/48` (local-use NAT64) contains one at
each of the four positions RFC 6052 defines for an IPv4 address after a prefix of 48,
56, 64 or 96 bits, and the guard refuses the address where any of the four would be
refused.

Behind a wall or behind a separate gateway, the proxy is guarded:

- It never dials link-local addresses, the cloud metadata service among them, or these
  cloud metadata addresses outside that range, whatever the allow list contains:
  - `100.100.100.200`, Alibaba Cloud ECS:
    <https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata>
  - `192.0.0.192`, Oracle Cloud Compute Classic:
    <https://docs.oracle.com/en/cloud/iaas-classic/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html>
  - `fd00:ec2::254`, AWS EC2 over IPv6:
    <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html>
  - `fd20:ce::254`, Google Compute Engine over IPv6:
    <https://docs.cloud.google.com/compute/docs/metadata/querying-metadata>
  - `168.63.129.16`, Azure WireServer:
    <https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16>
  - `fd00:ec2::23`, AWS EKS Pod Identity Agent over IPv6:
    <https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html>
  - `fd00:a9fe:a9fe::1`, Akamai (Linode) Metadata service over IPv6:
    <https://techdocs.akamai.com/cloud-computing/docs/access-the-metadata-service-api>
  - `fd00:42::42`, Scaleway Instance metadata API over IPv6:
    <https://www.scaleway.com/en/developers/api/instance/>

  It also refuses an IPv6 address that contains `100.100.100.200`, `192.0.0.192` or
  `168.63.129.16`.
- It dials the node itself, and a private network address in `10/8`, `172.16/12`,
  `192.168/16`, `100.64/10`, `0/8`, `198.18/15`, `240/4`, `fc00::/7` or `fec0::/10`,
  only for a host that an `egress.allow` entry of the node's policy lists by its name,
  and that the run's policy allows. A `*.` entry above that host is not enough, and an
  entry of a server's policy never opens the node or a private network address. The
  same holds for an IPv6 address that contains an IPv4 address of those ranges.

The node's policy is the one the command passes, `gateway.Config.Policy` in Go. In
`qory` it is the `gateway.egress` section of `~/.config/qory/forager.yaml`.

A model endpoint or MCP server on the node is reached through the proxy. The session
reaches it by the node's host name, listed in the node's policy's `egress`, as the
hosts file or a name server gives it; no search domain is added. `localhost` inside the
container is the container.

## From Go

A [`wall.Wall`](../wall/wall.go) in the spec starts the runtime in an enclosure. Its only
route out leads to the gateway's proxy.

- The session and the gateway, with the policy and the access key secret, stay outside.
- The run's record is read-only inside.
- The session asks the gateway for a walled run, with the machine's images. The run
  answer names the image the run starts in, the run's certificate authority, which the
  enclosure trusts, and the placeholders the enclosure gets in place of the gateway's
  credentials. The run's proxy secret stays outside the wall: the wall's relay gets a hop
  token, which the run's forwarder checks and replaces.

The Docker adapter uses the `docker` command, and whatever engine it reaches:

```go
run, err := session.Open(ctx, session.OpenSpec{
	RunsDir: runs,                                // the run directories, outside every mount
	Image:   "base",                              // the default: a name of Images, or a reference
	Images: []session.Image{                      // the machine's; a policy's image selects one by name
		{Name: "base", Ref: "example.com/agent:1"},   // yours: the toolchain
		{Name: "with-docker", Ref: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true},
	},
	Labels:  map[string]string{"issue": "77"},    // the caller's names for the run, in run.started and the run's registration
	Wall: &wall.Docker{
		Helper:    linuxBuild,                    // a static Linux build of this program
		RelayArgs: []string{"relay"},             // the mode of it that calls wall.Relay
		NestArgs:  []string{"nest"},              // the mode of it that calls wall.Nest
	},
	Gateway:   session.LocalGateway(g.LocalLink()), // the gateway on this machine, with the policy and the credentials
})
if err != nil {
	return err
}
res, err := run.Join(ctx, session.SessionSpec{
	Runtime: rt,
	RuntimeInstall: &session.RuntimeInstall{      // the folder on this machine, read-only inside
		Dir:     "/opt/runtimes/claude/2.1.320",
		Version: "2.1.320",
	},
	Command: "/opt/runtimes/claude/2.1.320/bin/claude", // /qory/runtime/claude/bin/claude inside
	Args:    []string{"-p", "Reply pong."},
	Env:     []string{"ANTHROPIC_API_KEY=" + key}, // under a wall, nothing else goes in
	Dir:     checkout,                            // the workspace and working directory
	Mounts:  []wall.Mount{{Path: home, ReadOnly: true}}, // what else of this machine it sees
	ForagerFiles: []string{configDir},            // the caller's files, which no mount may hold
	Limits:  wall.Limits{Memory: "8g", ShmSize: "2g"},  // what the agent may use: at most 8 GB of memory, 2 GB of /dev/shm; zero is the engine's default
	Timeout: 5 * time.Hour,                       // the runtime is stopped at it; session.exited says so
	Forwarder: []string{wall.HelperPath, "forward"},
	Exec:      []string{wall.HelperPath, "exec"},  // the mode of it that calls session.Exec
})
```

Every walled launch starts through `Exec`, the helper's `exec` mode, which calls
`os.Exit(session.Exec(os.Args[2:], os.Stderr))`. It unsets the runtime's declared,
reserved and denied variables and the node's denied ones that nothing sets, so a value
the image's `ENV` gives one never reaches the runtime, and neither does an empty one.
Then it starts the runtime as its child, passes on the signals that reach it, waits,
and sends the enclosure's peak memory and CPU time to the session (see
[the measure of the enclosure](#the-measure-of-the-enclosure)). A name Forager or the wall sets is never unset. One
exception limits this: in a session with nested Docker, `DOCKER_CONFIG` is never unset,
and a non-empty value, the image's included, takes the place of the wall's docker
configuration, as [Nested Docker](#nested-docker) says. A `Wall` needs an `Exec`.

A value with a line break, such as a key or a certificate, reaches the agent's
container, After's, the setup container's commands and the app container. Docker's
`--env-file` holds one line per variable, so the wall writes such values to a second
file, mode `0600`, beside the others in the run's private directory, and binds it
read-only at `/qory/env-lines`. The command then starts through the helper's `nest`
mode with `--env-lines`, which sets them and executes the command in its place. Such a
value needs `NestArgs`, and the wall's user must be Forager's user: the file has mode
`0600`. A wall whose user is given as another uid, in numbers, refuses such a value
before the container starts; a user given by name is not checked. The step container has no helper and refuses such a value.

Sizes are written the way Docker writes them: a number, and optionally `b`, `k`, `m` or
`g`, in either case. A number alone is bytes. So `8g` is 8 GB. `8GB` or `8GiB` is
refused.

### The relay to a separate gateway

Behind a `session.RemoteGateway` the gateway's proxy is on another machine, at the
gateway's one address, the run key's `gateway_url`. The relay still reaches the run's
forwarder, on the address the enclosure names, as on one machine, and the forwarder
carries every connection to the gateway over TLS 1.3. The forwarder checks the chain
for the host name of the gateway's URL with the trust in `RemoteGateway.TLS`: the
system's roots, or the authorities of its CA file, and its pin when one is set.

- The relay opens every connection with `QORY-RELAY` and a hop secret the session makes
  for the run's forwarder alone, 256 bits from the system's random source. It is the
  value the wall's relay is given, `wall.Launch.ProxyToken`, and so the one in the
  relay's environment file.
- The forwarder reads the hop secret first, compares it in constant time, takes it off,
  and closes a connection without it unanswered: whoever else reaches the forwarder's
  address, another container of the engine or a process of the machine, reaches nothing.
- It then opens the connection to the gateway, which proves on it that it holds a key
  the run key names (`QORY-BIND`, `QORY-BOUND`), and only then sends `QORY-RELAY` and
  the run key inside TLS, before what the relay sent.
- So the run key is in no file of the wall's and never leaves the machine outside TLS,
  and the hop secret opens nothing at the gateway.
- While the gateway cannot be reached, the forwarder keeps the relay's connection open,
  writes nothing to it, and dials the gateway again for up to 120 seconds; after them it
  closes the connection. See
  [the session behind a separate gateway](go.md#the-session-behind-a-separate-gateway).

On one machine the relay opens every connection with a hop token in the same way, and the
forwarder opens the gateway's proxy on loopback with the run's proxy secret, which the
wall never gets, before what the relay sent.

### Step containers and the engine

A step container runs with `--security-opt seccomp=builtin`: the engine's built-in
seccomp profile, whatever profile the daemon sets for other containers. With no
capability, a process in it cannot call `mount` or `unshare`, so a step cannot mount
over its read-only places. Before the first step of a run, the wall asks the engine with
`docker info`. When the wall's command is not `docker`, such as `podman` or `nerdctl`,
it refuses the step with `Use the docker command for a run with steps: the wall's command
is podman.`, since the check reads Docker's engine information only. It refuses the step
with `Run steps on an engine with seccomp on and a default runtime that steps support.`
and the cause on a second line, when:

- the engine reports no seccomp in `SecurityOptions`, as on a kernel without it, where
  the engine runs the container with no profile;
- the engine's `DefaultRuntime`, under which every step runs, is not listed in
  `default_runtimes` of `wall/step-runtimes.json`: `runc`, `io.containerd.runc.v2` and
  `crun`. The second line lists them. A runtime that applies the seccomp profile as
  these do joins the list there, with no code change.

When the run's runtime, such as `runsc`, is in neither `default_runtimes` nor
`run_runtimes` (`sysbox-runc`), the wall refuses the step with `Run steps in an image
with a runtime that steps support.` and, on a second line, the runtimes of both lists.
The session refuses such a run's step first.

The same `docker info` reads `DockerRootDir`, the folder where the engine keeps the
containers' writable layers. When it is a folder on this machine, `StepDataDir` returns
it, and the session keeps 1 GiB free on its disk while a step runs. On Docker Desktop and
with a remote daemon, the folder is on the daemon's disk, not this machine's, and is
missing here: `StepDataDir` returns `""` and that disk has no floor.

### Step containers and the relay's restart

A step container of `(*session.Run).RunStep`, and a setup container started with
`SetupSpec.Unprivileged`, reach the gateway through the same relay. From before such a
container starts until the next join, `RunAfter` or setup without `Unprivileged`, the run's
forwarder marks every connection of the relay: on one machine it opens the gateway's
proxy with `QORY-UNPRIVILEGED` and the proxy secret, and behind a separate gateway it
sends `QORY-UNPRIVILEGED` and the run key inside TLS. The proxy applies the run's allow
list to each request on a marked connection and records it, but sets no credential,
reaches no tool and returns `403` `unprivileged` for the run API. The one exception is a
credential with `steps: "read"`: the proxy sets it on an exact `GET` or `HEAD` to its
hosts and paths, and returns `403` for any other method but `TRACE` and `TRACK`, which
get `405`, or a method-override header, to its hosts
([package sources for steps](credentials.md#package-sources-for-steps)).

A request a step container sent may still sit in the relay when the step ends. So the
join or setup that ends the marking first sets a new hop token in the forwarder, in the
same step as the end of the marking, then removes the relay with `docker rm --force` and
starts it again with the new token. A connection with the old token is closed at the
forwarder unanswered; one the forwarder took before the swap keeps its mark. Steps that
follow one another share one restart.

The step container itself is a container of the run's image on the inside network, under
the engine's default runtime, as the wall's user with every capability dropped and
`no-new-privileges`, no hook socket, no nested Docker daemon and no token. In a run with
nested Docker it has no root and no store volume. The Docker adapter creates it with `docker create`, attaches
with `docker start --attach`, stops it with `docker stop -t 5`, reads its exit status and
`OOMKilled` with `docker inspect`, and removes it with `docker rm --force`.

### Forager's files

A walled run refuses a mount, or the workspace, that is, contains or lies inside one of
Forager's files. Such a join returns a `*session.Refusal` with the code
`mount_contains_forager_files`, and `Names` holds the mount, then Forager's file. The
check comes at the join, after the join request and before anything starts, and the
join's `dev.qory.session.exited` has the code as its reason.
An agent that changes a program Forager starts outside the wall, or reads the access
key secret, has left the wall. The check covers `SessionSpec.Mounts` and the workspace; the run
directory and the hook socket's directory, which the session shows the enclosure itself,
are the run's, and lie in Forager's files. Forager's files are:

- `SessionSpec.ForagerFiles`, the absolute paths the caller lists as Forager's files. `qory`
  lists the directory of `forager.yaml`, with the access key secret.
- The gateway's files, which it hands the session with its local link,
  `link.Local.Files`, each with what it is:
  - the directory of every credential program and every tool program the machine
    defines, found in `PATH` as the gateway starts it, and the directory of the file a
    link to one leads to. A program's neighbours, an interpreter or a module, are
    covered with it;
  - the file a credential with `File` is read from;
  - the private directories of the tools' sockets, this run's and every other run's on
    the machine, which are made in the system's temporary directory when the tools
    start: a mount that contains that directory is refused, whether or not the run has
    tools;
  - the gateway's link directory, the pattern of every gateway's, the gateway's
    directory, `gateway.Config.Dir`, and where it keeps the runs' records.
- The private directories in the system's temporary directory where every run on the
  machine makes its record socket, `qory-run-*`, and where the Docker wall writes a
  run's environment files, `qory-wall-*`, the relay's with the hop token among them.
- The private directories in the system's temporary directory where every gateway on the
  machine makes its link's socket, `qory-link-*`, for a session in another process; a
  session in the same process as the gateway reaches it in memory, never by that path
  (see [the gateway's link](../contracts/forager/v1/README.md#the-gateways-link)).
- A wall's files, when it implements `wall.Filer`. For `wall.Docker` they are the
  directory of the `docker` command, the directory of the helper, the command's
  configuration directory, `DOCKER_CONFIG` or `~/.docker`, and `CertsDir`,
  `/etc/docker/certs.d` by default, where a certificate an agent wrote would be one the
  engine trusts for a registry.
- `OpenSpec.RunsDir`, where the run directories are made. Its default, `.qory/runs` in the
  workspace, lies inside the workspace, so a walled run passes one outside it.
- The session's registry of walled runs, `$XDG_STATE_HOME/qory-forager/walled`, else
  `~/.local/state/qory-forager/walled`.
- The runtime's installed folder, `SessionSpec.RuntimeInstall.Dir`, which the enclosure
  binds read-only at `/qory/runtime/<runtime>` and nowhere else
  ([the runtime's folder](#the-runtimes-folder)).

Both sides are resolved through symbolic links, a part that does not exist yet through
its nearest parent that does, and a link whose target does not exist yet through that
target. A path that cannot be resolved, such as one through a directory Forager
cannot search, is no run, with a plain error. The check runs again just before the
enclosure binds the mounts.

The filesystem judges what exists: two directories are the same when they are one file,
by device and inode. So on a disk that ignores case, as a Mac's does by default,
`/USERS/USER` is `/Users/user`, and a bind mount is the directory it shows. A part that
does not exist yet is compared by name, regardless of case. The comparison is by whole
path components: `/a/bc` does not lie inside `/a/b`. `session.Overlap(mount, path)`
returns how two paths stand: `is`, `contains`, `lies inside`, or empty, also for a path
it cannot resolve. A caller uses it to word its message.

### No bind from a place an agent can change

An engine looks up every name of a bind's source path again when it binds it, links
included. A check of the path before cannot hold when a name is looked up in a
directory an agent can write: the agent swaps a link in after the check. So no name on
the way to a walled run's bind source is looked up in a writable bind, the run's or
another walled run's still going, or in a directory inside one. A bind's root is looked
up in its parent, so two binds of one root are allowed.

- **One bind for the workspace.** The enclosure binds the outermost of the places the
  run lists, `SessionSpec.Mounts` and the workspace, each once. The workspace is the working
  directory inside (`--workdir` for Docker), reached through the mount that holds it.
  `qory` passes the checkout's root as a mount and the current directory as `Dir`:
  one bind, the checkout's root, and the working directory below it. A workspace that no
  mount holds is bound at the same path as on the machine, writable, or read-only for a
  session with `SessionSpec.WorkspaceReadOnly`. The session passes
  every bind to the enclosure, each path clean, and the working directory lies in one of
  them, by its names, or the run fails; `wall.Docker` binds nothing of the caller's the
  launch does not list, and refuses a launch whose `Dir` no mount holds.
- **Nested places.** Each mount has a place inside: its `Target`, or else its path on
  this machine. A mount, or the workspace, inside another one of the same mode, by
  their paths on this machine, is reached through the outer one, which alone is bound,
  when neither has a `Target`. One inside another of the other mode is no run,
  `mount_mode_conflict`, and `Names` contains the inner path, then the outer one. Its
  sentence reads: "the mount /work/vendor (read-only) lies inside the mount /work
  (writable): a part of a writable mount can't be read-only". When the outer place is
  the workspace, the sentence has "place" in place of "mount". A writable place inside a read-only one
  is refused the same way, and so are two places of one path in both modes.
- **Mounts at a target.** Set `SessionSpec.Mounts[].Target` to show a mount at another
  place inside, such as a composed home at `/var/lib/agent-home`. A `Target` is an
  absolute, clean path with no comma, double quote or newline. It is, contains and lies
  inside none of `/qory`, `/var/lib/docker`, `/proc`, `/sys`, `/dev`, `/etc/hosts`,
  `/etc/hostname`, `/etc/resolv.conf` and `/sbin/docker-init`, so it is neither `/`,
  `/etc` nor `/sbin`. A `Target` that breaks these rules fails the join with an error
  that starts with the fix. A mount with a `Target` is always bound, never reached
  through another bind, and its path on this machine is, contains and
  lies inside no other place's: of the other mode that is `mount_mode_conflict`,
  otherwise `mount_target_conflict`.

  When one of two places has a `Target`, they nest by their places inside:
  - A read-only place may lie one name inside a writable one, such as a read-only
    `/var/lib/agent-home/hooks.json` in a writable `/var/lib/agent-home`. It may lie
    deeper only when each directory between them is a read-only place. Otherwise it is
    `mount_mode_conflict`: the agent could rename a directory of the writable place, and
    the bind would move with it.
  - A writable place inside a read-only one is `mount_mode_conflict`.
  - Two places at one place inside, and a `Target` that is, contains or lies inside the
    workspace inside or the session's directory, are `mount_target_conflict`. For a run
    whose image is named by its reference, the workspace inside is `/workspace`.

  Under nested Docker, the filter on the inner daemon's socket keeps these rules for the
  containers the agent starts: see [Nested Docker](#nested-docker).
- **Links on the way to a target.** The engine follows a symbolic link when it binds,
  so a link could move a bind over another mount or over `/qory`:
  - A symbolic link on this machine among the names from a place's path down to a place
    inside it, of either mode, is `mount_target_conflict`, at the join and again before
    the wall step. Such a link can be one that an agent of an earlier session wrote,
    such as `/srv/runs/r1/agent-home/hooks.json`. The names below a nearer place are
    checked from that place's path.
  - `wall.Docker` reads each name from `/` down to each `Target` in the image, and a
    symbolic link fails the session before the agent's container is made, such as
    `/lib64/agent-home` in an image where `/lib64` links to `lib`. A name inside another
    mount's place inside is not read from the image.
- **The image rename check.** For a read-only mount with a `Target`, `wall.Docker` fails
  the session when the agent can rename a directory of the image on the way to the
  outermost mount whose place inside contains the target, such as `/x` owned by uid
  1000 above a read-only `/x/y/conf`: the agent could rename `/x/y`, and the bind moves
  with it. The agent can rename in a directory it owns, whatever the mode, and in one
  its group or the others may write, unless the directory has the sticky bit and the
  agent does not own the next name. For a wall's user that is a uid with no group, the
  engine adds the groups that the image's `/etc/group` lists for it, so a directory any group
  may write counts. For a wall's user that is a name, or a uid other than the
  session's, a directory that a user other than root owns, or that its group or the
  others may write, counts. A directory the wall makes for the transcript directory,
  such as `~/.claude`, counts too: it is the agent's, mode `0700`. The parent of the
  outermost place is not checked, since its entry for the place is a mount point, which
  no rename moves. The check does not read `/`, so an image whose `/` the agent's user
  can write passes it.
- **The order of binds.** The session lists the binds in the order of their places
  inside, fewer names first, so a bind comes after the one whose place inside contains
  it.
- **Places through a link.** A mount, or the workspace, of either mode, whose path goes
  through a link inside a writable place of the run's, and that does not resolve into
  that place, is no run, `mount_through_link`: the agent that writes the link would
  choose the directory of this machine that is bound. `Names` holds the place as
  passed, the link, absolute and clean, and the writable place as passed. The link is
  the last one inside the writable place on the way to the place, the one that leads
  out of it. Its sentence reads: "List the path that /work/home resolves to, in place
  of /work/home. /work/home is reached through the link /work/home inside /work, which
  a walled agent can change". A
  place whose link leads back into the writable place lies inside it and is reached
  through it, and nothing is bound through the link. A link on the way to a place that
  lies inside no writable place of the run's is followed by the engine as it binds.

  The same holds of a link inside a place of `SessionSpec.Written`, the places the caller
  records as written by walled runs, though no walled run that wrote it is still
  going: `Names` holds the place, the link and the written place as passed. Its
  sentence reads: "List the path that /code/repo/.claude/worktrees/wt resolves to, in
  place of /code/repo/.claude/worktrees/wt. /code/repo/.claude/worktrees/wt is reached
  through the link /code/repo/.claude/worktrees/wt inside /code/repo, which a walled
  agent can change".
- **Forager's files.** A writable place that contains a directory a name on the way
  to one of Forager's files is looked up in, such as a runs directory that is a link
  inside the checkout, is `mount_contains_forager_files`: the agent could point the link
  elsewhere.
- **The run directory.** The runs directory is one of Forager's files, so the run
  directory lies inside no place the run lists. Of the run directory, only the
  directory of the session that runs, `sessions/<n>/`, is bound, read-only, to that
  session's enclosure: the agent reads no record and no file of another session. For a
  runtime whose descriptor has `resume`, such as Claude Code or Codex, the session also
  makes `transcripts/<n>/`, mode `0700`, which is bound writable at `resume.prefix`
  inside, `~/.claude/projects/` for Claude Code, so the session reads the transcript
  and restores a paused run's there. An absolute `resume.prefix`, such as
  `${CODEX_HOME}/sessions/` with `CODEX_HOME` set in the launch, inside a writable
  mount's place inside gets no bind: the session reads the transcript in that mount on
  this machine. Inside a read-only mount's place, the runtime starts without a resume,
  and the session writes one line on `stderr`. The session reads only the file of
  `resume.path`, such as `<slug>/<session id>.jsonl`, or the one file its `*` pattern
  matches, under a session id of 1 to 128 letters, digits, `-` or `_` that starts with
  a letter or digit and matches no other of the run or below `resume.prefix` in all
  but case: a regular file with one
  link and at most 64 MiB, with no symbolic link on its path. For a planted link, FIFO, hard link or larger
  file it reads nothing and writes one line on `stderr`. `~` is `HOME` of the launch,
  else of the image, else the home of the wall's user in the image's `/etc/passwd`, or
  root's with nested Docker, else `/`; a home where `~/.claude/projects` overlaps a
  mount fails the session. With nested Docker the agent runs as the wall's user under
  that home, so set `HOME` in an image whose root's home is mode `0700`, as in
  docker:dind. `wall.Docker` binds no transcript directory, and the session starts
  the runtime without the descriptor's `resume.args`, such as Claude Code without
  `--resume`, and writes one line on `stderr` that starts with the fix, when the
  transcript's place is or lies inside `/qory`, when the wall's user is not the
  session's uid, when a directory from `/` down to the transcript's place, such as `~`,
  `~/.claude` or `~/.claude/projects`, is a symbolic link or no directory in the image,
  or when the agent's user cannot search a directory on the way. When the image has no
  `~/.claude`, `wall.Docker` creates the agent's container, writes `~/.claude` into it,
  mode `0700` and owned by the agent's user and group, and then starts it, so Claude
  Code can make `~/.claude/session-env` beside the bind. A `~/.claude` of the image's
  keeps its owner and mode. A bind
  that is, holds or lies inside another walled run's run directory, whatever its mode,
  is `mount_shared_with_run`.
- **The wall's extra binds.** For `wall.Docker` they are the helper, read-only, the hook
  socket's directory, writable, the session's transcript directory, writable, and,
  read-only, the private directory that contains the
  run's environment files, the copies of the machine's CPU files and, with a CA, the
  `ca-bundle.pem` and the copies of the trust stores the enclosure binds. A
  wall, and its enclosure, lists them through `wall.Binder`. The session lists the
  wall's in the registry when the run starts, the directories it makes later as their
  patterns, `wall.TempDirs()` and the pattern of the runs' socket directories, and the
  enclosure's, made by then, just before it binds them. A pattern stands for the
  directories its session makes; two sessions' patterns never conflict.
- **Other walled runs.** The session keeps a registry of the walled runs still going on the
  machine, per user, in `$XDG_STATE_HOME/qory-forager/walled`, else
  `~/.local/state/qory-forager/walled`: a directory of the user's, 0700, which the session
  refuses when it is anything else. Each run holds a file there, named by its run id, with
  its process id and its binds: each as the run passed it, as it resolved, the entries its
  names are looked up as, whether it is writable, and what it is when it is not a place,
  the run directory, the helper or a directory of Forager's, and whether it is a
  pattern, and, for a wall in a container engine, the engine: the command, the variables
  that select it, a password in an address left out, whether that selection is pinned, and
  the engine's id. The selection is pinned by the variables the command reads. For the
  command named podman, it is pinned when `CONTAINER_HOST` or `CONTAINER_CONNECTION` is
  set and recorded, and unpinned otherwise. For any other command, it is pinned when
  `DOCKER_HOST` or `DOCKER_CONTEXT` is set and recorded; with neither set, the entry pins
  the context the command shows and `DOCKER_CONFIG`, else `~/.docker`, so a later
  `docker context use` does not change the engine asked, and a command whose
  `context show` fails is unpinned. A variable of the other kind stays recorded and never
  pins. The command named podman is asked by its pinned selection when it gave no id. A
  command other than podman is asked by its id, through its pinned selection, and one that
  gave no id is no answer: podman installed under another name reads no `DOCKER_HOST`, and
  every Docker engine gives an id. An address that cannot be read is left out whole and
  leaves the selection unpinned, and then neither the context nor the id is asked. Every
  engine command of the run's, and the agent's container, runs with the recorded
  selection in place of the session's, so the engine recorded is the one the run uses;
  with an address left out, they run with the session's environment. An engine that
  gives no id as the run starts is asked again through the recorded selection once the
  enclosure is prepared, and its answer goes in the entry. The run holds the file locked
  until it ends, and the file stays when the wall could not be removed. An entry is live
  while its session holds it, or while a container labelled `dev.qory.run=<id>` exists,
  in any state, on the engine the entry records: an agent killed with its session keeps
  its binds. The session asks that engine, with the recorded variables, for its id, when
  one is recorded, and then
  `<command> ps --all --quiet --filter label=dev.qory.run=<id>`, and removes an entry
  whose engine holds no such container. For an entry whose lock is free, a run that cannot
  ask, whose engine fails or answers with another id, whose entry records no id for a
  command other than podman, or neither a pinned selection nor an id for podman, or that
  reads an entry that records no engine or cannot be read, is no run,
  `engine_unreachable`, with the earlier run's id and then the absolute path of its entry
  in `Names`: "The check for a container of the walled run <id> failed, so this run
  does not start: <the error>". Under the registry's lock, a run reads the entries,
  checks its binds against them and adds its entry, so two runs that start together are
  checked one after the other. A run is no run, `mount_shared_with_run`,
  when one of its binds lies inside a writable bind of another run's or is reached
  through one, or when one of its writable binds holds a bind of another run's or a
  directory a name on the way to one is looked up in. Two runs that bind the same root,
  both writable, run side by side, and two read-only binds never conflict. `Names` holds
  this run's path, the other run's id and the other run's path, as each run passed it. A
  place of this run's that lies inside a writable directory among another run's extra
  binds is refused too. A bind of another run's, or a directory on the way to it, that
  is gone is compared by its names, like a part that does not exist yet; any other
  failure to resolve one stops the run. Its sentence reads: "the mount /work/sub
  (writable) lies inside the writable bind /work of the walled run
  0199f0e2-7c1a-7d3e-8b9a-0123456789ab, which is still going: a walled agent of that run
  can change it".

  A run whose helper, another directory of Forager's it binds, or the runtime's installed
  folder lies inside a writable bind of another run's, or is reached through one, fails
  with a plain error: "Forager's helper /work/bin/qory lies inside the writable bind
  /work of the walled run 0199f0e2-7c1a-7d3e-8b9a-0123456789ab, which is still going: a
  walled agent of that run can change it", "Forager's directory …" for a directory, or
  "the runtime's installed folder …" for the runtime's folder.

  The check of the run directory and of Forager's directories comes at the open, before
  the gateway is contacted, and the check of a session's places at its join. The run
  leaves the registry when it closes, however it ends, unless a session's wall could not
  be removed or the close could not remove the run's wall. After a session's wall could
  not be removed, the run's entry keeps that session's places, and a later join returns
  "Open a new run. The wall of session 1 could not be removed and may still run, so this
  run takes no more sessions."
  After the close could not remove the run's wall, the run's entry stays as it was at
  the close, with its places.

  `session.RunsBinding(ctx, d, p)` reads the registry, under its lock, for a caller that
  removes or reuses a place p, an absolute path: it returns each walled run still going,
  by the same rule, one of whose writable binds overlaps p, as a `session.WalledRun` of
  the run's id and the absolute path of its entry. A bind overlaps p when it is p, holds
  p or lies inside p, so a run that binds only `p/.git` counts, and when a name on the
  way to p is looked up in it, or a name on the way to it is looked up in p. The paths
  are compared as written and as resolved through links, either side resolved now, so a
  link on neither side hides an overlap; p is resolved as the filesystem resolves it, a
  `..` after a link from the link's target. A session's directory in the run directory
  is bound read-only, so a run whose run directory alone overlaps p is not returned. The answer holds when the
  read returns: a caller that removes or reuses p on it holds a lock that the runs it
  starts on p wait for, from the check to the action. A read-only bind does not count,
  and the read asks after an entry only when one of its writable binds overlaps p, or
  one cannot be resolved now. It removes the entries of those runs that are over, as a
  run that starts does, is `engine_unreachable`, with the same `Names`, when it cannot
  ask, or cannot read an entry whose lock is free, with `EntryUnreadable` set on the
  refusal for that, in the sentence "The check for a container of the walled run <id>
  failed, so the run counts as still going: <the error>", and is a plain error for a
  relative p. It asks an engine through d, the caller's `*wall.Docker`, by
  `(*wall.Docker).RunContainersExist`, as a run asks through its wall when that is a
  `*wall.Docker`; a nil d, like a run behind another wall, asks as
  `wall.RunContainersExist` does, the method of a Docker with no field set.

A refusal's first name is always a `SessionSpec.Mounts` path or `Dir`, exactly as passed, and
the run directory is named by `OpenSpec.RunsDir`. Every check runs again just before the
enclosure binds the mounts, with the wall's extra binds, and the run's entry is updated.
A place that resolves otherwise than at the start, or whose names are looked up in other
directories, fails the run, with a sentence that says which.

So no name on the way to a bind source is looked up in a place a walled agent of this
user's can write. A process outside every wall, the user's or another user's, can still
change a path between the last check and the bind.

### No file read from a place an agent can write

Claude Code's runtime reads the settings file passed with `--settings` as the run
starts, and copies it into the session's directory, `sessions/<n>/` in the run
directory, with Forager's hooks added. The session
refuses that file when it lies in a place a walled run can write, so no walled run
chooses what a later run is given:

- the places the caller lists in `SessionSpec.Written`, the workspaces and the writable mounts
  of the walled runs it starts, with or without a wall for this run;
- the writable binds of the other walled runs of this user's in the registry, by the
  paths they resolved to, with or without a wall for this run. An entry whose session is
  gone counts too, until a walled run finds its containers gone and removes it;
- behind a wall, the workspace, read-only or not, and this run's writable binds: the
  writable mounts, the mount that holds the workspace among them when it is writable,
  the wall's writable binds and the folder of the run's setup container.

A path with a `..` name is refused first, "the path has a ".." part": the system applies `..`
after the link before it, so the path made clean would name another file than the one
opened. Otherwise the path is made absolute once, and that one path is checked and
opened. A file is refused when its path, absolute and clean or resolved through every
link, is or lies inside such a place, the place taken as given and resolved, by whole
names and regardless of case; when a name on the way to it is looked up inside such a
place; when its last part is a link; and when it is not a regular file. The file is then
opened without following a link as its last part, and read only when it is a regular
file of at most 1 MiB and the same file as the one its path resolved to when it was
checked, or the run is refused with "that file changed while it was checked". A refusal
stops the run before the runtime starts, with the session's error, which starts with the
fix, such as "runtime claude: Move /work/launch-settings.json to a directory no walled run
writes, or pass the settings as a JSON object. This launch passes --settings
/work/launch-settings.json, which lies in /work, a place a walled run can write, so the
run does not start." The other refusals of a settings file take the forms of the
`--mcp-config` file's, and settings that are no JSON object get "Make the file
/a/settings.json a JSON object." before the reason.
Settings passed as a document, `--settings '{…}'`, are no file and are not checked.
Claude Code reads only the last `--settings` it is passed, and the session checks only
the first, so a launch that passes `--settings` more than once does not start, walled or
not: "Pass one --settings file. This launch passes --settings more than once, and Claude
Code reads only the last one, so the run does not start." The places are worked out only
when a file is to be read: a run that passes none does not read the registry for them.

A walled launch's `--mcp-config`, `--agents`, `--plugin-dir`, `--plugin-dir-no-mcp` and
`--add-dir` are checked too, against the same places, before the settings are read. An
unwalled launch passes them unchecked.

- **Which words are values.** Every value is listed as Claude Code's parser takes it:
  the word after the flag, whatever it is, the part after `=` of `--flag=value`, and for
  `--mcp-config` and `--add-dir` every further word up to one that starts with `-` and is
  longer than one character. The list ends at a `--`, unless the word before that `--`
  starts with `-` and is not a `--name=value` word: that option may take the `--` as its
  value, so the words after it are listed too.
- **JSON passes unchanged.** Only JSON's white space, space, tab, newline and carriage
  return, is taken off a value before it is judged. An `--mcp-config` value that is then
  JSON is servers, not a path, unless it is `null`, `false`, `""`, or a number that is
  0 or does not fit a 64-bit float, such as `1e400`. An `--agents` value that then
  starts with `{`, or is JSON other than `null`, is agents, not a path. Every other
  value is a path, so a value that starts with other white space, such as a no-break
  space, `1e400` for `--mcp-config` and `null` for `--agents` are refused as relative
  paths.
- **Path rules.** Every other value is a path. A value that starts with `~` is refused:
  "Replace ~/ref with an absolute path. This launch passes --add-dir ~/ref, and inside
  the wall ~ is the home of the wall's user, which Forager cannot check, so the run does
  not start." A relative value is refused, because Claude Code reads it from the
  workspace: "Replace mcp.json with an absolute path outside the workspace. This launch
  passes --mcp-config mcp.json, a relative path that Claude Code reads from the
  workspace, which a walled run can write, so the run does not start." A value with a
  `..` part is refused: "Pass the path /a/../b.json without "..". This launch passes
  --mcp-config /a/../b.json, and the path has a ".." part, so the run does not start."
  A text shows a value of `--mcp-config`, `--agents` or `--settings` that contains `{`
  or `[`, or starts with white space or a format character such as U+FEFF, as `(an
  --mcp-config value)`, `(an --agents value)` or `(a --settings value)`, because such a
  value may be JSON with a token in it. The reason after "failed:" is then `it is no
  file`, `it cannot be read` or `it is no JSON object`. For `--settings` this holds in
  an unwalled launch too.
- **`--mcp-config` and `--agents` files** are checked and read as the settings file is,
  and Claude Code is passed a copy in the session's directory, `mcp-config-<n>.json` or
  `agents-<n>.json`, numbered from 1 in the order the files appear. For a run whose
  workspace is at `/workspace` inside, a copy that is JSON has every string written as
  the enclosure sees it. A file in such a place is refused: "Move /work/mcp.json to a
  directory no walled run can write, or pass the servers as a JSON string. This launch
  passes --mcp-config /work/mcp.json, which lies in /work, a place a walled run can
  write, so the run does not start." A file whose path is looked up in such a place
  gets the text with "is reached through /work", and the fix for an `--agents` file
  ends "or pass the agents as a JSON object." The text for a file refused by the read
  shows the reason after the fix, such as "Pass the path of the file that /a/mcp.json
  links to. This launch passes --mcp-config /a/mcp.json, and that file is a link, so
  the run does not start." The other fixes are "Pass a --mcp-config path to a regular
  file.", "Pass a --mcp-config file of at most 1048576 bytes (1 MiB)." and "Start the run
  again when no process is writing /a/mcp.json." No copy is written before every value has
  passed.
- **`--plugin-dir` and `--plugin-dir-no-mcp` directories** may not lie in, be reached
  through, or contain such a place, by whole names and regardless of case: "Move the
  plugin /home/p to a directory no walled run writes. This launch passes --plugin-dir
  /home/p, and that directory contains /home/p/work, which a walled run can write, so
  the run does not start." Every entry under the directory is then read without
  following a link as it is read, and the check stops after 10,000 entries: "Pass a
  smaller plugin directory. This launch passes --plugin-dir /home/p, which has more than
  10,000 entries, the most Forager checks, so the run does not start."
  - A link must not lead into such a place: "Replace the link /home/p/skills/x with a
    copy, or move what it leads to out of /work. This launch passes --plugin-dir
    /home/p, and that link leads into /work, which a walled run can write, so the run
    does not start." A link whose path goes through such a place says so: "Replace the
    link /home/p/skills/x with a copy, or point it at a path that does not go through
    /work. This launch passes --plugin-dir /home/p, and that link leads through /work,
    which a walled run can write, so the run does not start."
  - A link to a directory is checked as the directory is: "Replace the link
    /home/p/skills/x with a copy, or link to a directory with no place a walled run
    writes. This launch passes --plugin-dir /home/p, and that link leads to
    /h/other, and /h/other contains /h/other/work, which a walled run can write, so the
    run does not start." The entries under the directory it leads to are read the same
    way. Each directory is read once, by its device and inode: one reached again,
    through a link or as an entry, counts as one entry and is not read again.
  - For a run whose workspace is at `/workspace` inside, a link whose path, followed a
    name at a time on this machine, reaches `/workspace` is refused the same way, with
    `/workspace` as the place. So is a value whose path reaches `/workspace`, before
    Forager checks the path on this machine: "Move the plugin /workspace/plug to a
    directory no walled run writes. This launch passes --plugin-dir /workspace/plug,
    and that directory lies in /workspace, which a walled run can write, so the run
    does not start." For a value whose name ends in `.zip`, the text says "that file" in
    place of "that directory". Forager follows at most 40 links on the way, counting
    them itself, so the limit is the same on Linux and macOS. A link past it is refused
    with the reason: "Replace the link /home/p/skills/x with a copy, or point it at a
    path with fewer links. The check of --plugin-dir /home/p failed: /home/p/skills/x:
    more than 40 links, the most Forager follows". A value past it gets "Pass a
    --plugin-dir path with fewer links." before the same reason.
  - A regular file, or a file a link leads to, with more than one name is refused:
    "Replace /home/p/agents/a.md with a copy that has one name. This launch passes
    --plugin-dir /home/p, and that file has more than one hard link, so a walled run
    could change it under another name, and the run does not start."
  - A value that is no directory, a `.zip` say, is checked as a file: it must not lie
    in or be reached through such a place, must be no link, a regular file, and have
    one name. A link gets "Pass the path of the file that /home/link.zip links to.",
    and any other file that is not a regular one "Pass a --plugin-dir path to a
    directory or a regular file.", each before the reason.
- **`--add-dir` directories** are checked as `--plugin-dir`'s, with the entries read
  only at `<dir>/.claude`, and under it, and at `<dir>/CLAUDE.md`: "Remove --add-dir
  /work/ref, or add a directory no walled run writes. This launch passes --add-dir
  /work/ref, and that directory lies in /work, which a walled run can write, so the run
  does not start." A directory in a read-only mount passes. A link under `.claude`, or
  `.claude` itself, that leads back to the directory reads all of the directory. Claude
  Code adds only a directory, so a value that exists and is no directory, or a link to
  such a value, is refused after the `/workspace` check: "Pass an --add-dir path to a
  directory. This launch passes --add-dir /home/notes.md, and that file is not a
  directory, so the run does not start." A value that does not exist, or a link that
  leads nowhere, gets the text for any other reason.
- **Any other reason**, a file that does not exist say, is a fix, then the flag, the
  value and the reason: "runtime claude: Pass a --mcp-config path that exists on this
  machine. The check of --mcp-config /a/mcp.json failed: stat /a/mcp.json: no such file
  or directory". A path the check had no permission for gets "Give the user that runs
  Forager access to /a/mcp.json, or pass another --mcp-config path.", and any other
  error "Fix the error at the end of this message, or pass another --mcp-config path."

A refusal stops the session before the wall starts the agent's container, with the
prefix `runtime claude: `.
Claude Code also loads plugin directories named in `CLAUDE_CODE_PLUGIN_DIRS`,
adds the directories named in `CLAUDE_RELAUNCH_SESSION_ADD_DIRS`, and reads plugins or
settings from `CLAUDE_CODE_PLUGIN_SEED_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR` and
`CLAUDE_CODE_MANAGED_SETTINGS_PATH`. The Claude descriptor denies all five, so no value
of the server's, the run's or the machine's reaches the enclosure, and a walled run has
them unset.

A walled launch's files of `--system-prompt-file`, `--append-system-prompt-file` and
`--append-subagent-system-prompt-file` are checked and copied as the settings file is,
and Claude Code is passed the copies. A walled launch that passes
`--project-config-root` does not start, because Claude Code reads project settings,
`.mcp.json` and the `.claude` trees from that directory.

Forager does not check:

- the programs that a checked file starts: a hook's command, an MCP server's command,
  `apiKeyHelper` and the like. A command that runs a file in a place a walled run can
  write runs what that run wrote. Keep the scripts of a harness's hooks and servers
  outside the checkout.
- the checkout's `.claude/`, `.mcp.json`, `CLAUDE.md` and `CLAUDE.local.md`. Claude Code
  reads them unless the launch passes `--setting-sources user`, as `qory` does.
- a change after the check by a process outside every wall. A change to a file after
  its copy has no effect, since Claude Code reads the copy. A directory and a program
  are read in place, so a process with write access to them can change them after the
  check.

These programs, and what these files start, run inside the enclosure. Against an image
by reference, what runs inside is not the boundary ([Images](#images)).

### The helper

The helper is the caller's binary:

- It is built static for Linux.
- It is mounted read-only into the enclosure.
- It runs there as the relay the agent reaches the proxy through. For a container with a
  CPU limit the wall also starts it in the relay with `RelayArgs` and `cpu-files`, which
  prints the machine's CPU files: pass the arguments to `wall.Relay` as they are.
- It runs there as the hook forwarder.
- It runs there as `session.Exec`, which starts the runtime and waits for it.
- For a session with nested Docker, it also runs as `wall.Nest`. That starts the
  daemon inside and the filter on its socket, then starts `session.Exec` as the
  agent's user and stays its parent until it ends.
- Under `sysbox-runc` without nested Docker, it runs as `wall.Nest` with
  `--no-daemon`. That drops every capability, becomes the wall's user and executes
  the launch.

So the wall needs no separate image.

### The runtime's folder

Claude Code does not come from the image: the caller installs Claude Code on the node
and passes the folder and the version as `SessionSpec.RuntimeInstall` (see
[the spec](go.md#the-spec)). A runtime whose descriptor sets `install_required`, such as
Claude Code, needs the folder; a session of another runtime, such as Codex, may pass
none and then starts the program from the image, with nothing bound at
`/qory/runtime`. The enclosure binds the folder `Dir` leads to read-only at
`/qory/runtime/<runtime>`, such as `/qory/runtime/claude`, so the agent cannot change
the program it runs. The session writes `Dir` as that path in `Command`, in each
argument and in each variable value it prepares: `/opt/runtimes/claude/2.1.320/bin/claude`
is `/qory/runtime/claude/bin/claude` inside. Claude Code's descriptor sets
`DISABLE_AUTOUPDATER=1`, so Claude Code does not update itself in the read-only folder.

- Let others read and enter the folder and read and execute the program
  (`chmod o+rx`): behind a wall the runtime runs as a user that may not own them.
  `Join` returns an error otherwise.
- Give the folder, each folder down to the program, and the program to root or to the
  user that runs Forager, with no write for the group or others (`chmod go-w`), and
  give the program no second hard link. `Join` returns an error otherwise.
- Install the folder under folders that only root or the user that runs Forager can
  write. `Join` does not check the folders above `Dir`, so qory, or any other caller,
  keeps them that way.
- Behind a wall, keep `Dir` away from `/qory` on the node: a `Dir` that is, contains or
  lies inside it is refused.
- A `Dir` that is, contains or lies in a place a walled run can write fails the
  session before the runtime starts: `SessionSpec.Written`, a writable bind of another
  walled run still going, the workspace or a writable bind of this run's.
- A mount, or the workspace, that is, contains or lies inside the folder is
  `mount_contains_forager_files` ([Forager's files](#foragers-files)).
- The wall keeps the helper, the bundle and the runtime's folder under `/qory`, so
  `wall.Docker` refuses a mount whose path inside, its `Target` or else its `Path`, is,
  contains or lies under `/qory`.
- An image's symbolic link on a mount's target can still lead the mount there, and
  one at `/qory` or `/qory/runtime` leads the folder's bind away. On Linux
  `session.Exec` exits 125 before it starts the program when `/qory` or
  `/qory/runtime` is a symbolic link. It reads `/proc/self/mountinfo` and exits 125
  too when a mount lies at `/qory`, at `/qory/runtime`, or at or below
  `/qory/runtime/<runtime>` beside the folder's bind and a shiftfs mount on that bind,
  which Sysbox in shiftfs mode adds. And it exits 125 when the program lies below
  `/qory/runtime/<runtime>` and no mount lies there.

### A runtime's hook file

A runtime whose descriptor names the hook installer `settings-file` reads its hooks from
a JSON file below its home, `hooks.file.home`, or in a system folder,
`hooks.file.system` (the contract's README, The descriptor). Behind a wall the session
reads the file at that place, adds the forwarder for each event the descriptor lists
after the hooks that are there, and writes the result in the session's directory. The
wall binds that file read-only at the place, in place of the file there, so the agent
cannot write it. A file that the session cannot merge, such as one that is no JSON
object, stops the launch: a start without its hooks could allow what they refuse.

The agent cannot move the folder of a system hook file that a read-only mount holds, or
that the image does not have. When the image gives the agent's user the folder around the
file, below the home or in the system, the agent can rename that folder and put another
file there. So give a folder with hooks that refuse to root.

The home is the one the transcript directory is bound below: the launch's `HOME`, else
the image's, else the home of the wall's user in the image's `/etc/passwd`; or the value
of `resume.home_var` for a path that starts with it.

The wall refuses the launch when a name on the way to the place is a symbolic link in
the image, when a name above it is no folder, when the image has something other than a
regular file there, when the place lies in `/qory`, and when it is, contains or lies in
another mount's place. The one exception is a system hook file in a read-only mount with a
target: the wall binds the merged file over the mount's, which must be a regular file. A
folder between the home and the place that the image does not have is made, owned by the
agent's user, mode `0700`.

Without a wall, Forager changes no file of your home and adds no hook.

### Codex's hooks file

`qory` passes a walled Codex run's system settings folder as a read-only mount in
`SessionSpec.Mounts`, with `Target: /etc/codex`. The folder holds `hooks.json` alone.
The wall binds the folder as it is on the node. It copies nothing, and the folder and
its file keep the owner and mode they have on the node. Over `hooks.json` the wall binds
the session's copy, which has every hook of the folder's file, then the session's
([A runtime's hook file](#a-runtimes-hook-file)). So `hooks.json` must be there, with
`{"hooks": {}}` when the harness has no hooks.

- Codex 0.170.0 reads `hooks.json` and `config.toml` in `/etc/codex`, and runs that
  folder's hooks as managed hooks, with no check against a stored hash
  (`codex-rs/config/src/loader/mod.rs`, `SYSTEM_CONFIG_TOML_FILE_UNIX`;
  `codex-rs/hooks/src/engine/discovery.rs`, `hook_trust_status`).
- The agent cannot change the folder. The bind is read-only, so a write, a new file, a
  link, a remove and a rename inside it fail. The folder is a mount point, so a remove
  or a rename of `/etc/codex` fails.
- The bind hides the image's own `/etc/codex`, with any `config.toml` in it.
- A symbolic link at `/etc/codex`, or on the way to it, stops the launch before the
  agent's container starts (`targetLinks` in `wall/docker.go`).

The conformance case "a read-only folder at /etc/codex stays as it is" checks this
against Docker. Under nested Docker, the filter on the inner daemon's socket refuses a
container that binds the folder or a folder above it ([Nested Docker](#nested-docker)).

### The run's authority in the image's trust stores

A program that reads its authorities from a fixed file, such as a build tool that reads
the system's store, trusts the run's certificate too. For a run with an authority, the
wall adds the certificate to the image's trust stores:

1. It reads the stores from
   [`trust-stores.json`](../contracts/forager/v1/trust-stores.json), then from
   `wall.Docker.CATrust`. `qory` is to set `CATrust` from `wall.ca_trust`, beside
   `wall.ca_env`.
2. For each store's path, it follows the image's symbolic links to the file at their
   end, such as `/etc/ssl/cert.pem` to `/etc/ssl/certs/ca-certificates.crt` on Alpine.
3. It writes a copy of the file with the run's certificate after it, mode `0644`, in the
   run's private directory, and binds the copy read-only over the file. It never binds
   the node's `/etc/ssl` files.

The agent's container, the build join's among them, After's, the setup containers, the
step container and the app container bind the copies. The app container binds no store
at or inside `/workspace`. A store's variable, such as `SSL_CERT_FILE`, points
at `/qory/ca-bundle.pem`. `/qory/ca-bundle.pem` is the image's bundle, then the run's
certificate, which is always its last PEM block.

To add a store, add an entry: `{encoding: pem, path: /opt/tool/certs.pem}` for a file,
or `{encoding: pem, variable: TOOL_CA_FILE}` for a variable. `pem` is the only encoding:
a JVM's `cacerts` is not a store yet. The wall reads the headers and the files out of a
container of the run's image that never starts.

The wall refuses an entry of `CATrust` with:

- an encoding the wall does not write; `pem` is the only one;
- both a `path` and a `variable`, or neither;
- a path that is not absolute and clean, lies in `/qory`, or holds a comma, a quote or
  a line break;
- a variable whose name is not letters, digits and `_`.

The run then fails to start with an error that gives the fix first and counts the
entries of `CATrust` from 1, such as `wall docker: give trust store 2 of CATrust a path
or a variable, not both`.

The wall leaves a store as the image has it, with no error, when:

- the path leads to no regular file, or through more than 40 symbolic links;
- the file lies in `/qory`, `/run/qory`, `/proc`, `/sys` or `/dev`, or is
  `/etc/passwd`, `/etc/group`, `/etc/hosts`, `/etc/resolv.conf` or `/etc/hostname`;
- the file's place holds a comma, a quote or a line break;
- the file is over 16 MiB;
- the wall's user cannot read the file;
- the wall's user can write the file, or can rename a folder on the way to it, which
  would move the bind;
- a mount of the container is at the file, above it or below it.

A container that an inner Docker daemon starts gets no copy; the daemons read
`/qory/ca-bundle.pem` through their environment.

### The measure of the enclosure

When the runtime exits, `session.Exec` reads the enclosure's peak memory and CPU time
and sends them to the session, which puts them on `dev.qory.session.exited` as
`peak_memory_bytes` and `cpu_time_ms`. An instance admin uses them to size machine
types. They are measured inside the enclosure, and are not for limits or billing.

- `peak_memory_bytes` is `/sys/fs/cgroup/memory.peak`, and `cpu_time_ms` is the
  `usage_usec` line of `/sys/fs/cgroup/cpu.stat`, divided by 1000.
- The helper reads them only when `/sys/fs/cgroup/memory.max` exists: with cgroup v2
  and a cgroup namespace of the container's, Docker's default on cgroup v2. With cgroup
  v1, or with `--cgroupns=host`, the event has neither.
- A value the helper cannot read is left out, never 0: `memory.peak` needs Linux 5.19
  or later. A value over 2^53-1 is left out too.
- The values cover the agent's container: the setup commands that run inside the
  enclosure before the runtime, the runtime, and every process they start. With nested
  Docker they cover the daemon and the containers the agent starts too. Only the setup
  container and the host steps are outside.
- A run without a wall has neither.

The helper stays the runtime's parent while it waits, with the runtime's user, groups
and capabilities, `no_new_privs` set, and no file descriptor above 2 but the Go
runtime's poller. It is not dumpable while it waits, so the agent cannot read its
`/proc` files or trace it. It starts the runtime in a separate process group. On a terminal
that group is the foreground group, so the terminal sends a Ctrl-C or a resize to the
runtime alone, and the helper passes neither on again.
The helper passes on the signals that reach it, such as the stop signal, and exits with
the runtime's exit status. When a signal ended the runtime, the helper ends by the same
signal, so the run's exit status is the same as without the helper.

### CPU and memory limits

With `Limits.CPUs`, the agent's, After's, the setup, the step and the app container show
as many CPUs as the limit, rounded up, and at most as many as the machine has. The wall
binds read-only copies of the machine's files, cut to its first CPUs:

- `/proc/stat`
- `/sys/devices/system/cpu/online`

With a limit of 4 on a machine with 18 CPUs:

| Program | Shows |
|---|---|
| Node's `os.cpus()`, Python's `os.cpu_count()`, `getconf _NPROCESSORS_ONLN` | 4 |
| `nproc`, Go's `runtime.NumCPU()`, Ruby's `Etc.nprocessors`; on Alpine (musl) also Python's `os.cpu_count()` and `getconf` | 18: they count the CPUs a process may run on, which the limit does not change |
| `/proc/cpuinfo` | 18: Chromium on arm64 crashes beside a shorter copy |
| `top` | 4 CPUs and no CPU use: the copy of `/proc/stat` does not change |

- A container that the agent starts with nested Docker shows the machine's CPUs.
- A program in the container that makes a further user namespace cannot mount a new
  `/proc` or `/sys` there, such as `bwrap --proc /proc` or `unshare -r --mount-proc`:
  the kernel refuses it beside the copies.
- A file is not bound when a mount of the launch covers its path, or when the machine
  does not have it.
- A container gets no copies under a runtime that `wall/nest-runtimes.json` does not
  list, such as `runsc`: a bind there is not tested with it.

When the memory of `Limits.Memory` runs out, the kernel ends one process in the
container. While the runtime runs, `session.Exec` raises the `oom_score_adj` of its
commands once a second, to 500 above the runtime's, so the kernel ends a command before
the runtime. The command ends by signal 9, which a shell shows as `Killed` and exit code
137. A command is every process of the container outside the runtime's process group, but
the container's first process, `wall.Nest` and the helper. Claude Code and Codex start
each shell command in a separate group, and a server that a command leaves behind counts
too. `session.Exec` raises nothing outside a container of the wall's.

The runtime can still end first when:

- the memory runs out within a second of the command's start;
- the process that uses the memory is in the runtime's process group, such as an MCP
  server of Claude Code's, or in a container that the agent started with nested Docker;
- the runtime uses more memory than the command by over half of the limit;
- a control group above the container ends all its processes together, as Kubernetes
  sets a pod's to.

## Images

The machine defines the images a run may start in, `OpenSpec.Images`, and the session sends
them with a walled run's request. The run's policy selects one by name, with `image`, as
it selects credentials and tools; the gateway resolves the selection and its answer
names the image. Without a selection, the run starts in `StartImage` when it is set, else in `Image`.

`qory` reads `wall.images` from `forager.yaml`: named images, each with a `ref`, and a
`runtime` and `docker` when it needs them. It reads `wall.image` too, the image a run
starts in when its policy selects none.

A policy may also name an image by its reference pinned by digest, `NAME@sha256:` and 64
lower-case hexadecimal digits, with no tag. The machine runs one only under a prefix of
`OpenSpec.ImagesAllow`, its `images.allow`: an entry such as `registry.example/agents/` or
`registry.example/agents` covers the references that start with it at a whole part;
without a list no reference runs. Any other reference is refused with
`image_not_allowed`, and one with a tag or in upper case with
`run_configuration_invalid`. `images.allow` needs a default image, `Image`.

`OpenSpec.ImagePrefixes` adds prefixes with the runtime and nested Docker an image under
them starts with, such as `{Prefix: "registry.example/org/", Runtime: "sysbox-runc",
Docker: true}`. The longest entry of either list that covers a reference decides; an
entry with no runtime is like an entry of `ImagesAllow`, and `Docker` needs a runtime.
An image under an entry with `Docker` runs whatever is pushed under the prefix as the
enclosure's root, a user of the machine's that is not root.

An image by reference starts as the default does, under the default's runtime, with no
nested Docker, unless an entry of `ImagePrefixes` gives it a runtime and Docker. It runs
as the node's user, which must then be given as `uid:gid` in numbers, neither 0: the
engine would look a name, or a uid's groups, up in the image's `/etc/passwd` and
`/etc/group`, which the image writes, so a user given by name or as a uid alone is
refused. In the run's `image` step, before the first container of the
image starts, the session requests the image's manifest from its registry through the
run's proxy, with the run's credentials, with or without an engine proxy. A registry
that does not return 200 for that digest fails the step. A 404 is `image_missing`; a 401
or 403 is `image_access_denied`; a 429 is `image_rate_limited`; and a registry the check
does not reach, by DNS, connection, TLS or time, is `image_registry_unreachable`. After
a request with no answer, a 429 or a 5xx, the session makes the check again for up to 120
seconds. The contract's §Images, An image pulled through the gateway, lists the cases.
Then the wall pulls the image, also when the engine holds it by that digest, and the
engine fetches the layers it lacks: through the run's proxy with an engine proxy,
otherwise over the machine's network with the engine's credentials. A pull that fails
gets the same codes from what the engine prints: a denied pull is
`image_access_denied`, a rate limit `image_rate_limited`, and a registry the engine does
not reach, or a 502 from the run's proxy, `image_registry_unreachable`. Any other
failure of the pull, such as a missing layer or a host the run's proxy denies, has no
code. With an engine proxy the refusal names the run's credential as the fix, and for a
rate limit also `gateway.run_limits`; without one it names the engine's login on the
machine. The wall refuses
with `image_user_root` an image whose user is root: no user, `root`, uid 0, or a name the image's `/etc/passwd` maps to
uid 0. An image whose user is a name its `/etc/passwd` does not map, or that has no
`/etc/passwd`, is refused the same way, since its user cannot be checked: give the user
as a uid. The relay always starts from the
default image, never from the run's, and the authorities the run trusts are read out of
the run's image. The run's `image` step spans the check of the manifest, the fetch and
the check of the image's user, and its `dev.qory.run.step_exited` has how long they took as `duration_ms`
([the record](events.md)). `(*session.Run).FetchImage` runs that step before the first
join; without it, `(*session.Run).Setup` runs it first, or else the first join after its
`dev.qory.session.started`.

In such an image the checkout is mounted at `/workspace` and the working directory is
under it; the paths Forager puts inside name it there, and values from the server,
`--env` and the machine pass as they are. The checkout must be a full repository: a git
worktree's `.git` file names the main checkout by its path on the machine, which is not
inside. An image that brings a tree for the run keeps it at `/qory/seed`, and `qory`
copies it into the workspace; Forager copies none of it. Hooks reach the session through
`/qory/hooks` as in every walled run, reporting what the runtime reports from inside.

Against an image by reference, which a repository may have built, what holds is what
Forager enforces outside the enclosure: the wall, the egress policy, the credentials the
proxy sets, the tools the gateway starts and the `dev.qory.run.*` records. The runtime's
settings, its hooks and its prompts, and the `dev.qory.runtime.*` records, which the
runtime reports from inside, are not that boundary: the image can change or forge them.

## An image pulled through the gateway

On a machine whose only route out is the gateway, the container engine pulls the run's
image through the run's proxy, under the run's policy. The engine pulls, and Forager
gives the pull a forwarder to the gateway for the image step alone. Before the pull,
the session checks the image's manifest at its registry through the run's proxy, with
or without the forwarder ([Images](#images)).

1. Before the engine starts, write its proxy setting. For Docker, set `proxies` in
   `/etc/docker/daemon.json`, mode 0600: `http-proxy` and `https-proxy` to
   `http://qory:<password>@127.0.0.1:3129`, and `no-proxy` to `localhost,127.0.0.1`.
   The daemon reads `proxies` only when it starts
   ([Docker's daemon proxy page](https://docs.docker.com/engine/daemon/proxy/)).
2. Give the user that runs Forager write access to `/etc/docker/certs.d`, or set
   `wall.Docker.CertsDir` to the directory the engine reads registry authorities from.
3. Pass the same address and password as `OpenSpec.EngineProxy`, and call
   `(*session.Run).FetchImage` after the open and before the first join:

```go
run, err := session.Open(ctx, session.OpenSpec{
	Wall:        &wall.Docker{Helper: linuxBuild, RelayArgs: []string{"relay"}},
	EngineProxy: &session.EngineProxy{Addr: "127.0.0.1:3129", Password: password}, // the daemon's proxy setting
	// the rest as in From Go
})
if err != nil {
	return err
}
if err := run.FetchImage(ctx); err != nil { // the image step: the engine pulls through the gateway
	return err
}
```

`FetchImage` writes the `image` step, named after the reference without its user
information. During the step alone, a forwarder listens at `127.0.0.1:3129` and
passes on only a request with the password.
For a run with a certificate authority, the Docker wall writes the run's certificate as
`qory-run-<id>.crt` in the directory of the image's registry host and of each host of
the run's credentials, and removes the files when the step ends, also when the pull
fails.

For a registry that asks for a token, the session gets a fresh token through the run's
proxy right before each pull, as the check of the manifest does: from the realm of the
registry's challenge, with the challenge's `service` and the scope
`repository:<repository>:pull`. It repeats the request as it repeats the check, for up to
120 seconds. The Docker wall writes the token into `config.json` (mode 0600) as the
`registrytoken` of the image's registry. The file is in a private
`qory-wall-*` directory, and `docker pull` runs with `DOCKER_CONFIG` set to it. The
engine sends the token to the registry and asks no token endpoint. So the token
endpoint needs no `certs.d` file. This matters because Docker Engine's containerd image
store fetches a token with a client that trusts only the system's authorities. A pull
whose output says `unauthorized`, `not authorized` or `authentication required`, such
as for a token that expired, gets a fresh token and runs once more. The engine cannot
renew a token it was given, so a pull that takes longer than two lifetimes of the
registry's token fails: a registry whose tokens last less than the pull takes can fail
a long pull. The wall removes the directory after the pull, also when it fails. The
engine stays the one the wall selected: the directory links to the contexts of the
docker command's configuration, and the pull reads its TLS files where it read them
before. The token is in no command line, error or record. A
registry that asks for no token is pulled as before, with no token.

Each later join finds the image by its digest and writes no `image` step. The
agent's container, After's container, the setup container, and the container the wall
reads the image's files from, are created with `--pull=never`, so the engine pulls the image in the
`image` step alone. Without
`EngineProxy`, the engine pulls over the machine's network.

With `EngineProxy`, the Docker wall starts no pull outside the run's `image` step, also
none of an image the machine defines: the session sets `NeverPull` on the
`wall.Request`, and the relay and every container of the run's image are created with
`--pull=never`. A pull the wall started outside the step would go through another run's
forwarder, on that run's token, or fail.
Pull each image the machine defines, the relay's and every entry of `OpenSpec.Images`,
before you set the engine's proxy setting. A run whose image the engine does not have
fails with:

```text
Pull the image on this machine before you set the engine proxy: the engine has no image example.com/relay:1, and under an engine proxy the wall pulls only in a run's image step.
```

What to know:

- The machine has no `docker login`. The registry's host needs path rules in the run's
  policy, and its token endpoint a credential with `basic` auth and `paths` that cover
  the endpoint's path, such as `/token`. On a host other than the registry's, the
  session's check of the image refuses a token endpoint whose credential has no such
  `paths`.
- On its classic image store, Docker Engine reads no `certs.d` directory for
  `docker.io`, so an image there comes only through a blind relay, with no credential.
  On its containerd image store this is unverified.
- The `docker` group, which the user that runs Forager is in, has root's reach on the
  machine ([Docker's attack surface page](https://docs.docker.com/engine/security/#docker-daemon-attack-surface)).

## Setup in a separate container

`(*session.Run).Setup` runs a walled run's setup commands before the first join, in the
setup container: a container of the run's image on the wall's inside network, beside
the agent's. Give the Docker wall `HoldArgs`, the mode of the helper that calls
`wall.Hold`, which keeps the setup container running:

```go
run, err := session.Open(ctx, session.OpenSpec{
	Wall: &wall.Docker{
		Helper:    linuxBuild,
		RelayArgs: []string{"relay"},
		HoldArgs:  []string{"hold"},              // the mode of it that calls wall.Hold
	},
	// the rest as in From Go
})
if err != nil {
	return err
}
err = run.Setup(ctx, session.SetupSpec{
	Dir: checkout,                                // the working folder, checked as a join's
	Env: []string{"APP_ENV=test"},                // the setup container's variables
	Commands: []session.SetupCommand{
		{Name: "install", Args: []string{"make", "deps"}},
		{Name: "start services", Args: []string{"sh", "-c", "pg_ctl start >/tmp/pg.log 2>&1"}},
	},
	ForagerFiles: []string{configDir},            // as for the join: no working folder may contain them
	Written:      written,                        // the places walled runs could write, as for the join
	Limits:       wall.Limits{Memory: "4g"},      // the setup container's limits, as the agent's
})
var failed *session.SetupError // a command exited otherwise than 0: no session joins the run
if err != nil {
	return err
}
// For a read run: no process of the setup container runs beside the agent.
if err := run.RemoveSetup(ctx); err != nil {
	return err                                    // close the run: no session joins it
}
```

- `Setup` writes the `image` step when no step fetched the image yet, the `wall` step
  `start the setup container`, and a `setup` step for each command, with its output and
  exit status.
- The setup container's commands run as the wall's user, with no capability, and it reaches only the
  relay. It gets the working folder, writable, and the helper and the run's bundle,
  read-only: no home, run directory, hook socket or engine socket. It gets no host
  proxy's URL or password.
- Fill `Env` from `run.SetupEnv(sessionSpec)`, the session's full spec. The setup
  container gets each variable of the server, `--env` and `wall.env` without the prefix
  under its name, and each `AGENT_X` as `X`, not as `AGENT_X`, when no value of `X` is
  set; the agent gets only the
  `AGENT_` ones ([variables](server.md#variables)). The result has `QORY_RUN_SYSTEM` and
  `QORY_RUN_REPOSITORIES` when the server sets them, and `Setup` accepts both. `Setup`
  refuses, before any step, a value for one of the run's placeholders
  (`placeholder_conflict`), any other `QORY_` name, `QORY_RUN_ID`, `QORY_SESSION` and
  `QORY_RUN_SOCKET` among them, or a name the machine's credentials are read from
  (`variable_reserved`), and a name of `denied-variables.json`, such as `LD_PRELOAD`; for
  a credential's name of that list, such as `GH_TOKEN`, the error starts with `Remove
  GH_TOKEN from the setup's variables: the gateway gives the agent its forge token.`
- It runs until the run closes, unless you call `RemoveSetup`. While it runs, the agent
  reaches a service that setup starts by the name `qory-setup`, such as
  `qory-setup:5432`, and that service can write the working folder. Send a service's
  output to a file, so its command returns.
- `RemoveSetup` removes the setup container and returns once it is gone. Call it when no
  session is running and no host step is open: after `Setup` and before the first
  `Join`, as for a join with `WorkspaceReadOnly`, or after a session ended and before a
  `push` step, when the agent needs the setup container. After it the name `qory-setup`
  no longer resolves and no service of the setup container remains,
  so a connection to `qory-setup:5432` fails. What setup wrote in the working folder
  stays. It writes the `wall` step `remove the setup container`. In an open run with no
  setup container it returns nil and writes no step, so you need no condition around it.
  If the removal fails, close the run: the setup container may still run and change the
  working folder, so run no `push` step after this error. `run.ContainerKept()` is then
  true, as it is after the agent's container of a session, or After's container, could
  not be removed. After a
  `Setup` whose start of the setup container failed, `RemoveSetup` still removes the
  container, which the engine may have started.
- Run a `push` step before the close only after `Join` returned and `RemoveSetup`
  returned nil, and only while `run.ContainerKept()` is false. During a session it
  does not count the container of the session that runs. Otherwise close the run
  first and read `Closed.WallKept`.
- Packages that setup installs outside the working folder stay in the setup container,
  and go with it.
- `SetupSpec.Timeout` limits the whole call. At the limit the step that runs ends
  `cancelled` with the reason `timeout`, the setup container is removed, and `Setup`
  returns a `*session.SetupTimeoutError`.

The setup container has no Docker daemon, so a setup command that calls docker fails
with Docker's error in its step's log. With wall.setup: inside, the setup commands run
in the agent's container, which has nested Docker when the wall starts it with one.

### A further setup

After a join, a setup with `SetupSpec.Name` runs beside the first one, on a folder no
session, setup or step of the run wrote, such as a fresh checkout:

```go
err := run.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: cmds,
	Timeout: 10 * time.Minute})
spec.Dir, spec.SetupName = fresh, "verify-3"  // bind nothing else the run wrote
res, err := run.Join(ctx, spec)               // reaches verify-3:5432 or qory-setup:5432
err = run.RemoveFurtherSetup(ctx, "verify-3")
```

- The name is 1 to 32 of `a-z`, `0-9` and `-`, not starting with `qory-`, used once per
  run. Its `wall` steps are `start the setup container verify-3` and `remove the setup
  container verify-3`.
- It gets the network `qory-<RunID>-in-verify-3`, the relay
  `qory-<RunID>-relay-verify-3` and the container `qory-<RunID>-setup-verify-3`, which
  no other setup or join uses. A join that names it reaches it and not the first setup;
  any other join reaches the first setup and not it. No other join or setup binds its
  folder.
- One that fails stops only the joins that name it. No step runs while one runs.

## Nested Docker

*Experimental.* In an image with `Docker`, a session with `SessionSpec.Docker` gets
nested Docker: a Docker daemon inside its agent's container, separate from the
machine's. The daemon is the session's and ends with it. A session without `Docker`
gets none: its agent has no capability, no daemon and no daemon socket. A join with
`Docker` in a run
whose image has no Docker is refused before its join request with
`image_without_docker`, and writes nothing.

- The agent's containers run under a runtime that runs a daemon without privileges, in
  every session of the run: `sysbox-runc`, or `runc` in a pod
  ([Docker under runc in a pod](#docker-under-runc-in-a-pod)).
- The enclosure's root is then a user of the machine's that is not root.
- The agent is not root.
- `wall.Nest` refuses a runtime that maps the enclosure's root to the machine's.
- Under `sysbox-runc`, with or without Docker, the agent's container of a session
  without `Docker`, After's container, the setup container and each setup command start
  as the enclosure's root, since `sysbox-runc` gives a container the full bounding set
  whatever `--cap-drop ALL` asks. `wall.Nest` with `--no-daemon` drops every
  capability, the bounding set included, becomes the wall's user and starts the
  command, with no daemon. `HOME` is the one the wall's user gets. A Docker wall under
  `sysbox-runc` needs `NestArgs`, also without Docker.
- `wall.Nest` starts `dockerd`, and the daemon starts `containerd`, `runc` and
  `iptables`, from the image's system directories, `/usr/local/sbin`, `/usr/local/bin`,
  `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`: these are the daemon's `PATH`.
- Of the run's environment, the daemon gets the proxy, with no user name or password,
  and, when the run has one, the run's certificate bundle.
- The agent's docker configuration sets the proxy, with no user name or password, for
  every container the agent starts and for every `docker build`, as the `HTTP_PROXY` and
  `HTTPS_PROXY` build arguments. A `RUN` step that writes its environment into a layer
  writes no proxy password. Through that proxy, those containers and builds reach the
  hosts the policy allows, but not `host.qory.invalid`, and their requests to the run
  API get the forwarder's `403` `run_api_no_session`. The agent's environment keeps the
  session's password: a container that the agent passes it to reaches the route, and
  the run API while its requests come from the agent container's address.
- Unless the enclosure's environment has a non-empty `DOCKER_CONFIG`, the image's
  included, the agent's docker configuration is `/run/qory/docker` and its
  `config.json`, the agent's, 0700 and 0600, in a `/run/qory` that is root's, mode
  0755. A link at either path stops the run.
- It needs the `docker` command and Docker Engine 28 or later; with podman, nerdctl or an
  earlier engine the run is refused before anything is made.
- Its inside network has an IPv6 subnet, the engine's choice, in Docker's isolated
  gateway mode, and the relay listens on its address in it too.

What to know:

- The daemon's store has no size limit of the run's.
- A daemon that exits during the run is not started again.

It is experimental because one question is open: whether the enclosure's root reaches
the mounts the run lists as the machine's root. It has not been verified. So:

- the option may change;
- a run that uses it mounts nothing the machine's root must protect.

### Docker under runc in a pod

In a pod with a user namespace, `runc` runs nested Docker without Sysbox inside the pod:

1. Start the pod with `hostUsers: false`. Its container runs Docker Engine 28 or later
   and Forager.
2. Block `binfmt_misc` on the node. From Linux 6.7, a program handler that root in the
   agent's container registers applies to the pod's processes too. The node then has no
   handlers at all, such as QEMU's for programs of another processor type, or Python's
   for compiled files.
   - Where it is a module, as on Ubuntu, put this line in `/etc/modprobe.d/qory.conf`:
     `install binfmt_misc /bin/false`. Then restart the node. Ubuntu then lists
     `systemd-binfmt.service` and `proc-sys-fs-binfmt_misc.mount` as failed and reports
     `degraded`.
   - Where it is built into the kernel (`modinfo binfmt_misc` says `(builtin)`), add
     `initcall_blacklist=init_misc_binfmt` to the kernel's command line instead. Then
     restart the node.
   - To check it, run `sudo modprobe binfmt_misc; grep binfmt_misc /proc/filesystems` on
     the node. It is blocked when `grep` prints nothing; `modprobe` then prints two errors.
3. When a network policy blocks the cluster's DNS, give the pod `dnsPolicy: None` and
   `dnsConfig.nameservers: ["127.0.0.1"]`, with no search list. By default, inner
   containers get the cluster's search list, and their lookups wait for its DNS server.
   Names then don't resolve in the pod: it reaches the gateway by address, or by an entry
   in `hostAliases`.
4. Set the image's runtime to `runc`: `{Name: "with-docker", Ref:
   "example.com/agent:1-docker", Runtime: "runc", Docker: true}`.

The agent's container of a session with `Docker` and the app container then get the
capabilities and security options of `runc` in `wall/nest-runtimes.json`. A session
without `Docker` gets none.
Outside such a pod, the run is refused before any container starts.

Use it for your own work only. Both containers may share the pod's user namespace, so root
in one of them can take the run's key and push with it until the run ends. Whoever writes
the image is root in these containers and can take the run's key. The agent and the app are
not root there: they would need a security fault first. For other people's work, use a
server for each run with `sysbox-runc`.

The app has the limits of the agent's Docker there: see
[The app container](#the-app-container).

### The filter on the daemon's socket

The agent reaches the daemon only through a filter that `wall.Nest` starts on
`/var/run/docker.sock` as the enclosure's root. The daemon listens on
`/run/qory/dockerd/docker.sock`, which only that root reaches, and reads its
configuration from `/run/qory/dockerd/daemon.json`. The daemon does not read the
image's `/etc/docker/daemon.json`. The filter refuses what would let a container the
agent starts undo the wall's read-only places, with `403` and one line that the docker
command prints:

```
$ docker run --privileged alpine true
docker: Error response from daemon: qory: --privileged is not allowed in this session
```

It refuses:

- a privileged container or `docker exec --privileged`;
- `--pid`, `--network`, `--ipc`, `--uts`, `--userns` or `--cgroupns` set to `host`;
- `--cap-add`, `--device`, `--gpus`, `--device-cgroup-rule`, a `--runtime` other
  than `runc`, and `MaskedPaths` or `ReadonlyPaths` in the API;
- `--security-opt`, except `--security-opt no-new-privileges`, also written
  `no-new-privileges=true` or `no-new-privileges:true`;
- a bind outside the working folder, a bind with `bind-recursive=disabled`, and a
  read-write bind of a path that is read-only or holds a read-only path; bind such a
  path with `:ro` or `readonly`;
- a `--mount` type other than `bind`, `volume` and `tmpfs`, a volume driver other than
  `local`, and any volume option;
- a `docker network create --driver` other than `bridge`, such as `macvlan` or
  `ipvlan`;
- `docker build --network=host`; BuildKit grants no build the host's network either;
- the plugin, swarm, service, node, task, secret and config endpoints;
- in the API: a body on a container's start, and a request body with a key that is not
  ASCII or a key twice in one object, also in another case, `Labels`, `Volumes` and
  `Tmpfs` included, so `--tmpfs /données`, or `-v /data -v /Data`, is refused.

The filter checks a create's HostConfig fields at the top level of its body too, and
passes on each body it checks as it read it, encoded again.

The filter opens each bind's source in the working folder without following a symbolic
link and binds what it opened, so a link put in the source's place after the check
changes nothing. For `-v`, it creates a missing source as the agent's, as Docker does;
a `--mount` bind of a missing source is refused, as Docker refuses it. When a container
the agent started ends, and again when it is removed, the filter gives the agent's user
and group every entry in its binds that another user or group owns, such as files
written as root or copied in with `docker cp`, so the agent can change and delete them
once `docker run` returns. It leaves out what a container that still runs binds or
takes with `--volumes-from`, such as a database's folder, until the last container that
uses it ends. When the launch ends, the filter stops the containers that still run,
such as after `docker compose up -d`, each with 3 seconds before the daemon kills it,
and hands back their binds before the agent's container exits. The launch and this
hand-back share the session's stop time, 10 seconds by default; what the wall removes
after it, with `docker rm --force`, is not handed back.

## The app container

*Experimental.* `Run.StartApp` runs the app that a pass checks in a container of the
run's image, which must have Docker, between sessions. Steps reach it at
`qory-app:<port>`.

1. The window of unprivileged containers ends: the relay starts again with a new token.
2. The app container starts, and its daemon pulls each image of `AppSpec.Pull` whose
   registry is on a host of the run's credentials, through the run's proxy. The gateway
   sets the run's credential for the registry, as for a session. The app's files are
   not in the container yet. To have an image pulled here with a registry credential,
   list the registry's host in that credential: `registry-1.docker.io` for Docker Hub,
   not `docker.io`. An image on any other host is pulled in step 5.
3. If the daemon pulled any, the daemon and its `containerd` stop and the daemon starts
   again, so no process keeps a token of the pulls.
4. The window opens again and the relay starts again with another token, so no
   connection of the pulls stays.
5. The daemon pulls the other images of `AppSpec.Pull` with the unprivileged mark, as a
   step does: no credential, but one with `steps: read` on a `GET` or `HEAD`. A registry
   that the run has no credential for cannot send the daemon to one that it has.
6. A `docker exec` of the helper copies `AppSpec.CopyDir` into `/workspace`, links as
   links. The app changes only this copy.
7. The app's command starts as the wall's user in `/workspace`.
8. `StartApp` returns once the port opens on the container's address on the inside
   network.

What to know:

- An app that listens on `127.0.0.1` alone does not start: listen on all addresses.
- An image gets the run's credential only when it is in `AppSpec.Pull` and the
  credential lists the image's registry host: `registry-1.docker.io` for a Docker Hub
  name. An image the app pulls later gets none.
- Under `sysbox-runc` the app reaches its daemon directly, with no filter: the container
  holds no place of the machine but the helper, the bundle and the copies of
  `/etc/passwd`, `/etc/group`, the CPU files and the trust stores.
- Under `runc` in a pod the app reaches its daemon through
  [the agent's filter](#the-filter-on-the-daemons-socket). An app that needs a container
  with full or added rights, the host's network, or a bind of a folder outside
  `/workspace`, or a build on the host's network, does not get it. When the app then does
  not start, the error of `StartApp` and the `app` step say what the app asked for last:
  `The app asked for --privileged, and apps can't have that on this machine.` The error's
  first sentence says how the start ended, which may have another cause.
- The app container stays after the app ends, so `Run.AppEnded` can read how it ended.
  `RemoveApp`, the end of a failed start, `Close` and `Reap` remove it with its volumes.
- A step container has `qory-app` in `NO_PROXY` and `no_proxy` while the app runs.
- `StartApp` is refused while a setup container runs. From `StartApp` until
  `RemoveApp`, `Join`, a setup without `Unprivileged` and `SwitchImage` are refused, also
  after the app ended.

## The details

What every wall guarantees, what crosses it, and its limits: the contract's
[wall section](../contracts/forager/v1/README.md#the-wall). The
[`e2e`](../e2e/e2e.go) suite checks the list from inside the enclosure. Every adapter passes it before it ships.
