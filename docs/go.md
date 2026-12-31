# Forager from Go

Forager is the security boundary around one coding agent session. It is a Go module,
`github.com/qoryai/forager`. The [`qory`](https://github.com/qoryai/qory) command imports
it, and ships `qory run` in front of it. The module has no command.

Forager:

- starts the agent on a composed harness;
- pins a policy that can only narrow what the binary allows;
- observes and enforces egress through a proxy it owns;
- keeps its credentials out of the session;
- heartbeats while the session runs;
- keeps the policy, the credentials, the tools and the access key in a gateway, which
  the session speaks to over a local link;
- reports the session's output and Forager's observations as CloudEvents: to files
  always, to a server when one is configured;
- optionally, starts the agent behind a wall, a container with no route out except to
  that proxy.

## Two entry points

The module is a library with two entry points: the gateway and the session.

- A caller starts a gateway, [`gateway.Start`](../gateway/start.go), with a
  [`gateway.Config`](../gateway/config.go): the machine's policy, its credentials and
  tools, the server it reports to, and where each run's record goes. The gateway holds
  all of it: the proxy, the policy, the credentials, the tools and the access key.
  `gateway.Config.NoLinkSocket` makes no link socket and no link directory: the link is
  served in memory alone, to a session in the gateway's process, as `qory run` starts
  it; without it the socket serves a session in another process too. A separate
  gateway, below, serves no local link either way.
- It then opens a run, `session.Open`, with a [`session.OpenSpec`](../session/spec.go):
  the gateway it speaks to, `session.LocalGateway(g.LocalLink())`, the wall, and the
  run's id. The session holds no policy, no credential and no server. It speaks to the
  gateway alone, over the gateway's local link (the contract's
  [§The gateway's link](../contracts/forager/v1/README.md#the-gateways-link)).
- From the open on, `(*session.Run).Image` returns the image of the run answer, the one
  the agent's enclosure starts from: its `Name`, `Ref`, `Runtime` and `Docker`. It is
  the zero `session.Image` in a run with no wall or when the run answer has no image.
  It reads no file and sends no request, so a caller can read `Docker` before the
  first join and after the close.
- While no session runs, programs on the host, such as a fetch of the run's
  repositories, a compose of the harness or a push of the run's commits, reach the
  run's proxy through
  `(*session.Run).HostProxy`, a forwarder on loopback with a password, for every run,
  walled or not: see [the host proxy](#the-host-proxy). qory fetches the run's harness
  definition through `(*session.Run).StackProxy` instead, which reaches the hosts of
  `gateway.stack_hosts` and of the run configuration's `stack_hosts` alone, and pushes
  the work item's branch through `(*session.Run).PushProxy`, which reaches the run's
  push proxy: see [the push proxy](#the-push-proxy). Qory Apiary lists only the
  repository's git paths in the push credential's items.
- It joins a session to the run, `(*session.Run).Join`, with a
  [`session.SessionSpec`](../session/spec.go): the program to start, and how. It gets a
  [`session.Result`](../session/spec.go) back once the runtime has exited and the
  gateway accepted the session's `dev.qory.session.exited`. Sessions of one run join one
  after another: the gateway answers a join request `400` while another session of the
  run runs.
- It ends the run, `(*session.Run).Close`, with a `session.Outcome`, the run's state,
  reason and exit code as the caller decides them, and gets a `session.Closed` back. Closing the
  gateway flushes the run's stream to the server.

```go
g, err := gateway.Start(ctx, gateway.Config{
	Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: hosts}},
	Server: nil,                                  // files only; a *gateway.Server reports as well
	Dir:    stateDir,                             // the gateway's directory; runs/<id> is each run's record
})
if err != nil {                                   // no gateway, no run
	return err
}
rt, err := catalog.Lookup("claude", "")           // a runtime by its name, see below
run, err := session.Open(ctx, session.OpenSpec{
	Gateway: session.LocalGateway(g.LocalLink()), // reached in memory, in this process
})
if err != nil {                                   // the run did not open
	return err
}
res, err := run.Join(ctx, session.SessionSpec{
	Runtime: rt,
	RuntimeInstall: &session.RuntimeInstall{      // where you installed the runtime, see below
		Dir:     "/opt/runtimes/claude/2.1.320",
		Version: "2.1.320",
	},
	Command:   "/opt/runtimes/claude/2.1.320/bin/claude", // a file inside RuntimeInstall.Dir
	Args:      []string{"--settings", settings, "-p", "Reply pong."},
	Forwarder: []string{exe, "forward"},          // the hook command, see below
})
out := session.Outcome{State: "failed", ExitCode: -1} // the session did not start
if err == nil {
	out = session.Outcome{State: res.State, ExitCode: res.ExitCode}
	if res.Reason == "model_key_limit" {          // paused at the model key limit
		out.Reason = res.Reason
	}
}
closed, cerr := run.Close(ctx, out)               // closed.Dir is the record
g.Close(ctx)                                      // delivers the runs' last events, before the exit
if err != nil {
	return err
}
if cerr != nil {
	return cerr
}
os.Exit(res.ExitCode)                             // the runtime's status
```

[`session/example_test.go`](../session/example_test.go) is the example above, compiled
with the tests.

## The session and its gateway

For each run the session, over the gateway's link, at `Open`:

1. asks the gateway's discovery where the run request, the events and the proxy are,
   and the heartbeat interval. Behind a separate gateway, after a try that gets no
   answer, or a `503` with no code, it asks again for up to 120 seconds: the gateway may
   be restarting;
2. sends the run request: the run id, whether the run is walled, on the local link its
   labels and what it is about, and, behind a wall, the machine's images;
3. applies the run answer: on the local link the proxy secret goes to the session's
   forwarder, or behind a wall to the wall's relay, and never into the agent's
   environment; with or without a wall, the placeholders go into the agent's
   environment, and the run's certificate authority into `ca-bundle.pem` in the run
   directory, which the host work trusts, walled or not, and without a wall the agent
   too, through the variables of `CAEnv`; behind a wall the enclosure's bundle contains
   it, and the image is the one in the answer; the variables the gateway sets are not
   the session's to set;
4. records `dev.qory.run.started`, `opened_by` `run`, with the gateway's labels on the
   local link, and `dev.qory.run.policy_applied` with the members the gateway decides and
   empty `variables`, and posts every event of the run to the gateway, a heartbeat every
   interval among them, until `dev.qory.run.exited`;
5. fetches the run's configuration again whenever the gateway's answers carry a new
   run-configuration digest, and records it in another `dev.qory.run.policy_applied`;
6. ends the run when the gateway closes it: a `410` on the link, or the gateway's `400`
   to a batch.

At each `Join` the session:

1. starts the join step, `join session <n>`, and sends the join request: the names,
   never the values, of the variables it passes a value for, and the session's model
   credential when `ModelProviderCredentialName` is set; the answer has the session's
   number, 1 for the run's first join. Behind a separate gateway, after a try that gets
   no answer, or a `503` with no code, the session flushes the run's events and sends
   the same join request again, for up to 120 seconds: the gateway may be restarting.
   When the previous join's events were not accepted by its end, the session sends the
   request only once they are, within the same 120 seconds;
2. checks the session's places, prepares the runtime and resolves the variables, then
   ends the join step `succeeded` with `-1`;
3. records `dev.qory.session.started`, with the runtime, the command, `terminal`, the
   image and the harness's sources, and `dev.qory.run.policy_applied` with the session's
   variables, the credential variables and the harness's hosts;
4. behind a wall, records the image step, when the policy's image is a reference that
   no step fetched yet (`FetchImage`), around the check of the image's manifest at its
   registry, the image's fetch and the check of its user, and the wall step, `start the wall`, around the wall's start up to the
   runtime's start;
5. writes the session's environment file at `Run.SessionEnvPath()`: the runtime's
   whole environment, one JSON object of strings, mode `0600`. Behind a wall it is
   `/qory/session-env.json` inside, read-only, with the image's `ENV`; without one it is
   `session-env.json` in the run directory. `Close` removes it;
6. starts the runtime, in no step, records `dev.qory.session.exited` when it exits, and
   returns once the gateway accepted that batch, or the run ended. A session with no
   runtime that joins during a `copy` step runs while that step is open.

A join the gateway refuses, `403`, or that fails the session's checks, ends its join
step `failed` with `-1` and records `dev.qory.session.exited` `failed`, `-1` and
`duration_ms` 0. A `403`, or a check with a refusal code, gives that code as `reason`
and returns a `*session.Refusal`. A check failure with no code has no `reason` and
returns a plain error. A session that
fails after `dev.qory.session.started` and before its runtime starts, at the image's
pull or the wall's start, writes the error's text as a line of the session and of the
step, ends the step `failed` with `-1`, and records `dev.qory.session.exited` `failed`
with `-1`. `Join` returns an error and writes nothing while a host step is open: "exit
step 1 before the join: a session does not join during a host step". The one exception
is a session with no runtime (`SessionSpec.Runtime` nil) during a `copy` step, such as
qory's copy of the work out of the wall: its steps take the next numbers and start and
end inside the `copy` step, and you exit the `copy` step after `Join` returns. A
session with a runtime during a `copy` step gets "exit step 1 before the join: only a
session with no runtime joins during a copy step".

On the local link every batch names its run in `X-Qory-Run-Id`; the link carries no
secret, since the session and the gateway check that the socket's peer runs as their
user. That uid is the whole of the local link's trust: a process of the same user that
reaches the socket can post a batch into a local run whose id it knows, fetch the run's
configuration again, or end the run. `gateway.Start` with `gateway.Config.NoLinkSocket`
serves no socket, only the link in memory, to a session in the same process as the
gateway.

`gateway.Start` limits core dumps of the process that calls it and debugger access to
it, and with `gateway.Config.LockMemory`, on Linux, out of swap. The
settings stay for the life of the process. Call `gateway.HardenProcess` first in
`main` to limit core dumps and debugger access before the program reads its
configuration, a key or its environment; `Start` makes the same calls again. See
[the gateway's process](credentials.md#the-gateways-process).

Without a wall the agent reaches the gateway's proxy through the session's forwarder, on
loopback; behind one, through the wall's relay and the run's forwarder.
On the local link every connection to the proxy opens with the relay's preamble and the
run's proxy secret, which the forwarder writes. Behind a wall the wall's relay opens each
connection to the run's forwarder with the run's hop token, a second secret that the
forwarder checks and takes off; the proxy secret never enters the wall. Without a wall
the agent's proxy URL is the forwarder on loopback with a password,
`http://qory:<password>@127.0.0.1:<port>`, the password a secret the session makes for
the session's forwarder alone, 32 bytes from the system's random source in base64url,
which lives as long as the session and is never logged or recorded. A connection to the forwarder
carries one request, a `CONNECT` and its tunnel or one plain HTTP request and its reply,
so every request is checked: it must carry the password in its one
`Proxy-Authorization`, Basic, the user name ignored. The forwarder takes the header off,
passes the request on with `Connection: close`, passes on nothing the agent sends after
a plain request, and closes the connection at the end of its reply; a plain request
that asks for an upgrade goes on with `Connection: Upgrade` instead, and a `101` reply
makes the connection a tunnel. It reads the proxy's reply head to an upgrade up to
64 KiB. It closes the connection at the first byte the agent sends before the reply to
an upgrade. It closes a connection without the password unanswered, before anything
reaches the gateway, so a process of another user that reaches the port reaches
nothing. At most 128 connections at once wait to show the password or the hop line; one
more closes the one that has waited longest. A process of the agent's user can read the
agent's environment, and the password in its proxy URL with it, so the password keeps
out the machine's other users, not the agent's user: the same user is trusted, as on the
local link. Behind a separate gateway the forwarder reaches the gateway's one address
over TLS instead, where a bound connection opens the run's proxy with the run key: see
[the session behind a separate gateway](#the-session-behind-a-separate-gateway).

### The build join and the switch of the image

A run that builds its image runs its build session first, then switches to the image the
build made, then runs its agent sessions in that image. Set `OpenSpec.StartImage` to
the name of the machine's build image, one of `OpenSpec.Images` with nested Docker, and
keep `OpenSpec.Image` the machine's normal default: the run opens in the build image
when its policy selects none, and the switched image starts as any image by reference
does.
A policy that selects an image wins over `StartImage`. `Open` refuses a `StartImage`
without a `Wall`, and one that names none of `Images`, `image_unknown`, before the run
request:

```go
openSpec.Image, openSpec.StartImage = "base", "build" // the default, and the build image with nested Docker
run, err := session.Open(ctx, openSpec)                // opens in "build" when the policy selects no image
// ...
_, err = run.Join(ctx, session.SessionSpec{Build: true, Docker: true, Command: "/qory/helper", Args: buildArgs, Dir: work,
	Mounts: []wall.Mount{{Path: out}}}) // Docker: the build session gets a Docker daemon
img, err := run.SwitchImage(ctx, "registry.example/build/app@sha256:…")
err = run.FetchImage(ctx)                // fetches img.Ref, as for any image by reference
res, err := run.Join(ctx, agentSpec)     // session 1, in the switched image
```

1. **The build join.** A `Join` with `SessionSpec.Build` is the run's build join, before
   any other join. Leave `Runtime`, `Setup` and `After` empty: `Join` refuses each. The
   join request has `build: true` and no model key, and the gateway gives the build join
   no number, so the agent's join after it is session 1. The session writes one step of
   kind `build_join`, `build join`, from before the join request until the build
   session's launch exits: the launch's output is the step's log and its exit status the
   step's `exit_code`. It writes no `join`, `image` or `wall` step, no
   `dev.qory.session.started`, `dev.qory.session.exited`, `dev.qory.session.resume` or
   session `dev.qory.run.policy_applied`. The result has `Session` 0 and `SessionDir`
   `sessions/build/` (`session.BuildDir`). The build session gets `QORY_RUN_ID`, and
   neither `QORY_SESSION`, `QORY_RUN_API` nor `QORY_HOST_URL`, and no proxy password.
   It gets none of the run's variables: none of the server's, `Variables.Run`,
   `Variables.Machine` or `LaunchDefaults`, also by an `AGENT_` name, the server's
   `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` among them. `OnVariables` records each
   as lost, `session.WhyBuild` (`build`), and `AgentEnv` of the build join's spec
   leaves them out too. `LaunchFixed` and `Env` reach it as they reach any session, so
   pass there only what the build needs. The names Forager, the wall and nested Docker
   set still reach it: the proxy variables, `NO_PROXY`, the CA variables and
   `DOCKER_CONFIG`.
   A run with no wall takes no build join, since it cannot switch: "Open the run with a
   wall for the build join". A run whose setup container still runs takes none either,
   since the container would get the build-only credential: "Call RemoveSetup before
   the build join"; and `Setup` during the build join is refused, as during any join. When the build join fails, such as on the gateway's refusal
   of its join request, the failure's line is the step's last log line, and the step
   ends failed. When its join request got no answer, the gateway may have taken it:
   every call after it but `Close` returns "Open a new run: the gateway may have taken
   the build join".
2. **The switch.** `Run.SwitchImage(ctx, ref)` sends the link's `switch_image` with ref,
   a reference pinned by digest, and returns the image the gateway decided: ref, under
   the runtime and nested Docker of the `OpenSpec.ImagePrefixes` entry that covers it,
   or else under the runtime of the machine's default image, `OpenSpec.Image`, never the
   `StartImage`'s, with no nested Docker. The session then removes the run's wall and
   starts it again for that image, with a new forwarder that gets the run API check
   when `SetRunAPICheck` set one, before or after the build join. It then reloads the
   run's configuration, which no longer has the build-only credential, and records its
   `dev.qory.run.policy_applied`, before `SwitchImage` returns. When that reload fails,
   `SwitchImage` returns "Call SwitchImage again with the same reference", and joins and
   steps return the same until it loads. The run's credential hosts are the switch answer's
   from then on, so the build-only credential's hosts count neither for `FetchImage`
   nor for a join. The same ref again returns the same image. Another ref
   after a switch returns "Open a new run to switch to another image", with no request.
   A reference the gateway refuses is a `*session.Refusal` with its code:
   `image_not_pinned` for one not pinned by digest, `image_not_allowed` for one under
   none of the machine's allowed prefixes.
3. **Before the switch.** In a run that had its build join, `Join`, `RunStep`, `RunAfter`, `Setup`
   and `FetchImage` return "Call SwitchImage before …" and write nothing, and so does a
   second build join ("Open a new run to build again"). `AgentEnv`, `SetupEnv` and `Inside` return
   the same errors as `Join` for their spec. `SwitchImage` refuses a run with no build
   join, a setup container that still runs, and a call while the build session runs. When the wall did not start again in the switched
   image, call `SwitchImage` again with the same ref: until then, joins and steps return
   "Call SwitchImage again".
4. **A read-only session after a build.** A join with `WorkspaceReadOnly` whose `Dir`,
   or one of whose `Mounts` of either mode, is, contains or lies inside the build join's
   `Dir` or one of its writable `Mounts` is a refused join,
   `workspace_shared_with_build`, with its `dev.qory.session.exited`. A read-only mount
   of the build join is no such place.

### The host proxy

`(*session.Run).HostProxy` starts a forwarder on loopback for programs on the host,
for every run, walled or not, and returns a `session.HostProxy`:

- `ProxyURL` is `http://qory:<password>@127.0.0.1:<port>`. The password is 32 bytes
  from the system's random source in base64url, made for this forwarder alone. The
  forwarder checks it on every request as an unwalled session's forwarder does: one
  request per connection, the password in its one `Proxy-Authorization`, Basic. On one
  machine the forwarder opens each connection to the gateway's proxy with the run's
  proxy secret; behind a separate gateway it dials the gateway's one address with the
  run key. The run's policy and credentials apply, so the gateway sets the token of a
  fetch, and no token is on the machine.
- `Env` is `HTTP_PROXY`, `HTTPS_PROXY`, their lower-case forms and `NO_PROXY`, set to
  `ProxyURL` as for an unwalled session, and `NODE_USE_ENV_PROXY=1`, then each
  variable of `CAEnv` set to `CABundle` when the run has a certificate authority.
- `CABundle` is the path of `ca-bundle.pem` in the run directory, the machine's
  authorities and then the run's certificate, no key; empty for a run with no
  authority. `Open` writes the file for every run with an authority, walled or not.
  On a machine with none of the CA bundle files Forager reads, a walled run opens
  without the file, and `HostProxy` returns "install a CA bundle at /etc/ssl/cert.pem
  or /etc/ssl/certs/ca-certificates.crt: programs that use the host proxy trust the
  run's certificate only through a bundle, and this machine has none of the files
  Forager reads"; a run without a wall does not open.
- `Close()` ends it: its port takes no connection, and every connection through it
  closes. `Join` closes every open host proxy before its join request, and `Close` does
  too, so the password opens nothing while a session runs. `Setup` with `Unprivileged`,
  `RunStep` and `RunAfter` close every open host proxy and stack proxy before the container starts,
  so no host work with the run's credentials runs while that container can write the
  run's binds. `HostProxy` returns an error
  while a `Join` runs, after `Close`, for a walled run with no bundle, and when the port
  cannot be opened. During a `copy` step it returns "exit step 1 before you start the
  host proxy: a join during a copy step closes the host proxy". It also returns an
  error when a session's wall could not be removed and may still run, so a push does
  not run beside the agent's container: `Open a new run. The wall of session 1 could
  not be removed and may still run, so this run takes no more sessions.`

Set `ProxyURL` and `CABundle` in the environment of the program that needs them, such
as git's, and not in the calling process's environment, which every child inherits, the
session's runtime included. Forager writes the password into no event, no run file and
no report line. Where a runtime prints it, the record contains `qory-proxy-password` in
its place, as for the password of a session's forwarder.

```go
h, err := run.HostProxy()
if err != nil {
	return err
}
fetch := exec.Command("git", "fetch", "--depth=1", "origin", "main")
fetch.Env = append(os.Environ(), "GIT_CONFIG_COUNT=2",
	"GIT_CONFIG_KEY_0=http.proxy", "GIT_CONFIG_VALUE_0="+h.ProxyURL,
	"GIT_CONFIG_KEY_1=http.sslCAInfo", "GIT_CONFIG_VALUE_1="+h.CABundle)
err = fetch.Run()
h.Close()                                         // Join closes it too
```

`(*session.Run).StackProxy` starts a forwarder of the same kind for qory's fetch of the
run's harness definition. Call it after `Open` and before the run's first `Join`. It
returns a `session.HostProxy`:

- `ProxyURL` and `Env` are as for `HostProxy`, with a password made for this forwarder
  alone. Every connection through it reaches the run's stack proxy, not the run's
  proxy. On one machine the forwarder opens each connection to the gateway's proxy with
  `QORY-RELAY` and the run answer's `stack_proxy_secret`. Behind a separate gateway it
  dials the gateway's one address with `QORY-STACK` and the run key.
- The stack proxy passes a CONNECT or a plain HTTP request to a host of
  `gateway.Config.StackHosts` or of the run configuration's `stack_hosts`, on any port,
  in enforce mode. It sets the run configuration's harness credentials alone
  ([credentials](credentials.md#harness-credentials)), and reads the requests to their
  hosts with the run's certificate authority. The node's policy,
  `gateway.Config.Policy`, decides each host of the run configuration's `stack_hosts`:
  the host passes when the node's policy allows it, under its mode, and has no path
  rule for it, since the stack proxy does not check the node's path rules.
  The node's policy does not decide the hosts of `StackHosts`. The run's policy is not
  checked. Each decision is a `dev.qory.run.egress` with `channel: stack`, and
  `gateway.Config.Report` gets one line for it, with the list of the entry that allowed it, such as "run <id>:
  stack fetch to git.example.com:443 allowed by gateway.stack_hosts entry
  git.example.com" or "run <id>: stack fetch to git.example:443 allowed by the run
  configuration's stack_hosts entry git.example". A host both lists allow is reported
  with `gateway.stack_hosts`. A refusal at `gateway.Config.RunLimits` is reported at
  most once a second per limit. Until the run's first join request the stack proxy
  counts its connections and requests apart from the run's proxy, at the same limits.
  A host outside both lists gets a `403` with this body:

  ```
  qory: add other.example.net to stack_hosts in forager.yaml or in the run configuration.
  qory: egress to other.example.net:443 denied by the gateway: the host is in neither stack_hosts list
  ```

  A host of the run configuration's `stack_hosts` that `StackHosts` does not list gets
  a `403` with this body when the node's policy does not allow it:

  ```
  qory: allow git.example in the node's policy, or list it in gateway.stack_hosts.
  qory: egress to git.example:443 denied by the gateway: the node's policy does not allow this host of the run configuration's stack_hosts
  ```

  and with this body when the node's policy has path rules for it:

  ```
  qory: list git.example in gateway.stack_hosts: the node's path rules cover it.
  qory: egress to git.example:443 denied by the gateway: the node's policy has path rules for this host, which the stack proxy does not check
  ```

  The report line of a refused host ends with the same cause, such as "run <id>:
  stack fetch to other.example.net:443 denied: the host is in neither stack_hosts
  list".
- Behind a wall or a separate gateway the stack proxy is guarded as the run's proxy
  is. It reaches the gateway's machine or a private network address only for a host
  that the allow list of `gateway.Config.Policy` and `StackHosts` both list by name,
  not by a `*.` pattern, and never a link-local or cloud metadata address. The run
  configuration's `stack_hosts` open none of these addresses. The guard
  refuses a host by its address and when its name resolves to such an address at dial
  time. The gateway's machine or a private network address gets a `403` with this
  body:

  ```
  qory: to fetch the harness definition from the gateway's machine or a private network address, list git.internal by name, not a *. pattern, in the allow list of the node's policy and in gateway.stack_hosts in forager.yaml.
  qory: egress to git.internal:443 denied by the gateway: the stack proxy reaches such an address only for a host listed by name in both, and never a link-local or cloud metadata address
  ```

  A link-local or cloud metadata address gets a `403` with this body:

  ```
  qory: fetch the harness definition from another host: the gateway never reaches a link-local or cloud metadata address, and 169.254.169.254 is one or resolves to one.
  qory: egress to 169.254.169.254:80 denied by the gateway: no entry of gateway.stack_hosts or of the node's policy opens a link-local or cloud metadata address
  ```
- When the run has a certificate authority, as a run with a harness credential has,
  `CABundle` is its bundle and `Env` sets its CA variables, as for `HostProxy`.
  Otherwise `CABundle` is empty, and `Env` sets no CA variable. That is also the case
  on a walled run whose bundle could not be written, such as on a machine with none of
  the CA bundle files Forager reads, where `HostProxy` returns the error.
- `Close()` ends it as it ends a host proxy. The run's first `Join` closes it before
  the join request. At that join request the gateway closes the stack proxy, whatever
  the answer, and every connection through it, one opened before the join among them.
- `StackProxy` returns "Call StackProxy before the run's first Join: the gateway
  closes the stack proxy at the first join request." once the run's first `Join` has
  reached its join request, while that `Join` runs and after it returns. It returns
  "Call StackProxy after the run's other call returns: another call of the run is
  running." while another call of the run, such as `Setup` or `Close`, runs before any
  join request. It returns "Open another run: this run is closed." after `Close`, and an
  error when the port cannot be opened.

qory sets `gateway.Config.StackHosts` from `gateway.stack_hosts` in `forager.yaml`.
`gateway.Start` accepts a lower-case host name, an IPv4 address or a `*.` suffix, and
refuses any other entry, such as "Set StackHosts[0] to a lower-case host name, an IPv4
address or a *. suffix, such as git.example.com. It is "https://git.example.com"."

The run configuration's `stack_hosts` come from Qory Apiary: 1 to 32 entries in
the grammar of the policy's `egress.allow`, such as `["git.example",
"api.git.example"]`. They are fixed when the run starts: a reload whose run configuration
lists other `stack_hosts` fails, the policy in force stays, and `gateway.Config.Report`
gets "the reload failed: start another run to use other stack hosts: a run's
stack_hosts are fixed when it starts".

```go
s, err := run.StackProxy()                        // before the first Join
if err != nil {
	return err
}
fetch := exec.Command("git", "clone", "--depth=1", "https://git.example.com/harness.git")
fetch.Env = append(os.Environ(), "GIT_CONFIG_COUNT=1",
	"GIT_CONFIG_KEY_0=http.proxy", "GIT_CONFIG_VALUE_0="+s.ProxyURL)
if s.CABundle != "" {
	fetch.Env = append(fetch.Env, "GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_1=http.sslCAInfo", "GIT_CONFIG_VALUE_1="+s.CABundle)
}
err = fetch.Run()
s.Close()                                         // Join closes it too
```

Give git `ProxyURL` and `CABundle` through its configuration, as the example does, and
leave `Env` out of git's environment. `Env` contains `NO_PROXY=localhost,127.0.0.1,::1`,
and git sends a request to a host that `NO_PROXY` lists past `http.proxy`, so a harness
host on loopback would not go through the stack proxy.

A git push through the push proxy ([the push proxy](#the-push-proxy)), or through the
host proxy to a host the run's proxy terminates, gets the gateway's
`dev.qory.run.target_write` (`event.RunTargetWrite`): `event.WriteStarted` as
the push goes to the host, then `event.WriteChanged`, `event.WriteRefused` or
`event.WriteCut` from git's answer. The session writes none, and a link batch with one
is refused. See the contract's README, §The events, Writes to a target.

Each connection or request whose `dev.qory.run.egress` is `connected` gets the
gateway's `dev.qory.run.egress_ended` (`event.RunEgressEnded`). The session writes
none, and a link batch with one is refused. See the contract's README, §The events,
Ends of connections.

Write the host work as steps, one at a time, so a reader shows each step, the step that
failed and its lines. A session with no runtime may join during a `copy` step, and the
steps of that join start and end inside the `copy` step:

- `(*session.Run).StartStep(kind, name)` writes `dev.qory.run.step_started` with the
  run's next step number, shared with each join's steps, and returns a `*session.Step`.
  `kind` is `event.StepFetch`, `event.StepCompose`, `event.StepBuild`, `event.StepPush`
  (host work that sends the run's commits), `event.StepMachine` (the start of the
  machine the run runs on), `event.StepCopy` (host work that copies the session's work
  out of the wall), `event.StepMerge` (host work that brings the change up to date with
  its base: for a repository, a merge of the base into the change's branch),
  `event.StepCommit` (host work that records what a session left in the workspace and
  checks it: for a repository, a commit of the files the session left uncommitted; qory
  checks that commit), or `event.StepHost` (other host work of the caller's, outside
  every session, that no other kind covers; the step's name describes the work). The
  run's masker replaces each forwarder's password, each value of `OpenSpec.Masker` and
  each server's variable value of 8 characters or more, apart from `QORY_RUN_SYSTEM`'s
  and `QORY_RUN_REPOSITORIES`', in `name`, and a `name` that contains `qak_`, `qrk_`,
  `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` is a phrase in its
  place. Pass a `name` with no URL userinfo, token or other credential: `StartStep`
  writes any other secret in `name` as given.
- `(*session.Run).StartStepAt(kind, name, at)` is `StartStep` for a step that started
  at `at`, before the call, such as the start of the machine. Its
  `dev.qory.run.step_started` has `at` as `started_at`, in RFC 3339 and UTC with
  milliseconds. Only the run's first step may start before the run opened.
- `(*session.Step).Log(b)` writes the step's lines, such as what the fetch or the
  compose prints: each line is a `dev.qory.run.log` with `stream` `stderr`, the step's
  number as `step` and no `session`, cut at 4096 bytes as a session's lines on pipes
  are, and goes to `output.log`. The run's masker replaces each forwarder's password,
  the host proxy's included, and each value of `OpenSpec.Masker` and each server's
  variable value of 8 characters or more, apart from `QORY_RUN_SYSTEM`'s and
  `QORY_RUN_REPOSITORIES`', in the lines, within one call: pass whole lines, because a
  value split across two calls stays as written. Pass an error's text through
  `accesskey.ShownError`, which replaces a text that contains an access key secret, a
  run key, a run code or an enrolment code.
- `(*session.Step).Exit(state, exitCode)` writes `dev.qory.run.step_exited` with
  `state`, `succeeded`, `failed` or `cancelled`, `exitCode`, the exit status of the
  step's process or `-1` when it has none, and `duration_ms`, which Forager measures
  from `StartStep`, or from `StartStepAt`'s `at`.
- `(*session.Step).ExitAt(state, exitCode, at)` is `Exit` for a step that ended at
  `at`, before the call: `duration_ms` is the time from the step's start to `at`.
- `Close` ends a step still open `cancelled` with `-1` before `dev.qory.run.exited`.

Start a step before the first `Join`, between two `Join`s, or after the last `Join`
returns and before `Close`. Each error starts with the fix, and writes nothing:

| Call | When | Error |
|---|---|---|
| `StartStep` | a kind other than fetch, compose, build, push, machine, copy, merge, commit and host | `Start a host step of kind fetch, compose, build, push, machine, copy, merge, commit or host.` and, on a second line, `The kind "setup" is not one of them: Join writes the join, image, wall, setup and after steps.` |
| `StartStep` | while a `Join` runs | `start the host step after Join returns: a session of the run is still running` |
| `StartStep` | while step 1 is open | `exit step 1 before the next host step starts: one host step is open at a time` |
| `StartStep` | after `Close` | `open a new run for the host step: the run is closed` |
| `Join` | a session with a runtime while copy step 1 is open | `exit step 1 before the join: only a session with no runtime joins during a copy step` |
| `Log`, `Exit` | while a `Join` runs, such as the `Join` of a session with no runtime during a `copy` step | `write step 1's lines after Join returns: a session of the run is still running`, `exit step 1 after Join returns: a session of the run is still running` |
| `Exit` | a state outside the three | `exit the step with succeeded, failed or cancelled, not "skipped"` |
| `Log`, `Exit` | after the step exited | `start a new step for these lines: step 1 exited`, `start a new step: step 1 exited already` |
| `StartStepAt` | a zero `at` | `give the step a start time: the time is zero` |
| `StartStepAt` | an `at` after this machine's clock | `start the step at a time that has passed: 2026-12-09T10:00:00.000Z is after this machine's clock, 2026-12-09T09:00:00.000Z` |
| `StartStepAt` | an `at` before the end of step 1, the step that ended last | `start the step at the end of step 1 or later: 2026-12-09T08:59:00.000Z is before that end, 2026-12-09T08:59:30.000Z` |
| `StartStepAt` | an `at` before the run's open, for any step but the first | `start the step at the run's open or later: 2026-12-09T08:59:40.000Z is before the open, 2026-12-09T09:00:00.000Z` |
| `ExitAt` | a zero `at` | `give step 1 an end time: the time is zero` |
| `ExitAt` | an `at` after this machine's clock | `exit step 1 at a time that has passed: 2026-12-09T10:00:00.000Z is after this machine's clock, 2026-12-09T09:00:00.000Z` |
| `ExitAt` | an `at` before the step's start | `exit step 1 at its start or later: 2026-12-09T08:58:00.000Z is before its start, 2026-12-09T08:58:30.000Z` |
| `ExitAt` | an `at` before the end of step 2, a join's step inside copy step 1 | `exit step 1 at the end of step 2 or later: 2026-12-09T09:01:00.000Z is before that end, 2026-12-09T09:01:30.000Z` |

```go
step, err := run.StartStep(event.StepFetch, "fetch github.com/example-org/app")
if err != nil {
	return err
}
state, code := event.StateSucceeded, 0
if err := fetch.Run(); err != nil {
	step.Log([]byte("qory run: the fetch failed: " + accesskey.ShownError(err).Error() + "\n"))
	state, code = event.StateFailed, fetch.ProcessState.ExitCode()
}
if err := step.Exit(state, code); err != nil {
	return err
}
```

A walled run's `(*session.Run).Setup` writes its steps itself, and
`(*session.Run).RemoveSetup(ctx)` removes its setup container, and
`RemoveFurtherSetup(ctx, name)` a further setup's
([a further setup](wall.md#a-further-setup)): see
[setup in a separate container](wall.md#setup-in-a-separate-container). Call
`RemoveSetup` when no session is running and no host step is open: between `Setup` and
the first `Join` for a read run, or after a session ended and before a `push` step when
the agent needs the setup container. It returns once the setup container is gone: every
process in it has ended, and the name `qory-setup` no longer resolves, for a later `Join`
too. It writes the `wall` step `remove the setup container`.
In an open run with no setup container, which includes a run where it removed that
container, it returns nil and writes nothing, also after a join or during a host step, so
you need no condition around it. After a `Setup` whose start of the setup container
failed, it still removes the container, which the engine may have started, and writes
the step: a container that is gone is not an error, and the setup's failure stays.
Each error before the step starts with the fix, and removes and writes nothing. A removal
that fails ends the step `failed`, or `cancelled` when `ctx` ended, and the setup
container may still run and change the working folder: close the run, and run no `push`
or other host step that reads the folder after this error. No session joins the run
after it, also when a later `RemoveSetup` succeeds, and `Close` tries the removal again.

| When | Error |
|---|---|
| while a `Join`, with its session, a `Setup` or another call of the run runs | `Call RemoveSetup after the run's other call returns: another call of the run is running.` |
| the setup container runs, and the agent's container of session 1 could not be removed | `Close the run: the agent's container of session 1 could not be removed and may still run, so the setup container stays until the close.` |
| the setup container runs, while step 1 is open | `Exit step 1 before you remove the setup container: one host step is open at a time.` |
| after `Close` | `Remove the setup container before the close: the run is closed.` |
| the removal fails | `Close the run: the setup container may still run, so no session can join: ` and the wall's error |

The error for the agent's container of session 1 matches `wall.ErrContainerKept` with
`errors.Is`, and so does the error of a removal that fails with the Docker wall.

`(*session.Run).ContainerKept()` reports whether a container of the run that can write
the run's binds may still run outside a session:

- It is true once removing the agent's container of a session, as the session ended,
  After's container, or the setup container, in `RemoveSetup`, failed, and stays true.
- With a wall whose enclosure has no `Unwrap`, it is also true from the end of the first
  session until `Close`, since the agent's container stays until the close.
- During a session it does not count the container of the session that runs.

Run host work on the run's binds before `Close`, such as a `push` step, only after
`Join` returned and `RemoveSetup` returned nil, and only while `ContainerKept()` is
false. Otherwise wait for `Close` and read `session.Closed.WallKept`. The run's image
container, which never starts and has no network, and the relay, which binds the helper
alone, read-only, stay until the close and do not count, since neither can write a bind.
After `Close` it equals `session.Closed.WallKept`. It reads no file and takes no lock,
so a call returns at once, also while a session runs.

### Step containers

`(*session.Run).RunStep(ctx, spec)` runs one command of the caller's in a step
container: a new container of the run's image on the wall's inside network, such as a
check the work must pass. Use it for a command that needs the work's folder and the
run's allow list, and no credential:

```go
res, err := run.RunStep(ctx, session.StepSpec{
	Name:    "step first/ac-1-x",
	Command: []string{"/bin/sh", "-c", "make test"},
	Dir:     workspace,
	Timeout: 10 * time.Minute,
})
if err != nil {
	return err
}
if res.ExitCode != 0 {
	fmt.Printf("the check failed with %d:\n%s", res.ExitCode, res.Output)
}
```

The step container runs as the wall's user with every capability dropped and
`no-new-privileges`, with
`Dir` writable at `/workspace` in every run, `Mounts` with the checks of
`SessionSpec.Mounts` and, for a run with an
authority, the bundle. The wall mounts no helper in it: a program that the image does
not have comes in a read-only mount of `Mounts`. `Image` is empty or the run's image by
its name or reference: the node's policy sets the image, so any other is refused. Its environment
has the relay's proxy variables, the bundle's variables and then `Env`: no placeholder
and no `QORY_RUN_API`. It has no nested Docker daemon and no hook socket.
The Docker wall pins the engine's built-in seccomp profile on it and refuses a step on an
engine where a step could mount ([the wall's docs](wall.md#step-containers-and-the-engine)).

Set `Env` to the values of `Run.SetupEnv` that the step's command needs, `NAME=value`.
Before the step starts, `RunStep` refuses them as `Setup` refuses `SetupSpec.Env`, with
"step" in place of "setup". It also refuses an entry that is not `NAME=value`, a value
with a line break, a value that is not UTF-8 text, and a value that it cannot mask: one
of more than 16384 bytes, or one past `mask.MaxSecrets` values in the run's masker. It
masks each value that is not empty, a short one too, with `***` in the step's lines,
`Output` and error, with the same masker as the run's secrets, so a value that contains
a run secret, such as a URL with a password, is one `***`. It does not mask the files
that the step writes. The Docker wall writes the values into the step's environment
file, which only the user running Forager reads, as for the setup container, and puts
none on a command line.

A step runs under the engine's default runtime, never under the run's, also in a run
with nested Docker: a runtime such as `sysbox-runc` lets a process mount, so a step
could mount over its read-only places. The wall refuses an engine whose default runtime
`wall.StepRuntimes()` does not list. A run whose image sets a runtime that
`wall.StepRunRuntimes()` does not list, such as `runsc`, runs no step: `RunStep` returns
`Run steps in an image with a runtime that steps support.` and, on its second line,
`The run's image <image> sets runtime <runtime>. Steps run in an image that sets no
runtime or one of <the list>.` Both lists are in `wall/step-runtimes.json`.

`Mounts` differ from a session's in one way: a mount with no `Target` whose path lies
below `Dir` is bound over the bind it lies in, at its names below `/workspace`, read-only
or writable. Use it to keep the files of a check read-only in a clone that the step
otherwise writes:

```go
mounts := []wall.Mount{
	{Path: filepath.Join(clone, "checks")},                             // writable, a mount point
	{Path: filepath.Join(clone, "checks", "check.sh"), ReadOnly: true}, // read-only
}
```

`Dir` must not lie inside another writable mount or be listed as one: a read-only mount
below it is then `mount_mode_conflict`, as for a session. A read-only mount must lie one
name below `Dir`, or each folder between `Dir` and it must be a mount too, as `checks` is
here: the step can rename any other folder there, and the bind moves with it. Otherwise
`RunStep` returns `mount_mode_conflict` with the text `List <folder> as a mount, or move
the mount <path> one name below the workspace <Dir>.` and, on its second line, `The step
can rename <folder>, and the bind moves with it`.

`RunStep` also returns these:

- A read-only file with more than one hard link: `mount_mode_conflict`, `Remove the other
  hard links to the mount <path>, or write it again as a new file.` The step could write
  it through another name. The files inside a read-only folder mount are not checked for
  hard links: write each of them as a new file.
- A symbolic link on the way from `Dir` to a mount, the mount's last name included:
  `mount_target_conflict`, `Remove the symbolic link <link> from the workspace <Dir>, or
  list the path it resolves to.`
- A mount inside a read-only mount is reached through that mount's bind, as for a
  session, and a writable one there is `mount_mode_conflict`.
- A mount with a `Target` whose path lies below `Dir`: `mount_mode_conflict` or
  `mount_target_conflict`, as for a session.
- A mount with a `Target` at or below `/workspace`: `mount_target_conflict`, as in a run
  whose policy sets its image by reference.
- While a setup container with `Unprivileged` runs, a mount below `Dir` that the setup
  container can write: `Call RemoveSetup before the step: the setup container can write
  <place>, where the step binds <path>.` A step with no mount below `Dir` runs beside it.

Each writable mount below `Dir`, a file too, is a mount point in the step container, so
the step cannot rename, delete or replace it: the call fails with `EBUSY`, and a `git
clean` or a checkout that replaces it fails. A step's `Dir` and each mount below it are
shown below `/workspace` in every run, whatever the policy sets for the image, and the
paths of the bind that `Dir` lies in are written in `Command` below `/workspace`. When
`Dir` is part of no other mount, `/workspace` is the mount point of `Dir`'s bind, so the
step cannot rename it (`EBUSY`), and no bind below `Dir` moves. When `Dir` lies inside a
writable mount, that mount is at `/workspace` and `Dir` below it, where the step can
rename `Dir`; no bind moves then either, since a read-only mount below `Dir` is
`mount_mode_conflict` there and a writable one is reached through the outer mount.
`Join` keeps its checks: a read-only mount below the workspace is `mount_mode_conflict`
there.

Known limit: on a disk that ignores the case of names, shared into the engine's virtual
machine as with Docker Desktop on macOS, the step can reach a read-only file through
the same name in another case, such as `CHECK.SH` for `check.sh`. That name is not the
mount point, so a write through it changes the file. Keep `Dir` on a disk that keeps
the case of names, as on Linux, when a step must not change its read-only mounts.

While a step container may run, the run's forwarder marks every connection of the wall's
relay as unprivileged. The gateway's proxy applies the run's allow list to each request
and records it, sets no credential on it but one with `steps: "read"` on an exact `GET`
or `HEAD` ([package sources for steps](credentials.md#package-sources-for-steps)), sends
none to a tool, which gets `403` with the rule `wall:unprivileged`, and returns `403`
`unprivileged` for each run API request. A setup container started with `SetupSpec.Unprivileged` gets the same
treatment, and `RunStep` runs beside it; beside a setup container without it, `RunStep`
returns `Start the setup with Unprivileged to run steps: the setup container gets
credentials.` A `Join` beside an unprivileged setup container returns `Call RemoveSetup
before the join: the setup container runs with Unprivileged.`, and `HostProxy` returns
`Call RemoveSetup before HostProxy: the setup container with Unprivileged can write the
run's binds.`, so no host work with the run's credentials reads the binds while that
container can still change them. `StackProxy` returns the same text with `StackProxy` in
place of `HostProxy`. `PushProxy` waits for every setup container.

The first `Join`, or `Setup` without `Unprivileged`, after one or more steps or an
unprivileged setup sets a new hop token in the forwarder and stops the marking, then
removes the relay and starts it again with the new token. A connection the old relay
still held is closed at the forwarder, so no byte of a step reaches the proxy unmarked,
however late it arrives. Steps that follow one another share one restart. A restart that
fails fails the join with `Run the join again, or close the run: the relay did not
start again after the steps.`, and the next join tries again. For `Setup` the restart
runs before the first step, so a failed restart writes nothing and returns `Run the
setup again, or close the run: the relay did not start again after the steps.`; a
`Setup` while a container of the run may still run returns the `ContainerKept` text.

`RunStep` writes one step of kind `container` named `spec.Name` with the run's masker
applied, the command's output as its lines on `stdout` and `stderr`, and its end:

| The command | `step_exited` | `StepResult` |
|---|---|---|
| exits 0 | `succeeded`, 0 | `ExitCode` 0 |
| exits with N | `failed`, N | `ExitCode` N; for N from 129 to 192, `Signal` N-128 |
| ends at the memory limit | `failed`, reason `out_of_memory` | `OOMKilled` |
| runs past `Timeout` | `cancelled`, reason `timeout` | `TimedOut` |
| adds more than 10 GiB, or leaves under 1 GiB free | `cancelled`, reason `out_of_disk` | `OutOfDisk`, and the error below |
| is stopped by `ctx` or `Close` | `cancelled` | the stop's cause as the error |
| never starts in the container | `failed`, -1 | the error below |

`Signal` is a signal or an exit. Under the step container's init, a command that
signal N ends exits with 128+N, and a command that exits with 128+N itself looks the
same: an exit of 137 may be `SIGKILL` or `exit 137`. So `Signal` is set only for 129 to
192, the Linux signals 1 to 64, and stays 0 for 193 to 255.

A program that the image does not have is the command's failure: the init of the Docker
wall's step container exits 127, and the step ends `failed`, 127. When the engine starts
nothing in the container, `RunStep` returns `Check the step's command and the run's
image: the step container did not start.`, and the engine's message is in the step's
lines and in `Output`.

In a run with `HarnessHidden`, set `HarnessHome` to the harness's home when the step
can read it, such as through `Mounts`. `RunStep` then reads the home's files before the
step, as a join does, and masks their text in the step's lines, `Output` and error,
after the run's secrets. When the home fails the join's checks, such as a link in it,
`RunStep` returns the error that `Join` returns for that home, with "step" in place of
"session", and starts no step. `RunStep` refuses a `HarnessHome` that is not an
absolute path, also without `HarnessHidden`.

Before a step starts, `RunStep` adds up the disk space that the files in the step's
writable places take, `Dir` and each writable mount: the baseline. Every 2 seconds while
the step runs, it adds up that disk space again and adds the bytes in the step
container's writable layer, as the engine reports them with `docker inspect --size`.
When the total passes the baseline by more than 10 GiB, the step is stopped as at
`Timeout`, with reason `out_of_disk`, so a step cannot fill the machine's disk. Files
that were there before the step, such as a clone, do not count. `RunStep` returns the
result and the error `Make the step write less: it wrote more than 10 GiB.`, with `The
step was stopped after <n> s; its files stay in <Dir>.` on its second line, and the
step's last line on `stderr` has the same text. The step can pass the cap by up to what
it writes in 2 seconds.

A file counts the blocks it takes on the disk, so a sparse file counts only its written
blocks, and a file with several names counts once. The count stops at the cap, so a
large folder is not read to its end. A folder that Forager cannot read counts 0: when
the wall runs the containers as a user other than this machine's, a folder of mode
`0700` that a test makes is such a folder.

The same check also stops the step, with the same reason and second line, when the file
system of a writable place, or of the engine's folder of writable layers
(`StepDataDir`), has under 1 GiB free, as `statfs` reports it on Linux and macOS: `Free
disk space on the machine, or make the step write less: under 1 GiB was left.` This
stops a step that fills the disk where no count of files sees it: in a folder that
Forager cannot read, or through files it deleted but keeps open. The step stops also
when other programs of the machine took the space. The free space is read every 2
seconds apart from the count of files, so a count that takes long, as in a folder of
millions of files, does not hold the check up. The engine's folder is Docker's
`DockerRootDir`, which the wall reads in its engine check; a step that deletes a file in
its writable layer and keeps it open fills that disk, and no count of bytes sees it. On
Docker Desktop and with a remote daemon, that folder is on the daemon's disk, not this
machine's, and is missing here: the check skips it, and the daemon's disk has no floor.

`Output` is the first 1 MiB of the masked output of both streams, in the order the bytes
arrived. `OutputCut` is true when the command wrote more. A stop sends `SIGTERM`, then
`SIGKILL` 5 seconds later. `RunStep` removes the step container before it returns.
`Close` during a step stops it, waits for `RunStep` to return, and closes the run. When
`RunStep` returns a result, the gateway has the step's events, as with
[`RunAfter`](#the-after-step-outside-a-session).

Each error before the step starts with the fix and writes nothing. A step container that
could not be removed may still run and write the run's binds: the step ends `failed`
with -1, `ContainerKept()` is true from then on, and `RunStep`, `Setup`, `Join` and the
host proxies return an error that matches `wall.ErrContainerKept`: `Remove the kept
container, then close the run: Forager could not remove it, and it may still run.`, and
on its second line the container's name and the command that removes it, which the wall
supplies, such as `docker rm -f <name>` for the Docker wall. When the run's engine
commands run with an engine selection, the command starts with its variables, such as
`DOCKER_HOST=tcp://engine.example:2376 docker rm -f <name>`, with no password.

After a build of an image, write the build as a step of kind `event.StepBuild`, then
write its result with `(*session.Run).Built(b)`. `Built` writes `dev.qory.run.built`
with the members of `session.Built`:

- `Image` as `image`: the image by its digest, `NAME@sha256:` and 64 lower-case
  hexadecimal digits, with no tag and with no `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`,
  `qecg_`, `qeci_`, `qecd_` or `qecm_` in any case.
- `Size` as `size`: the image's size in bytes, 1 or more.
- `Commit` as `commit`: the full commit id the image was built from, 40 or 64
  hexadecimal characters in lower case.
- `EnvironmentRef` as `environment_ref`: your reference to the environment the image is
  for, not empty. The run's masker replaces each forwarder's password, each value of
  `OpenSpec.Masker` and each server's variable value of 8 characters or more, apart from
  `QORY_RUN_SYSTEM`'s and `QORY_RUN_REPOSITORIES`', in it, and a reference that contains
  `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` is a
  phrase in its place, as in a step's `name`. Pass no other credential in it: `Built`
  writes any other secret as you pass it.
- `EnvironmentImage` as `environment_image`: the environment image the build pushed,
  or the one it started from, of the form of `Image`. Leave it empty if you do not
  report it: `Built` then writes no `environment_image`.
- `Base` as `base`: the base image the build pulled, of the form of `Image`. Leave it
  empty if you do not report it: `Built` then writes no `base`.

Call `Built` once per run, with no host step open, before the first `Join` or after a
`Join` returns. Each error starts with the fix, and writes nothing:

| When | Error |
|---|---|
| an image that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` | `set the built image to a reference without qak_, qrk_ or qec[npgidmr]_: each starts a secret` |
| an image with a tag, in upper case or without a digest | `set the built image to NAME@sha256: and 64 hexadecimal digits, all in lower case, with no tag` |
| an `EnvironmentImage` that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` | `set the environment image to a reference without qak_, qrk_ or qec[npgidmr]_: each starts a secret` |
| an `EnvironmentImage` with a tag, in upper case or without a digest | `set the environment image to NAME@sha256: and 64 hexadecimal digits, all in lower case, with no tag` |
| a `Base` that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` | `set the base image to a reference without qak_, qrk_ or qec[npgidmr]_: each starts a secret` |
| a `Base` with a tag, in upper case or without a digest | `set the base image to NAME@sha256: and 64 hexadecimal digits, all in lower case, with no tag` |
| a size of 0 | `set the built image's size to its size in bytes, 1 or more, not 0` |
| a commit that is not a full commit id | `set the commit of the build to a full commit id, 40 or 64 hexadecimal characters in lower case` |
| an empty `EnvironmentRef` | `set the build's environment reference: dev.qory.run.built requires a non-empty environment_ref` |
| while a `Join`, a `Setup` or another call of the run runs | `write the build's result after the run's other call returns: another call of the run is running` |
| while step 1 is open | `exit step 1 before you write the build's result: Built writes nothing while a host step is open` |
| after `Close` | `open a new run for the build's result: the run is closed` |
| a second call | `write the build's result once per run: Built wrote this run's dev.qory.run.built already` |

```go
step, err := run.StartStep(event.StepBuild, "build the environment image")
if err != nil {
	return err
}
// Build the image, write the build's lines with step.Log, then exit the step.
if err := step.Exit(event.StateSucceeded, 0); err != nil {
	return err
}
err = run.Built(session.Built{
	Image:          "registry.example/example-org/env@sha256:" + digest,
	Size:           size,
	Commit:         commit,
	EnvironmentRef: "env-example-01",
	// Both are optional: leave either empty if the build does not report that image.
	EnvironmentImage: "registry.example/example-org/env@sha256:" + environmentDigest,
	Base:             "registry.example/example-org/base@sha256:" + baseDigest,
})
```

A refusal the gateway or the server answers with a code returns a `*session.Refusal`,
with the code, the names it concerns and `From`, `apiary` or `gateway`. Its `Error` is
the refusal's `message`, the text such a run returns, such as
`register https://qory.example/v1/runs: instance_limit (status 409)`. When the last
answer of Qory Apiary as the run opens, to its registration or attach, the reload after
the attach, or its secrets request, has a `Retry-After` of whole seconds, `RetryAfter`
is that wait, at most 31 days: wait that long, then open a run with a new run id. A
run whose policy needs a wall and has none returns the error of [`wall_required`](../contracts/forager/v1/README.md#the-gateways-link)
as the session words it, and so does a run the gateway could not open for a reason
without a code.

A panic in one of the gateway's goroutines, request handlers or accept loops ends that
goroutine, request or accepted connection alone: the connection closes, an accept loop
accepts the next connection, and the gateway serves its other runs on.
`gateway.Config.Report` gets "run <id>: the gateway recovered from a panic and serves
on; send the stack below to Forager's maintainers", without "run <id>: " where the
panic is in no one run, and the stack on the lines after it. A panic while a run's
events are sent, by the gateway or by the session, ends that batch alone: the report is
"the run's event sender recovered from a panic and sends the next batch; send the stack
below to Forager's maintainers", with the stack, and the next batch is sent. Neither
report nor any log contains the panic's value, which may contain a request's header or
a credential.

### The after step outside a session

`(*session.Run).RunAfter(ctx, spec)` runs a command as `SessionSpec.After` does, but
outside every session: before the first join, between joins or after the last one. Use it
to run a test suite on the commit you made and merged after a session:

```go
res, err := run.RunAfter(ctx, session.AfterSpec{
	Command: []string{"make", "test"}, Dir: dir, Timeout: 30 * time.Minute, ResultExit: 4,
	Exec: []string{wall.HelperPath, "exec"},
})
```

`Command`, `Timeout` and `ResultExit` are `After`, `AfterTimeout` and `AfterResultExit`.
The other fields have the names and the meaning they have in `SessionSpec`. Of `Mounts`,
the container binds only the one that holds `Dir`. `HarnessHome` is not bound: its text is
masked in a run with `HarnessHidden`. `Stdout` and `Stderr` get the step's masked lines,
and nil is this process's.

Before the container starts, `RunAfter` closes the run's host, stack and push proxies,
starts the relay again after a step or an app, so that the command gets the run's
credentials, and removes the setup container. Open the proxies you need after it.

The command can write the workspace, its `.git` too. Record the commit before `RunAfter`,
and push that commit, not what `HEAD` or a branch names afterwards. Before you run git
there on this machine, check `.git/config` again and turn hooks off with
`git -c core.hooksPath=/dev/null`, since the command can write `.git/hooks`. Do not commit
what the command left.

An error means that no step was written and no container started, such as during a host
step, while the app container, a further setup or an unprivileged setup container is up,
or after the run's end. Every failure after the step's start is in the result, an
`AfterResult`, with a nil error. The error is also nil when the container could not be
removed: check that `ContainerKept()` is false before you push. The end of `ctx`, `Close`
and the run's end at the gateway remove the container as soon as the engine has made it:
the step ends `cancelled` with `-1`, or as the command ended if that came first. `Close`
waits for `RunAfter` to return.

When `RunAfter` returns a result, the gateway has the step's events, unless the run ended
there or `Report` got a line that it did not accept them within 15 seconds.

### The app container

*Experimental.* `(*session.Run).StartApp(ctx, spec)` starts the app a pass checks in the
app container, a container of the run's image, which must have Docker, between sessions.
Steps reach it at `res.Address`, `qory-app:<port>`:

```go
env, err := run.SetupEnv(sessionSpec)
if err != nil {
	return err
}
res, err := run.StartApp(ctx, session.AppSpec{
	Name:    "app start/first",
	CopyDir: passCopy,
	Command: []string{"sh", "-c", "docker compose up -d && npm start"},
	Port:    8080,
	Timeout: 5 * time.Minute,
	Env:     env,
	Pull:    []string{"postgres:16", "registry.example/org/api:2"},
})
var appErr *session.AppError
if errors.As(err, &appErr) {
	fmt.Printf("the app did not start (step %d):\n%s", appErr.Step, appErr.Output)
}
```

The container gets `/workspace`, a copy of `CopyDir` with links kept as links, and no
other place of the machine: remove `CopyDir` once `StartApp` returns. Its daemon pulls `Pull`
with the run's credentials before the copy, then starts again; an image the app pulls
later gets no credential. `Env` is values only, refused as `SetupSpec.Env` is. The app
listens on all addresses: one on `127.0.0.1` alone ends at `Timeout`.

`StartApp` writes one step of kind `app`, whose lines are the container's output until
the port opens:

| The start | `step_exited` | `StartApp` returns |
|---|---|---|
| the port opens | `succeeded`, -1 | `AppResult` with `Address`, `Pulled` and `Output` |
| an image does not pull | `failed`, -1 | `*AppError` with `PullFailed` |
| the command exits with N first | `failed`, N | `*AppError` with `ExitCode` N; for N from 129 to 192, `Signal` N-128 |
| the port does not open in `Timeout` | `cancelled`, reason `timeout` | `*AppError` with `TimedOut` |

Under `runc` in a pod, the app's Docker refuses some requests
([The app container](wall.md#the-app-container)). When the app did not start after a
refusal, the error's second sentence says what the app asked for, and the step has it as
a line. The first sentence says how the start ended, which may have another cause.

After a failure the container is removed. `StartApp` is refused while a setup container
runs, during a host step, and in a run whose image has no Docker,
`image_without_docker`. From `StartApp` until `(*session.Run).RemoveApp(ctx)`, `Join`,
`Setup` without `Unprivileged` and `SwitchImage` are refused, also after the app ended.
`RunStep` runs beside it.

After a step, ask whether the app still runs:

```go
end, err := run.AppEnded(ctx)
if err != nil {
	return err
}
if end != nil {
	fmt.Printf("the app ended: exit status %d, signal %d, out of memory %t\n", end.ExitCode, end.Signal, end.OOMKilled)
}
```

`end` is nil while the app runs. `ExitCode`, `Signal` and `OOMKilled` are as in
`StepResult`. Check `OOMKilled` first: an app that ran out of memory can exit with 0.
An app that is still ending counts as running: after a step that failed, run the step
again, then call `AppEnded` again. `AppEnded` writes nothing and stops nothing. It
returns an error when no app was started, during another call of the run, after the
close, and when the state cannot be read.

`RemoveApp` removes the app, also one that ended. It writes a `wall` step, `remove the
app container`; after a removal that fails, joins stay refused until a `RemoveApp` succeeds.

### The push proxy

`(*session.Run).PushProxy` starts a forwarder of the same kind for qory's push of the
work item's branch, in a run whose run configuration has a push credential
([credentials](credentials.md#push-credentials)). Call it after a `Join` returns, or
before the first one, with no container of the run that can write its binds running. It returns a `session.HostProxy`:

- `ProxyURL`, `Env` and `CABundle` are as for `HostProxy`, with a password made for
  this forwarder alone. Every connection through it reaches the run's push proxy, not
  the run's proxy. On one machine the forwarder opens each connection to the gateway's
  proxy with `QORY-RELAY` and the run answer's `push_proxy_secret`. Behind a separate
  gateway it dials the gateway's one address with `QORY-PUSH` and the run key.
- The push proxy allows the hosts of the push credentials' items alone, in enforce
  mode, reads each request with the run's certificate authority, and sets the push
  credentials alone, on their items' paths, with the branch guard of each item's
  `push_refs`. The run's policy is not checked there. Each decision is a
  `dev.qory.run.egress` with `channel: push`. A host no push credential is for gets a
  `403` with this body:

  ```
  qory: send only git's push through the push proxy.
  qory: egress to other.example.net:443 denied by the gateway: no push credential of the run is for this host
  ```

  A path of such a host that no item covers, such as `/repos/example-org/app/pulls/12`
  or a path of another repository, gets a `403` with this body:

  ```
  qory: send only git's push through the push proxy.
  qory: GET git.example/repos/example-org/app/pulls/12 denied by the gateway: no push credential of the run covers this path
  ```
- Behind a wall or a separate gateway the push proxy is guarded as the run's proxy is.
- The gateway keeps the push proxy open from the run's open until its close, so qory
  can push after each session. The forwarder ends at `Close()`, at the next `Join`, at
  `Setup`, `RunStep` and `RunAfter` before the container starts, and at `Run.Close`; call
  `PushProxy` again after that `Join`, `RunStep` or `RunAfter` returns, or after
  `RemoveSetup` removed the setup container.
- `PushProxy` returns "Add a push credential to the run configuration: this run has no
  push proxy." for a run with no push credential: on one machine, a run answer with no
  `push_proxy_secret`; behind a separate gateway, an open whose `policy_applied` lists
  no credential with `purpose: push`. It returns these errors too:
  - "Call PushProxy after Join returns: a session of the run is still running." during
    a `Join`;
  - "Exit the copy step before you start the push proxy: a join during it closes the
    push proxy." during a `copy` step;
  - the host proxy's error when a session's wall was kept;
  - "Push only while ContainerKept is false: a container of the run may still write
    the run's binds." while `ContainerKept` is true. `ContainerKept` stays true, so
    the run cannot push: wait for `Close` and read `Closed.WallKept`;
  - "Call RemoveSetup before PushProxy: the setup container can still write the run's
    binds." while the setup container is up;
  - the host proxy's bundle error, on a walled run with an authority whose bundle could
    not be written;
  - "Open another run: this run is closed." after `Close`;
  - and an error when the port cannot be opened.
- No wall, relay or container gets the push proxy secret or the run key, so a session,
  the setup step and After reach the run's proxy alone, which never sets a push
  credential.

```go
p, err := run.PushProxy()                         // after the session's Join returns
if err != nil {
	return err
}
push := exec.Command("git", "push", "origin", "HEAD:refs/heads/qory/wi_01")
push.Env = append(os.Environ(), "GIT_CONFIG_COUNT=2",
	"GIT_CONFIG_KEY_0=http.proxy", "GIT_CONFIG_VALUE_0="+p.ProxyURL,
	"GIT_CONFIG_KEY_1=http.sslCAInfo", "GIT_CONFIG_VALUE_1="+p.CABundle)
err = push.Run()
p.Close()                                         // the next Join closes it too
```

### The host calls

`(*session.Run).NextSession`, `(*session.Run).PushedCommits`, `(*session.Run).Findings`
and `(*session.Run).PostFindings` send the run's next-session, pushed-commits, GET
findings and POST findings requests to Qory Apiary, from the host alone. Each goes over
the gateway's link, which no container reaches, and the run API's route serves none of
their paths:

```go
answer, err := run.NextSession(ctx, []byte(`{"session":1,"state":"succeeded","reason":null}`))
var ref *accesskey.Refusal
if errors.As(err, &ref) && ref.From == accesskey.FromApiary && ref.Code == "run_ended" {
	// Qory Apiary ended the run: start no later session.
}
```

Forager reads no body of them. The gateway sends each request to Qory Apiary, signed with
its access key, and returns the answer's body as it came: a next-session answer, the
empty body of a pushed-commits `204`, or a findings answer. It sends a `POST` once. It
may send a GET findings twice, when Qory Apiary closes a kept connection before it
answers. A body is at most 4 KiB for next-session, 64 KiB for pushed-commits and 8 MiB
for POST findings; GET findings has none, and its answer is at most 16 MiB.
`PostFindings` returns an error for a body over 8 MiB, with nothing sent. Call each at
any time from `Open` to `Close`, from any goroutine, while a `Join` runs too, and from
the check of `Run.SetRunAPICheck`. A call waits at most 6 minutes; in the check, it ends
with the check's context, after 90 seconds at most. If `PostFindings` returns an error
after 6 minutes, read the findings before you send it again.

No container reaches any of the calls. On one machine, only a gateway started with
`gateway.Config.NoLinkSocket` keeps them to the process that holds the link in memory:
with a link socket, any process of the session's user that reaches the socket can send
them for a run whose id it knows.

Each returns an error that starts with the fix in a closed run and in a run without
Qory Apiary, with nothing sent. Once `Close` began or the gateway closed the run, the
error wraps `session.ErrRunClosed`: test the error with
`errors.Is(err, session.ErrRunClosed)`. In an open run without Qory Apiary, the error
does not wrap it. A refusal is an `*accesskey.Refusal`: `From` is `apiary` for Qory
Apiary's code with its status, such as `409` `run_ended`, and `gateway` for the
gateway's, such as `413` `payload_too_large` or `502` `apiary_unavailable`. A
`410` is the end of the run at the gateway, which `server.Ended` reports. A `503` with
no code, while the gateway closes or reopens the run, is a `*server.StatusError`.
Forager sends no `POST` again. Send a next-session or a pushed-commits request again
after a `5xx` or a transport failure, since Qory Apiary returns the same result for a
repeated one. Send a GET findings again at any time. When Qory Apiary's refusal has a
`Retry-After` of whole seconds, `RetryAfter` of the `*accesskey.Refusal` is that wait, at
most 31 days: wait that long before you send the request again. It is 0 for no
`Retry-After`, for `Retry-After: 0` and for any other form. A `5xx` with the code
`internal` is a `*server.StatusError`, with no wait. The contract's README, §The gateway's
link, The host calls, lists every answer.

Read the findings before you send a POST findings again. Qory Apiary has no key for a
repeated one: a second request with the same raises makes new findings. Nothing was sent
for an error that wraps `session.ErrRunClosed`, for a run without Qory Apiary, for a body
over 8 MiB, and for a refusal from the gateway with status `400`, `404`, `413` or `429`.
After any other error
Qory Apiary may have stored the findings:

```go
_, err := run.PostFindings(ctx, body)
var ref *accesskey.Refusal
unsent := errors.Is(err, session.ErrRunClosed) || len(body) > server.MaxPostFindingsRequest || errors.As(err, &ref) &&
	ref.From == accesskey.FromGateway && slices.Contains([]int{400, 404, 413, 429}, ref.Status)
if err != nil && !unsent {
	stored, err := run.Findings(ctx) // then send only what stored does not have
	...
}
```

A run has at most one `Findings` and one `PostFindings` in flight. A `429` `rate_limited`
from the gateway is a second one, or the gateway's memory budget, full (The run API,
below): send the request again after a second.

### The run API

`(*session.Run).RunAPI` gives host work a client of Qory Apiary's run API, with no key
on the machine and in the run: the gateway signs each request with its access key. It
returns an `*http.Client` and the base URL, `http://run-api.qory.invalid/v1/runs/<run id>`:

```go
client, base, err := run.RunAPI()
if err != nil {
	return err
}
resp, err := client.Get(base + "/work-item")
```

Call `RunAPI` at any time from `Open` to `Close`, from any goroutine, while a `Join` runs
too. The client works in this process alone: it needs no port and no password, and it
dials the run's proxy for each request, on one machine and behind a separate gateway. It
follows no redirect. While a separate gateway cannot be reached, a request waits for it for
up to 120 seconds, with nothing sent, unless its context ends first.

`RunAPI` returns an error that starts with the fix in a closed run and in a run without
Qory Apiary. A request of the client fails once the run is closed.

Qory Apiary gets the number of the session that sent each request, as `?session=<n>`.
A request of the client has the run's last session whose join the gateway answered
`200`, and `0` before the first. A request from inside a session has that session's
number; the contract's README, §The run API, The session, lists who gets which.

Qory Apiary serves only a run of a work item through a gateway's access key. Any other run gets a `404`, and a POST body over 64 KiB on a node's key gets `502` `answer_unverified`.

Inside a session, read the same base URL from `session.EnvRunAPI`, `QORY_RUN_API`, and
send the request through `HTTP_PROXY`. A setup container gets the variable too, unless
it started with `SetupSpec.Unprivileged`. A step container and an unprivileged setup
container have no run API: the proxy returns `403` `unprivileged` for each of their
requests, `Run this from the session, not a step: steps and unprivileged setups have
no run API access.` Behind a wall, a value a caller passes for the
name is `variable_reserved`.

A file's `200` is chunked. Treat its bytes as unverified until the read ends cleanly: a
file that fails its signed digest ends in a read error. The contract's README, §The run
API, lists the five requests, each status and the limits. A sixth path of Qory Apiary's
run API, `GET /resume/transcript`, gets `404` `not_found` through `QORY_RUN_API` and
from behind a wall, and nothing is sent: the session reads the transcript over the
gateway's link. So do `POST /next-session`, `POST /pushed-commits`, `GET /findings` and
`POST /findings`, the host calls.

Plan the gateway's memory for the route. A budget of 512 MiB per gateway counts the
bytes of `POST /artifacts` bodies and of answers other than files, and of POST findings
bodies and GET findings answers on the link, past the first 1 MiB of each. A body or
answer over the budget's room gets a `429` `rate_limited`. A retry can pass once a stalled
read ends; runs that stall again can keep the 512 MiB full. These figures are what the
heap takes:

- During a read, the heap holds up to 1.6 times the bytes read: about 685 MiB for 32 MiB
  bodies that fill the budget. For other sizes, plan up to about 820 MiB plus 1.6 MiB per
  run with a POST.
- A 32 MiB `POST /artifacts` body takes up to about 74 MiB at the end of its read, then
  about 64 MiB while it signs, 32 MiB of it the copy that `accesskey.Request.Message`
  makes. At most 8 sign at once.
- An 8 MiB POST findings body takes up to about 20 MiB at the end of its read, then about
  16 MiB while it signs, 8 MiB of it the copy. One per run at most is in flight, and no
  limit of the gateway applies across runs.
- A 16 MiB answer takes up to about 35 MiB at the end of its read and 16 MiB after it.
- A 16 MiB GET findings answer behind a separate gateway takes 16 MiB more until it is
  written, the copy that the gateway signs.
- Each run also holds up to 1 MiB uncharged per answer.
- Past the 820 MiB, plan for each run that sends findings at the same time: 8 MiB for the
  signing copy and 1.6 MiB for the first 1 MiB of its POST findings, and up to 35 MiB for
  its GET findings answer during its read. Ten such runs take up to about 450 MiB.

The budget does not cover the read buffer's room past the bytes it counts, the signing
copy, an answer during its read, the copy of a GET findings answer, `POST /verdict`
bodies, or the first 1 MiB of each body and answer. A file streams, so it takes no budget.

#### Check a push before it leaves the wall

Call `Run.SetRunAPICheck` to check each POST that a program behind the wall sends to the
run API, the agent's or a setup command's, before anything of it reaches the gateway.
The program gets a refusal at once, and can correct its push. Call it after `Open`, once
you know whether the run has checks, and before `Setup`, the first `RunStep`, the first
`RunAfter` and the first numbered `Join`. In a run that builds its image you may call it
after the build join and after `SwitchImage` too: the build session's POSTs get the forwarder's `403`
`run_api_no_session` before any check, and the switch starts the wall again with a new
forwarder, which gets the check, also one set before the build join:

```go
err := run.SetRunAPICheck(func(ctx context.Context, req session.RunAPIRequest) (*session.RunAPIRefusal, error) {
	if req.Path != "/artifacts" {
		return nil, nil
	}
	findings, err := runPushChecks(ctx, req.Body)
	if err != nil {
		return nil, err
	}
	if len(findings) > 0 {
		return &session.RunAPIRefusal{Status: http.StatusUnprocessableEntity, Code: "push_checks_failed",
			Message: "Fix the findings, then push again.", Findings: findings}, nil
	}
	return nil, nil
})
```

If you do not call it, the run's forwarder passes every POST on unchecked. It reads one
request per connection either way, to set the session on each request to the run API:
plain-HTTP keep-alive ends, and a head over the limits gets `431`. The call returns an
error, and changes nothing, when the check is nil; the run has no wall or runs without Qory
Apiary; the run is closed or closing; the check is set already; `Setup` passed its
checks, "Call SetRunAPICheck before Setup", also when `RemoveSetup` followed; a
`RunStep` or a `RunAfter` passed its checks; a `Join` other than the build join passed its checks,
"Call SetRunAPICheck before the first numbered Join"; or a connection with the relay's
preamble reached the forwarder before the call, since the forwarder passed that
connection's requests on unchecked. Between the build join and the switch no such
connection counts, since the switch's forwarder is new. A
connection without the preamble is closed and changes nothing. A connection that shows
the preamble during the call shows it either before the check is set, and the call
returns that error, or after it, and every request on it is checked. You may call it
beside `Setup`, `Join`, `SwitchImage` or `Close`. Of `Setup`, `Join` and `Close`,
whichever begins first wins, and `Close` waits for the call. A call beside
`SwitchImage` sets the check for the switched wall.

Close the run when `SetRunAPICheck` returns an error for a run that needs the check: the
run would otherwise carry its programs' POSTs to the run API unchecked.

The run's forwarder calls the check for every POST to `run-api.qory.invalid` under
`/v1/runs/<run id>/`, with the path after the run's id, such as `/artifacts`, the header
without hop-by-hop and `Proxy-` headers, and the whole body. The header has
`Qory-Session`, the number of the session that sent the POST. A POST that no running
session sent gets the forwarder's `403` `run_api_no_session` before the check. GETs, other
methods, other hosts and CONNECTs pass unchecked.

| The check returns | The program gets | The gateway gets |
|---|---|---|
| `nil, nil` | the gateway's reply | the POST as the program sent it, with `Connection: close` added to the head |
| a `RunAPIRefusal` with a `Code` and a `Status` from 400 to 499 other than 407 | `Status` and `{"error":Code,"message":Message,"findings":Findings}`, without `findings` when it is empty | nothing |
| `nil, session.ErrRunAPIHold`, or an error that wraps it, for a POST to `/verdict` | `202` and `{"version":1,"artifact":{"type":"verdict","name":"main","version":null}}` | nothing |
| any other error, `session.ErrRunAPIHold` for another path, a panic, a refusal with no `Code`, a `Status` of 407 or outside 400 to 499, or no return within 90 seconds or before the run closes | `503` and `{"error":"push_check_unavailable","message":"Run the push again: the check before the push did not finish."}` | nothing |

A panic is a line to `OpenSpec.Report`. The check's context ends after 90 seconds or when
the run closes. Return from the check when its context ends. The forwarder reads and
checks one POST of the run at a time, as the gateway's route has one in flight, and takes
the next POST once the context ends, so a check that ignores its context may still run
beside the next POST's check. A POST that waits 90 seconds for its turn gets the `503`
too.

Hold a verdict when a check after the agent's last session sets the run's end: keep
`req.Body` of a POST to `/verdict` and return `nil, session.ErrRunAPIHold`. The program
gets a `202` with the body of Qory Apiary's `201` for a stored verdict, with `null` for
the artifact's version, since a held verdict has no stored version. The forwarder checks
one POST of a run at a time, so the check gets the verdicts of a program that sends each
after the reply to the one before in the order sent. A hold returned after the check's context ended gets the `503`.

```go
err := run.SetRunAPICheck(func(ctx context.Context, req session.RunAPIRequest) (*session.RunAPIRefusal, error) {
	if req.Path == "/verdict" {
		held = append(held, req.Body)
		return nil, session.ErrRunAPIHold
	}
	return nil, nil
})
```

With the check set in a run with Qory Apiary, the forwarder passes one request per
connection through the wall, as it does for an unwalled agent: a CONNECT and its tunnel,
or one plain request and its reply. There is no plain-HTTP keep-alive or pipelining: the
connection closes after the reply, and a client opens another for its next request.

- A request's head must arrive within 10 seconds and have at most 16 KiB, 100 lines and
  8 KiB a line. A larger head gets a `431`, and a head that net/http does not read gets a
  `400`, each in plain text.
- The forwarder sends a plain request that it does not check as HTTP/1.1, an HTTP/1.0
  request among them.
- A POST to the run API's host gets a `400` unless net/http would read it the same way as
  the forwarder: HTTP/1.1 to `http://run-api.qory.invalid/`, one
  `Host: run-api.qory.invalid`, every line ending in CRLF, no folded line, and at most
  one `Content-Length` with no `Transfer-Encoding`.
- A body over the path's limit gets the gateway's `413` before it is read: 64 KiB for
  `/verdict` and 32 MiB for any other path. A program has 60 seconds to send the body.
- A POST with `Expect: 100-continue` gets two `100 Continue` replies: the forwarder's,
  before the body, and the route's, once the body goes on. HTTP allows several 1xx
  replies before the final one.

The contract's README, §The run API, lists what the program sees.

Each run has 1 POST in flight, among its 4 requests in flight, and 1 request waiting for
a token of the gateway's rate limit. A gateway signs 20 requests a second across its
runs, with a burst of 20, and sends 8 `POST /artifacts` with a body over 1 MiB at once. A
smaller body takes no send slot. The gateway reads an answer of at most 16 MiB, and a
larger one is a `502` `answer_too_large`.

### The route to the caller

Set `OpenSpec.QoryRoute` to an `http.Handler` to answer plain HTTP requests that a
session's programs send to `http://host.qory.invalid/`, such as a script that asks the
caller to start a test suite:

```go
func openWithRoute(ctx context.Context, spec session.OpenSpec) (*session.Run, error) {
	spec.QoryRoute = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := r.Header.Get(link.QorySessionHeader) // "1" for the run's first session
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("session %s asks for %s %s?%s with %d bytes", n, r.Method, r.URL.Path, r.URL.RawQuery, len(body))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"queued":true}`)
	})
	return session.Open(ctx, spec)
}
```

Inside a session, read the base URL from `session.EnvQoryHost`, `QORY_HOST_URL`, and send
each request through `HTTP_PROXY`. The launch of each session with a runtime gets the
variable, and its `SessionSpec.Setup` commands with it; a session with no runtime and
`Run.Setup` do not. The route is open while a session's launch runs and closed between
sessions.

The session's forwarder serves the route in the process that calls `Join`, walled or not,
with a gateway on the machine or a separate one; nothing of a request reaches the
gateway. Behind a wall, the session gives the wall a proxy password of the session's
launch alone, `wall.Launch.ProxyPassword`, which the wall writes into the proxy URL
inside. The wall's relay writes the address each connection comes from
(`wall.Launch.ProxyPeer`), and the forwarder serves a request to the route only with the
password and from the address of the session's agent container, which the enclosure
reports (`wall.AgentAddresser`). The setup container's requests go to the gateway, which
denies them, also with the session's password. A session with `SessionSpec.Build` set,
one that builds an image, gets no proxy password, so no password can reach the image:
its requests to the route go to the gateway too, and its requests to the run API get the
forwarder's `403` `run_api_no_session`. `Open` fails for a run with a route
behind a wall that is no `wall.AgentAddresser`. The handler gets the method,
the path, the query, `Content-Type`, the body read whole, and `Qory-Session`, and its
context ends after 30 seconds, at the session's end or at the run's close. The forwarder
answers these itself, with `{"error":<code>,"message":<text>}`:

| Status and code | When |
|---|---|
| `400` `bad_request` | the request line is not `<method> http://host.qory.invalid/<path> HTTP/1.1`, host in lower case with no port or trailing dot; the head has not exactly one `Host: host.qory.invalid`, or a line without CRLF; the body has more than one `Content-Length` or a `Transfer-Encoding`; or the body does not arrive whole within 30 seconds |
| `413` `payload_too_large` | the body is over 1 MiB |
| `429` `rate_limited` | over 10 requests of the run in a second, or 4 calls of the handler that have not returned, those that outlast their context among them |
| `503` `session_not_running` | the request's session does not run, it ends while the body arrives, or it or the run ends before the handler returns |
| `504` `timeout` | the handler does not return within 30 seconds |
| `502` `bad_answer` | the answer is over 1 MiB, its status is outside 200 to 599 or is `407`, or the handler panics |

Behind a wall, with `QoryRoute` set, the forwarder reads one plain request per
connection, as it does in a run with a run API: plain-HTTP keep-alive ends after each
request.
Each request is one `dev.qory.run.egress` with `channel: qory_host` and
`rule: wall:qory-host`; of the refusals with `400`, `429` and `503`, at most one each a
second is recorded. The gateway's proxy denies every other request to the host, a
`CONNECT` among them, with a `403` and that rule. The contract's README, §The route to
the caller, lists what the program sees.

### The engine proxy

`(*session.Run).EngineProxy(hosts)` sends the requests of the machine's container
engine through the run's proxy during host work in a run with no wall, such as the
pulls and the push of a build on a machine whose only route out is the gateway. Set
`OpenSpec.EngineProxy` to the engine's proxy setting: the address and the password in
the `http-proxy` and `https-proxy` of Docker's `daemon.json`.

- A forwarder listens at `OpenSpec.EngineProxy.Addr`, passes on only a request with
  its password, and reaches the gateway's proxy as the host proxy does, so the run's
  policy and credentials apply to the engine's requests.
- For a run with a certificate authority, `EngineProxy` writes the run's certificate
  as `qory-run-<id>.crt` in `/etc/docker/certs.d/<host>/` for each host in `hosts`, so
  the engine trusts the run's certificate for those registries. A host that cannot be
  a directory name, such as `*.registry.example`, gets none.
- The returned `close` ends it: the port takes no connection, and the certificates
  and the directories made for them are removed. `Join` ends it before its join
  request, and an accepted `Close` ends it; each passes the error of a certificate it
  cannot remove to `OpenSpec.Report`. A `Join` or a `Close` that returns an error
  before then leaves it open.
- A symbolic link at `/etc/docker/certs.d/<host>` or at the certificate's file is
  refused. A hard link at the certificate's file is written through, and the file it
  links to is overwritten, so `/etc/docker/certs.d` must be writable only by the run's
  user.

Open it while a host step of a kind other than `copy` is open; it stays open after the
step exits. Each error starts with the fix, and opens nothing:

| When | Error |
|---|---|
| a walled run | `Open the engine proxy in a run with no wall: a walled run's image step listens at the engine proxy's address.` |
| no `OpenSpec.EngineProxy` | `Set OpenSpec.EngineProxy to the engine's proxy setting: the run has no engine proxy.` |
| no host step is open | `Start a host step before you open the engine proxy: the engine proxy opens only during a host step.` |
| step 1, a `copy` step, is open | `Exit step 1 and start a host step of another kind before you open the engine proxy: a join during a copy step closes the engine proxy.` |
| the run's engine proxy is open | `Close the engine proxy before you open it again: the engine has one proxy setting, and the run's engine proxy is open.` |
| an address that is not a loopback host:port | `Set the engine proxy's address to a loopback host:port, such as 127.0.0.1:3129: "0.0.0.0:3129" is not one.` |
| an empty password | `Give the engine proxy the password from the daemon's proxy setting: the password is empty.` |
| a password of another shape | `Set the daemon's proxy password to 1 to 256 printable ASCII characters other than a space: the forwarder checks only that shape.` |
| the address is in use | `Run one image step or engine proxy at a time on this machine: the engine has one proxy setting, and the engine proxy's forwarder cannot listen at 127.0.0.1:3129 (…).` |
| a certificate cannot be written | `Make /etc/docker/certs.d writable for this user, as the machine's start unit does: the run's certificate for registry.example could not be written (…).` |
| a symbolic link at a host's directory | `Replace the symbolic link /etc/docker/certs.d/registry.example with a directory: the run's certificate for registry.example is not written through the symbolic link.` |
| while a `Join` runs | `Open the engine proxy after Join returns: a session of the run is still running.` |
| after `Close` | `Open a new run for the engine proxy: the run is closed.` |

```go
closeProxy, err := run.EngineProxy([]string{"registry.example"})
if err != nil {
	return err
}
err = exec.Command("docker", "push", "registry.example/app:1").Run()
if cerr := closeProxy(); err == nil {             // Join and an accepted Close end it too
	err = cerr
}
```

## A separate gateway

A gateway serves the sessions of other machines on one address, in place of its local
link. Its `gateway.Config` sets it:

- `Listen`, the one address, `host:port`. Empty means the local link alone. Every
  connection is routed by its first bytes, after the TLS handshake: one that opens with
  `QORY-BIND` is bound to its TLS, the gateway answering with its `QORY-BOUND` line
  under its access key, and then carries the link, every request with
  `Authorization: Bearer <run key>`, or `QORY-RELAY`, a space and a run key, for that
  run's proxy; any other is the relay of the server's enrolment, discovery,
  registration and outcome
  ([§The gateway's link](../contracts/forager/v1/README.md#the-gateways-link)), for a
  keyed machine or a starter whose server document holds `via` (`server.Via`). The
  relay signs each enrolment under the gateway's access key, over the body byte for
  byte as it came: it deletes the machine's `X-Qory-Access-Key-Id`,
  `X-Qory-Instance-Id`, `X-Qory-Instance-Name`, `X-Qory-Signature-Ed25519` and
  `X-Qory-Timestamp`, and sets the gateway's access key id, instance id and signature.
  It passes every other request's signature on unchanged. The gateway a request is
  relayed through sees the registration answer's run key, so `via` names a gateway
  trusted at least as much as the run's gateway. The proxy of every run
  served there is guarded, wall or none. `Gateway.Addr` is this address.
- `TLS`, `{CertFile, KeyFile}`, the operator's certificate and key, in PEM: the one
  address speaks TLS 1.3 alone. `Listen` needs it. `Start` fails when it cannot read
  the pair, or when the key is not the certificate's. The gateway reads each file only
  when it is a regular file of at most 1 MiB, and it opens a named pipe without waiting
  for a writer. The gateway reads both files again without a restart, so an ACME client
  such as Caddy can renew the certificate in place. A check runs on the first handshake
  60 s or more after the previous check. The check compares each file's identity,
  modification time and size with those of the files the pair in force came from, and
  reads both files again when one of them differs. A file replaced by a rename counts as
  changed. Handshakes get the renewed pair from the first check after the renewal, at
  most 60 s later. Connections already open keep their TLS session. If the two files do
  not parse as a certificate and its key, as between the two renames of a renewal, the
  gateway reads both files again at the next check before it reports a failure. The
  gateway delays a report this way once after each read that succeeded, and it reports
  a later failure at its check. If a read fails, for a half-written file, a key of
  another certificate, a file the gateway cannot open, a file that is not a regular
  file or a file longer than 1 MiB, the gateway keeps serving the pair in force. It reports one line per failure, not one per check, and
  the line starts with the fix: "replace the gateway's certificate <file> and key
  <file> with a certificate and its key, in PEM". The gateway reads both files again at
  each check until the read succeeds. Each connection's binding uses that connection's
  TLS exporter value and the gateway's access key, never the certificate, so a renewal
  changes no run's binding. A session that pins the certificate's public key
  (`server.RemoteTLS.CertificateSHA256`) fails the handshake with a renewed certificate
  of another key.
- `Server`, whose access key is a gateway's, `ng_`: the gateway verifies each run key
  under the server's pin, on every request of the run and every proxy connection, not
  only the first, so once the gateway restarts with a server key out of the pin, a run
  whose run key that key signed gets `400` `run_key_invalid` on its next request and its
  proxy connections are closed unanswered; it attaches each run at the server under the
  gateway's access key (`server.Client.Attach`), signs the binding and every answer of
  the link, and relays to the server's origin. The gateway's calls to the server, the
  attach and the relay among them, use the proxy of the environment, `HTTPS_PROXY` and
  `NO_PROXY`, and check the server's certificate against the system's roots;
  `HTTP_PROXY` does not apply, since a server over http is on loopback, which Go never
  proxies. A proxy that ends their TLS with a certificate the gateway's machine trusts
  sees the run keys they carry, in each attach and in each accepted registration answer
  the gateway relays; one that only tunnels them sees the server's host and port.
  `Listen` needs it.
- `Selects`: behind a separate gateway, the credentials a run gets, with or without a
  wall, when the server's policy selects none. An entry is for a credential that takes
  no argument; a credential that takes an argument comes from the run's policy.

A separate gateway runs no sessions on the gateway's machine: it makes no local link, in
memory or on a socket, and no proxy listener on loopback, and a session that dials its
`LocalLink` gets "the gateway serves other machines on its address, and runs no
sessions". Every run there opens by its run key: the gateway refuses one with
`run_key_invalid`, `run_key_expired` or `wrong_gateway` before it asks the server,
attaches the run, writes the record's `dev.qory.run.registered` from the run key and the
attach's answer, and gives a run answer with no labels and no proxy secret. When the
server's answer to a batch carries the outcome the run's starter gave, it ends the run
`stopped` with that state, reason and outputs, as a direct node's gateway does. A gateway that
starts again attaches again a run whose session never got its run answer.

`Close` of a separate gateway keeps its runs: it stops every open and reopen in flight,
a `503` to each and to every request of a run from then on, and at the same time
suspends every live run in parallel, flushes its events, writes no
`dev.qory.run.exited`, and keeps the run's record, within 27 seconds. Its `Delivery`
then has `RunClosed` false. A gateway that you `Start` again with the same `Dir`, on the
same `Listen`, reopens each such run at the first request of it: it attaches the run
again and goes on numbering the record, and the session goes on. A request waits for the
reopen while its connection stays open, and gets a `503` when the reopen fails in a way
that may pass, and a `410` `run_closed` when it fails for good. A record from a gateway
that did not keep its runs is not reopened: the requests of the run get a `410`
`run_closed`. The contract lists the files a reopen reads, their mode and when they are
removed in [The record files](../contracts/forager/v1/README.md#the-record-files), and
describes the reopen in the paragraph A restart of
[The gateway's link](../contracts/forager/v1/README.md#the-gateways-link).

`Start` refuses, before anything starts, what it cannot serve: a `Listen` that is not
`host:port`, a `Listen` without `TLS`, "the gateway's address <address> needs TLS, a
certificate and its key: every connection of the link there is bound to its TLS", or
without a `Server`, "the gateway's address <address> needs a server and a gateway's
access key: the gateway attaches each run there", certificate and key files it cannot
read or that do not match, and `TLS` without `Listen`; `Selects` without `Listen`,
"gateway: Selects is for the runs on the gateway's address, and it has no Listen", and
an entry of `Selects` for no credential of `Credentials`, "gateway: Selects names
<name>, which is no credential of Credentials", one that another entry is for, "gateway:
Selects names <name> twice", or an entry for a credential that takes an argument,
"gateway: remove <name> from Selects: its argument comes from the run's policy"; and
once discovery is read, an access key that is not a gateway's, "the access key's node
<node id> is not a gateway, ng_: the gateway's address <address> needs a gateway's
access key". Without `Listen`, once discovery is read, it refuses a gateway's access
key, "the access key's node <node id> is a gateway, ng_: a gateway without an address
needs a node's access key, nd_ or np_".

### The session behind a separate gateway

A session on another machine names the gateway with a `session.RemoteGateway` in place
of `session.LocalGateway`: the run's run key, the one Qory Apiary answered the run's
registration with, which the command hands the session from `QORY_RUN_KEY`. The session
reads no variable itself, and takes `QORY_RUN_KEY` (`session.EnvRunKey`) out of every
agent's environment, the one it inherits among them, as it takes out the access key's
variables.

```go
run, err := session.Open(ctx, session.OpenSpec{
	// …the wall and the rest, as on one machine
	Gateway: session.RemoteGateway{
		RunKey: os.Getenv("QORY_RUN_KEY"), // the gateway's URL and keys
		// Optional: trust the gateway's certificate to these authorities, and pin its key.
		TLS: server.RemoteTLS{
			CAFile:            "/etc/qory/gateway-ca.pem",
			CertificateSHA256: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
		},
	},
})
```

- The session reads the run key unverified, as a runner reads one (`runkey.Parse`): its
  `gateway_url` is the one address the run key is ever sent to, and its
  `gateway_public_key` the keys the gateway must prove it holds. One it cannot read is
  no run, "QORY_RUN_KEY is not a run key: " and the part that is wrong. The run's id is
  the run key's; a `OpenSpec.RunID` that is another is refused, "the run id <id> is not the
  one QORY_RUN_KEY names, <its id>".
- The link is TLS 1.3 alone. The session verifies the gateway's certificate chain for
  the host name of `gateway_url` with the trust in `RemoteGateway.TLS`, on the run's
  link and on a resend's:
  - With the zero `server.RemoteTLS`, the session checks the chain against the
    system's roots.
  - `CAFile` is a PEM file of the authorities the gateway's certificate chains to. Set,
    these authorities replace the system's roots for this gateway.
  - `CertificateSHA256` is the SHA-256 of the certificate's DER SubjectPublicKeyInfo,
    in standard base64 with padding: 44 characters ending in `=`. Set, the session
    accepts only a certificate with that public key, and still checks its chain.

  A caller sets both from its configuration, such as a file on the machine, or from
  values the program that starts it passes. A CA file is not a secret.
  `session.Open` checks both before the run directory exists. `session.Resend` checks
  both when it has events to send, before any connection:
  - A CA file that Forager cannot read: "set the gateway's CA file to a PEM file of
    its certificate authorities that Forager can read: " and the read error, such as
    "open /etc/qory/gateway-ca.pem: no such file or directory".
  - A CA file with no PEM certificate: the same fix, then "<path> contains no PEM
    certificate".
  - A pin of another form: "set the gateway's certificate pin to the SHA-256 of its
    public key: 44 characters of standard base64 ending in =".

  A certificate whose chain does not verify, or whose key is not the pinned one, fails
  the connection, and the run key is never sent. Every connection, the
  link's and the proxy's, then opens with the binding: `QORY-BIND`, and the gateway's
  `QORY-BOUND`, its proof over the connection's TLS exporter value that it holds a key
  the run key names ([the binding](../contracts/forager/v1/README.md#the-gateways-link)).
  Only then is the run key sent: `Authorization: Bearer` on every request, and the
  relay's preamble, `QORY-RELAY` and the run key, on a proxy connection. Every answer
  must be signed under a key the run key names, for that connection and request. A
  gateway that fails the proof is "the gateway at <url> could not prove it holds a key
  the run key names", and an answer under another key, or none, "the gateway at <url>
  answered under a key the run key does not name": `*server.GatewayKeyError`, its
  `Unproven` telling the two apart. No proxy of the environment is used, and no redirect
  is followed.
- A `session.RemoteGateway` prints as the URL its run key names, `(no run key)` or
  `(not a run key)`, never the run key, and never its `TLS`.
- No access key is involved, and the gateway holds no files on the session's machine, so
  none of its files are checked against a walled run's mounts, and it reserves no
  variables there.
- The run directory on the session's machine holds the session's record,
  `session.jsonl` and `output.log`, the sessions' directories, `sessions/`, its mark,
  `separate-gateway` (`session.GatewayMark`), an empty file no other writer of a run
  directory writes, what the gateway accepted of the record, `delivered.log`, and the
  batches it did not, `undelivered/`; never the run key. The gateway's record,
  `events.jsonl`, with its delivery state toward the server, is on the gateway's machine
  ([where the record is](events.md#where-the-record-is)).
  `session.BehindGateway(dir string) (bool, error)` reports whether a run directory holds
  a record a session made behind a separate gateway, which `session.Resend` sends:
  whether `dir` holds `separate-gateway` as a regular file, not followed if it is a
  symbolic link, whatever else it holds and wherever the directory is. A directory
  without it is false; an error other than a missing name is returned.
- The discovery is `GET /qory-link/configuration`, and must list URLs of the gateway's
  origin under `/qory-link/` alone, and name the gateway's one address, the host and
  port of `gateway_url`, as its proxy; the loopback check of the local link does not
  apply. The run request carries no labels and no `About`, which are the run's
  registration's, and no narrowing: `Spec` has none. The run answer has no labels and no
  proxy secret, and the session's `dev.qory.run.started` has no labels.
- The gateway's refusals return a `*session.Refusal` as on one machine, its `Error` the
  refusal's `message`: the run key's refusals the gateway passes on, `400`
  `run_key_invalid`, and `409` `wrong_gateway`, `workspace_not_served`,
  `run_key_expired` and `run_attached`, which may come at the discovery, before
  anything is recorded, and the attach's. A refusal of the run request is recorded in
  the session's record alone. A `410` with a state and a
  reason ends the run as on one machine: `Result.RunClosed`, `State` and `Reason`.
- Agent traffic goes to the gateway's one address over TLS through the session's
  forwarder, each connection bound and opened with the run key. Without a wall, the
  agent's proxy URL is the forwarder on loopback with its password,
  `http://qory:<password>@127.0.0.1:<port>`, which the forwarder checks as on the local
  link (above) before anything reaches the gateway. Behind a wall, the relay reaches the
  forwarder with a value the session makes for the run's forwarder alone, which the
  forwarder takes off: see
  [the relay to a separate gateway](wall.md#the-relay-to-a-separate-gateway). The run key
  stays in the session's memory, in no environment and no file.
- After any failed dial to the gateway, such as a connection refused or reset, a TLS
  handshake cut short or a binding that fails, every forwarder of the session, the host
  proxy and the engine proxy among them, holds the connection it took: it keeps the
  connection open, writes nothing to it, and dials the gateway again for up to 120
  seconds, waiting 250 ms after the first failed dial and twice as long after each one
  after it, up to 2 seconds. A gateway that restarts within the 120 seconds serves the
  connection; after them the forwarder closes it. If the agent closed its connection
  during the hold, the forwarder sends nothing of it to the gateway. On one machine the
  forwarder dials the gateway's proxy once, for up to 10 seconds.

### The run key from a run code

A machine that a provisioner creates for one run gets a run code, `qecr_`, in its start
data in place of the run key. The command redeems the code once at boot, through the
gateway, and passes the run key to the session as `RemoteGateway.RunKey`
([a run code](../contracts/forager/v1/README.md#the-server)). The answer also contains
the run's documents, a JSON object that Forager passes to the caller unread, so the
start data contains only the code.

```go
key, err := accesskey.Generate() // in memory: the redemption makes no access key
req, err := accesskey.NewEnrolmentRequest(key, code, hostname, time.Now())
tr, err := server.Via{URL: viaURL, CAFile: caFile}.Transport()
ans, err := req.PostRunVia(ctx, &http.Client{Transport: tr}, serverURL, viaURL, userAgent)
// ans.RunID is the run, ans.RunKey its run key, ans.Pin the server keys it verified under,
// and ans.Documents the run's documents, the answer's JSON byte for byte
```

- `PostRunVia` verifies the answer under the server key that the code's first
  fingerprint selects. It then verifies the run key as the gateway does, under the key
  whose fingerprint is among the code's and is the run key's `signer`, and checks that
  the run key's `run_id` is the answer's. `VerifyRunAnswer` reads an answer that the
  caller sent through a gateway.
- `RunAnswer.Documents` is the answer's `documents` member, a `json.RawMessage` byte
  for byte as the answer contains it. `VerifyRunAnswer` checks that it is a JSON object
  and reads none of its members. Its schema is `documents.schema.json` of
  `qoryai/integrations`, `https://qory.dev/contracts/run/v1/documents.schema.json`. An
  answer without `documents` is the error "use another run code: the enrolment answer
  has no documents", and one whose `documents` is not an object, `null` included, is
  "use another run code: the enrolment answer's documents is not a JSON object".
- `PostRunVia` reads at most `accesskey.MaxRunAnswer`, 1 MiB, of the answer's body,
  and `VerifyRunAnswer` counts a longer body as `answer_unsigned`.
- `accesskey.RunAnswer` shows its run id and not its run key or its documents where
  fmt calls `Format`, `log/slog` `LogValue` and `encoding/json` `MarshalJSON`, for a
  value and a pointer alike. It formats as `run <run id>`, a `slog` handler that calls
  `LogValue` writes `run_id` alone, and `encoding/json` writes `{"run_id": …}` alone,
  also inside an exported field, a slice or a map.
- Pass fmt a `RunAnswer`, a pointer to one, or its `RunID` alone. Never pass a value
  that contains a `RunAnswer`, and never pass a `RunAnswer` or a pointer to one under
  `%w`; under `%p`, pass only a pointer. In any other case fmt may call no method of
  `RunAnswer` and print every field, the run key and the documents included. slog's
  text handler prints such a value through fmt too. No error that the run methods
  return contains the run key or a byte of the documents.
- An error of a verified answer starts with the fix, "use another run code: ",
  because the code is used and a retry by the same key within the 15 minutes, while
  the run's dispatch lives, gets the same members: "use another run code: the
  enrolment answer's run key is not valid: its signature does not verify", say.
  A `401` is an `*accesskey.Refusal` with the code `unauthorized`: the code is used, has
  expired or was cancelled, another key redeemed it first, or the request did not come
  through the relay of the gateway the code is bound to, signed under a live access
  key of that gateway.
- `PostVia`, `Post` and `VerifyAnswer` refuse a run code, and `PostRunVia` and
  `VerifyRunAnswer` refuse an access key's code, before they send or read anything:
  "redeem a run code with PostRunVia or VerifyRunAnswer: …". A verified answer
  of the other kind is an `*accesskey.KindError`.

### Sending the session's record again

`session.Resend` sends a separate gateway what the session's run directory says it did
not accept: after a session that died, or a gateway that was out of reach. It reaches
the gateway as the run did, by the run's run key, which the caller passes from
`QORY_RUN_KEY`, since the run directory never holds it:

```go
res, err := session.Resend(ctx, session.ResendSpec{
	Gateway:        session.RemoteGateway{RunKey: os.Getenv("QORY_RUN_KEY")},
	Dir:            filepath.Join(runsDir, runID),
	ForagerVersion: version,
	Report:         func(line string) { fmt.Fprintln(os.Stderr, line) },
})
```

- A record its session still holds is `session.ErrRunning`; a directory with no
  `session.jsonl` is `fs.ErrNotExist`; a directory with the run's stream, `events.jsonl`,
  is a gateway's record, which `gateway.Resend` sends.
- Every event of `session.jsonl` the link takes that `delivered.log` does not name is
  posted to the discovery's events URL, in order, in the link's batches, until the
  gateway accepts it or `ctx` ends; what it still has not accepted is under
  `undelivered/` again, unless the gateway ended the run. The events the session records
  only in the session's record are not sent. A record that owes nothing is sent nothing,
  with no request, and the result is the zero `ResendResult`.
- A record with no `delivered.log` is of a run that never opened at the gateway, a run
  refused at its run request say: `ResendResult.NotOpened` says so, the record is left
  as it is, and nothing is sent, with no request. A record that owes nothing has a
  `delivered.log`, and `NotOpened` false.
- `ResendResult` has `Sent`, the events the gateway accepted now, and `Undelivered`,
  those it still has not. `RunClosed` says the gateway had ended the run: its `410`,
  with `ClosedReason`, its code, as `Result` has it; nothing more is sent, and the
  events stay in the run directory. Once something was sent, `State` and `Reason` say
  how the run ended where that is known, as `Result` has them: the state and the
  reason the gateway's `410` says, as the session records them, and otherwise, a `410`
  `run_closed` among them, those of the `dev.qory.run.exited` in `session.jsonl`; both
  empty when neither says.
- The `dev.qory.run.exited` the session posted, with the state and the reason of the
  runtime's exit, is sent again like any other event. The
  one the session records after the gateway ended the run is in its record alone, and
  is never sent: `delivered.log` says `stopped` before it is written, whether the `410`
  answered a batch or a reload.
- A record that owes something needs the run key, checked before any request: without
  one, "resend <dir>: the run key is needed to send to its gateway; set QORY_RUN_KEY";
  one it cannot read, "QORY_RUN_KEY is not a run key: " and the part that is wrong; one
  of another run, "resend <dir>: QORY_RUN_KEY names the run <id>, not this one". A
  record that owes nothing, or of a run that never opened, needs none.
- A refusal of the run key the gateway passes on, `400` `run_key_invalid`, or `409`
  `wrong_gateway`, `run_key_expired` or `run_attached`, at the discovery or at a batch,
  is a `*session.Refusal` from `gateway`, its code and status the gateway's and its text
  the gateway's message, with the events left under `undelivered/`; nothing more is sent
  after it. A `401` `unauthorized` stops the resend the same way, though the gateway
  sends none, so a resend never sends again into one. Any other refusal of a batch is
  sent again, as the session sends it. A batch for a run the gateway no longer holds is
  its `410`, the run's end while the gateway keeps it and then `run_closed`, which
  closes the resend, as long as the gateway still has the run's record. Once the run
  key's `attach_by` plus a skew of 300 seconds has passed, by the gateway's clock, a
  batch for a run the gateway holds nothing of, its record included, is `409`
  `run_key_expired` instead, which stops the resend as the refusals above do.
- `session.jsonl` is never completed: the gateway writes the end of a run whose session
  was lost.
- A separate gateway that restarts on the same `Dir` reopens a run its `Close`
  suspended at the resend's first batch, and the resend goes on. A record from a
  gateway that did not keep its runs, or a reopen that failed for good, gets a `410`
  `run_closed`, and the gateway's resend, `gateway.Resend`, then completes the run
  `gateway_lost`.

## The runtime

`Runtime` is the program as Forager needs to know it: a
[`runtimes.Runtime`](../session/runtimes/runtimes.go). It defines:

- how its launch is prepared,
- what its records mean: `Map` returns the events of one record in order, each a
  `runtimes.Event` with its type and data,
- how it is stopped,
- the secrets it declares, through the optional `runtimes.Secrets`; a runtime without
  it declares nothing,
- which tool call started a subagent, through the optional `runtimes.Parents`, so the
  session sets `parent_agent_id`; a runtime without it sets no parent,
- fields of a tool call that a rule's `from_call` copies, such as the tool's name,
  through the optional `runtimes.Calls`, from a descriptor's `calls`; a runtime without
  it writes no event of such a rule,
- the input member that is a tool's summary, through the optional `runtimes.Summaries`,
  so the session sets `summary` on its tool events; a descriptor's runtime has it from
  `tools.summary`, and a runtime without it has no summary,
- which files report its failed calls and its subagents' texts, through the optional
  `runtimes.SessionFiles`, from a descriptor's `sources.session_file`; the session passes
  their lines to `Map` while the runtime runs, and a runtime without it has no such record,
- where it writes the transcript of its session and how it resumes from it, through
  the optional `runtimes.Resumes`, from a descriptor's `resume`; the session sends the
  transcript of such a runtime as `dev.qory.session.transcript`, behind a wall through
  the session's transcript directory, which the wall binds at `resume.prefix` inside, and
  restores and resumes it in a run whose run answer has `resume`. A runtime without
  it has neither. See [the record](events.md#foragers-events). A descriptor's
  `resume.prefix` starts with `~/`, the runtime's home, with `/`, or with
  `${<home_var>}/`, the value of `resume.home_var` in the launch's environment, such as
  `${CODEX_HOME}/sessions/`. A `*` in `resume.path` matches inside one name.
  `resume.after` is the argument `resume.args` follow, and `resume.place: before_last`
  puts them right before the last argument after it, the prompt, or before the first
  `--` after it: Codex resumes as `codex exec --json resume <session id> "<prompt>"`,
- the settings it reads as TOML from a flag, through the optional `runtimes.Configs`,
  from a descriptor's `config`: the session puts `config.flag` and `key=value` for
  each key of `config.fixed`, and for an endpoint that is a setting, right after the
  command. `runtimes.ConfigArgs` builds those pairs. Through the optional
  `runtimes.ArgsChecker`, the join fails before the runtime starts when the launch's
  arguments set one of those settings, with an error that starts with the fix and
  contains no value of the arguments. `runtimes.PairKeys` is the keys that a pair sets,
  each key of a value that is a TOML inline table among them, so that the error
  contains the key the table sets when that key is a setting the session passes. A
  session that resumes checks the arguments again with the resume arguments at their
  place: in `exec --json --enable -cx=y`, `--enable` takes `-cx=y` as its value, and
  `resume <id>` right before the last argument leaves `-cx=y` alone, a pair that sets
  `x`,
- the folders it reads system-wide settings from, the folders in a project that hold
  its settings, and the prefixes of the variables it reads its settings from, through
  the optional `runtimes.SystemConfigPaths`, `runtimes.ProtectedFolders` and
  `runtimes.EnvPrefixes`, from a descriptor's `system_config`, `protected_folders` and
  `env_prefixes`, for a composer; no Forager code reads them.

`catalog.Lookup(name, dir)` resolves a name to the first of these that applies:

1. A descriptor `<name>.yaml` in `dir`. This is how a machine describes a runtime nothing
   ships for. It is read only when its last part is no link, it is a regular file and
   it holds at most 1 MiB.
2. The contract's descriptor: Claude Code's or Codex's.
3. A bare runtime, for a name with neither. It is run and recorded, with no session
   events.

Codex from either place, the contract's descriptor or a machine's `codex.yaml`, comes
with the check of Codex's flags below.

A session whose `SessionSpec.Runtime` is nil runs a bare runtime named after its
command, and has no default model provider credential: its program gets no model key's
variable, placeholder or endpoint, whatever model keys the run has. Its
`dev.qory.session.started` contains `bare`, `true`; a session whose runtime the caller
sets has no `bare`, even a bare runtime. A runtime set in the spec without a `model`
section, even a bare one, fails in a run with a model key.

A program that needs custom code implements the interface.
`session/runtimes/runtimetest` runs the same checks on it.
`runtimes.DescribedWith(name, document, module)` reads a descriptor with a
`runtimes.Module`, the code of a runtime that a descriptor cannot contain: its hook
installers, its `runtimes.ArgsCheck`, a check of flags that only that runtime has,
which runs after the check of `config.flag`, and its `runtimes.Results`, the usage of a
launch of a runtime whose descriptor has `result: exit`. `Results` reads the files below
`resume.prefix` only through the `runtimes.Files` the session passes, which keeps the
session's checks of links and sizes. A runtime with `result: exit` implements
`runtimes.WritesResult`. `claude.Module` and `codex.Module` are today's modules; Codex's
`Results` reads its rollouts. `catalog.Lookup` picks the module by the runtime's name from one list,
and a descriptor of any runtime may name the installers of every module. A new runtime
package adds its module to that list.

Two packages add to the contract's runtimes what a descriptor cannot contain:

- `codex.New()` is Codex 0.167.2 by the contract's descriptor, and
  `codex.Described(name, document, installers)` is Codex by another descriptor
  document; `catalog.Lookup` builds Codex with `codex.Module`. Each comes with the check of
  Codex's flags, also for a descriptor without `config`. The join fails on `--config`
  and `-c` with a pair that sets one of the session's settings, a setting at, under or above `model_providers`,
  `profile`, `profiles`, `projects`, `responses_api_metadata`, `skills` or
  `cloud.skills`, or one of `openai_base_url`, `chatgpt_base_url` and
  `experimental_realtime_*_base_url`, or at, under or above one of the hook features
  `features.unified_exec_tty`, `features.hooks` and `features.codex_hooks`; on
  `--enable` and `--disable` of a feature that `config.fixed` sets, such as `plugins`
  or `apps` (`connectors` counts as `apps`), or of a hook feature; and on `--oss`,
  `--local-provider`,
  `--profile`, `-p`, `--search`, `--ignore-user-config`, `--dangerously-bypass-hook-trust` and `--remote`. The
  contract's README, §The descriptor, Config, lists every form. Build Codex with
  `codex.New`, `codex.Described` or `catalog.Lookup`; `runtimes.Described` adds no
  check of Codex's flags.
- `claude.ApprovedKey()` returns the value Claude Code keeps under
  `customApiKeyResponses.approved` once a person approves the API key's stand-in: its
  last 20 characters. A composer that writes a fresh Claude Code home writes that
  value, as the session's `approve-key.sh` does.

## The spec

`session.OpenSpec` has the run's fields: `Gateway`, `Wall`, `CAEnv`, `Image`, `StartImage`, `Images`,
`ImagesAllow`, `ImagePrefixes`, `RunsDir`, `ForagerVersion`, `QoryVersion`, `RunID`, `Labels`, `About`,
`Machine`, `Setup`, `Report`, `HarnessHidden` and `Masker`. `QoryVersion` is qory's version:
`dev.qory.run.started` has it as `qory_version`, and `gateway.Config.QoryVersion` is
the same for the gateway's `dev.qory.run.registered`. An empty one is left out. `Machine` is the adapter that made the run's machine, such as
`aws-ec2`, or `none` when no adapter made it. `Setup` is where the run's setup commands
run, or would run if it had any: `outside`, in a container apart from the agent's, or
`inside`, in the agent's container before the runtime starts.
`dev.qory.run.started` contains them as `machine` and `setup`, and an empty one is left
out. `session.Open` refuses any other value before it contacts the gateway, and the
error starts with the fix: `set OpenSpec.Setup to outside or inside, or leave it
empty: "elsewhere"`.

Set `Masker` to the run's masker, so your output and the run's are masked with one set
of values. Make it with `mask.New()`, add the secret values you know and the run does
not with `AddSecret`, such as the run code, the run key and the query values of a harness
URL, and the variables you know, such as those of `--env` and `wall.env`, with
`AddVariable`. Wrap your writers with `mask.NewWriter` on the same masker. From the open
to the close, the run's masker replaces each value with `***`, as it is, percent-encoded
and JSON-escaped, before the first event is written: in every `dev.qory.run.log` chunk
of the runtime's output, of the host steps and of the setup steps, and so in
`output.log`; in every event the runtime's output and hooks map to; in every string of
`dev.qory.session.started`, such
as a harness source's URL, a setup command's name and the args; in each step's name; in
the `environment_ref` of `dev.qory.run.built`; in every string of `dev.qory.run.started`
but its `labels`, its `host`, `wall` and `about`'s members among them; in each `Report`
line, once; in the copy of the runtime's output to `SessionSpec.Stdout` and
`SessionSpec.Stderr`, flushed when the runtime's process ends; and in the text of the
errors that `session.Open`, `Join`, `Close`, `Setup`, `RemoveSetup`, `FetchImage`,
`StartStep`, `Step.Log` and `Step.Exit` return. `errors.Is` still reaches what such an error wraps,
and `errors.As` gives a refusal's copy with its text, detail and names masked and its
`Code` kept. The session writes its setup lines to `Stdout` and `Stderr` masked as well,
so pass writers that do not mask again: a second pass may replace text inside a
placeholder, such as a server's value `password` inside `qory-proxy-password`. The
gateway receives those events as the record has them. A value split across two writes of
the runtime is replaced whole, and values that overlap are replaced as one `***`,
however long the chain of them and however the writes split it.

The run adds to the masker the server's variable values of 8 characters or more, the
run answer's at the open and each reload's from that reload on, and each forwarder's
password, replaced with `qory-proxy-password`, before the forwarder starts, so your
writers mask them too. The run leaves out the values of `QORY_RUN_SYSTEM` and
`QORY_RUN_REPOSITORIES` by name: they are not secrets, and a step's name contains them,
such as `fetch github.com/example-org/app`. Another variable with the same value still
adds it. `AddSecret` also looks for a value with a line break as a terminal writes it,
each `\n` as `\r\n`. `AddSecret` adds at most `mask.MaxSecrets` (1024) different
values to one masker, each of at most `mask.MaxSecretSize` (16384) bytes, and returns
an error that starts with the fix and contains no value past either bound: `add at most
1024 values to the masker: it has 1024 already, and this value is not masked`. A
server's value past the count is not masked, and the run reports `the server's variable
<name> is not masked: the run's masker has 1024 values already`, and for a session
secret `the session secret <name> is not masked: the run's masker has 1024 values
already`. `AddSecret` does not
filter by length, so leave out a value that would replace ordinary text. `Close` leaves
a masker you pass as it is: call its `Clear` once your writers are flushed. With no
`Masker`, the run makes one with `mask.New()`, which masks the server's values, apart
from `QORY_RUN_SYSTEM`'s and `QORY_RUN_REPOSITORIES`', the values of the run's session
secrets of 8 characters or more, whatever their names, and the forwarders' passwords, and
`Close` clears it.

A session secret that ends in line breaks is masked without them too, when 8 characters or
more are left.

`AddSecret` also masks the lines of a value of several lines that are secret without the
others, such as a line of a private key, the value of `DB_PASSWORD` in a `.env` file or the
password in a database's address, and `HasSecret` finds them. They do not count toward
`mask.MaxSecrets`.

To check whether a text contains a secret, such as a line you are about to push, call
`HasSecret` on the masker: it is true for a text with a secret, in any form the masker
looks for. It does not look for the key shapes. A variable's value counts as a secret when
the variable's name tells of a key. The run adds the server's variables with
`AddVariable(name, value)`, which masks the value as `AddSecret` does, and its lines when
the name tells of a key; add the values of `--env` and `wall.env` with it too. A name
tells of a key when one of its words, in any case, is:

- `KEY`, `KEYS`, `APIKEY`, `APIKEYS`, `PASS` or `PASSPHRASE`, as the whole word;
- `TOKEN`, `SECRET`, `PASSWORD` or `CREDENTIAL`, or its plural, or `PASSWD`, also at the end
  of a word, as in `PGPASSWORD`.

A word ends at each character that is not a letter. `SHOP_API_KEY` and `OAUTH_TOKEN_URL`
tell of a key; `NEXT_PUBLIC_SITE_URL`, `KEYBOARD_LAYOUT` and `DATABASE_URL` do not, so
`HasSecret` is false for an address with a password in it under such a name, unless that
value is added as a secret too. A value added both as a variable and as a secret, in either
order, is a secret.

A masker from `mask.New()` also replaces text in the shape of a known key with a bare
`***`, its prefix included, whether or not anyone added the key's value. `mask.Shapes()`
returns the default shapes, the ones of `contracts/forager/v1/key-shapes.json`
(`contracts.KeyShapesFile`, schema `key-shapes.schema.json`), each a prefix and a
token of an alphabet, between a least and a most number of characters (`Min` and
`Max`):

| Key | Prefix | Token | Source of the prefix, the alphabet and the least length |
|---|---|---|---|
| Anthropic key | `sk-ant-` | 16 to 256 of `A-Z a-z 0-9 _ -` | Anthropic publishes no alphabet or length, so 16 to 256 is the fallback |
| GitHub personal access, OAuth, user-to-server, app installation and refresh token | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` | 36 to 256 of `A-Z a-z 0-9` | GitHub's token format of 2021: 30 random and 6 checksum characters; a refresh token has 76 |
| GitHub fine-grained personal access token | `github_pat_` | 16 to 256 of `A-Z a-z 0-9 _ -` | GitHub publishes no length, so 16 to 256 is the fallback |
| AWS access key id, long-term and temporary | `AKIA`, `ASIA` | 16 to 256 of `A-Z 0-9` | AWS's ids have 20 characters |
| HTTP bearer token | `bearer` in any case, then 1 to 16 spaces or tabs | 16 to 4096 of `A-Z a-z 0-9 . _ ~ + / = -` | the token68 of RFC 7235 without its padding rule |
| OpenAI project, service account and admin key | `sk-proj-`, `sk-svcacct-`, `sk-admin-` | 16 to 256 of `A-Z a-z 0-9 _ -` | `sk-admin-` is in the examples of [OpenAI's Admin API keys reference](https://developers.openai.com/api/docs/api-reference/admin-api-keys); `sk-proj-` and `sk-svcacct-` and the alphabet are in the `openai-api-key` rule of [Gitleaks' default rules](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml). OpenAI publishes no length, so 16 to 256 is the fallback |
| Google API key | `AIza` | 35 to 256 of `A-Z a-z 0-9 _ -` | [Microsoft Purview's definition of a Google API key](https://learn.microsoft.com/purview/sit-defn-google-api-key): 39 characters, `AIza` and 35 letters, digits, `-` and `_`; the example key of [Google Cloud's API keys page](https://docs.cloud.google.com/docs/authentication/api-keys) has that form |
| GitLab personal access token | `glpat-` | 20 to 256 of `A-Z a-z 0-9 _ -` | the prefix is in [GitLab's token prefixes](https://docs.gitlab.com/security/tokens/); the alphabet and the least length are those of the commit scan of Qory's harness |
| Slack token | `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-` | 10 to 256 of `A-Z a-z 0-9 -` | `xoxb-` and `xoxp-` are in [Slack's token types](https://docs.slack.dev/authentication/tokens/), whose oldest user tokens have a secret of 10 characters; the other prefixes, the alphabet and the least length are those of the commit scan of Qory's harness |
| Any other key that starts with `sk-` | `sk-`, at the start of the text, after a byte that is no ASCII letter, digit or `_`, or after an escape such as `\n`, `\042` or `%3D` (`word_start`) | 20 to 256 of `A-Z a-z 0-9 _ -` | the commit scan of Qory's harness, whose pattern starts with a word boundary; it covers the other `sk-` shapes too, and leaves `task-runner-configuration` as it is |

The `***` covers at most `Max` characters of a token: the characters after them stay as
written, so a writer keeps back at most the prefix, the blanks and `Max`-1 characters.
Between two writes, a `mask.Writer` keeps back at most the longest find less one byte,
and a copy of the 6 bytes written right before them. The longest find of a value
`AddSecret` adds is 98304 bytes: a value of `mask.MaxSecretSize` (16384) control bytes,
each JSON-escaped as `\u00XX`. The longest find of a shape is 4176 bytes: a prefix of
64, 16 blanks and a `max` of 4096. The keys' tokens stop at 256 characters, because real
keys of those shapes have 20 to about 160 characters, and a longer cap makes a stream of
a repeated prefix, such as `AKIAAKIA…` or `ASIAASIA…`, slow to mask. A bearer token,
such as a JSON web token, can have thousands of characters, so its cap is 4096,
`mask.MaxShapeSize`. A shape is looked for as written, not percent-encoded or
JSON-escaped; a JSON-escaped `\/` ends a bearer token. Shapes whose prefixes start
alike, such as `sk-` and `sk-ant-`, give one `***`: of the finds at one place the
longest wins. `Clear` leaves the shapes. A masker that `mask.New()` or `mask.NewWith`
did not make, such as the zero `mask.Masker` or `mask.Proxy`'s, replaces no shape.

A deployment adds shapes with `OpenSpec.MaskShapes`, for a run that makes its masker, and
`gateway.Config.MaskShapes`, for the lines of adapters and tools that the gateway
reports. Each entry is a `mask.Shape`, whose JSON form is an entry of `key-shapes.json`:

```json
{"name": "example-token", "prefix": "exk_", "any_case": false, "blank": false,
 "word_start": false, "alphabet": "A-Za-z0-9_-", "min": 20, "max": 256}
```

Each member is required, and no other member is allowed.

- `name` is the shape's id: lower-case letters and digits in parts that single hyphens
  join, at most 64 characters, such as `github-token`.
- `prefix` is 1 to 64 printable ASCII characters without a space.
- `word_start` true counts a find only when the prefix starts the text, or the byte
  before it is not an ASCII letter, digit or `_`, or the prefix follows an escape: `\`
  and one letter, `\` and one to four octal digits, `\u` and four hex digits, `\x` and
  two hex digits, or `%` and two hex digits. So `sk-` counts in `\nsk-`, `\42sk-`,
  `\042sk-`, `\0042sk-`, `\400sk-`, `\u003dsk-` and `api_key%3Dsk-`, and not in
  `task-runner-configuration`, `foosk-…` or `\082sk-…`. The octal digits have no cap,
  since decoders differ past `377`: printf reads `\400` as a NUL byte. It also counts
  after `\\n`, an escaped backslash and `n`, which ends in `\` and a letter, and after
  `\\042`, which ends in `\` and three octal digits. A `mask.Writer` keeps the last 6
  bytes of the writes before and compares them with the escapes; after a `Clear`, the
  stream goes on as at its start. False counts a find wherever the prefix is. A second
  pass over masked text can replace more: in `***sk-` and 20 characters, the `*` before
  `sk-` is no letter, digit or `_`.
- `alphabet` is printable ASCII without a space, written as ranges and single
  characters: a `-` between two characters is the range from the first up to the
  second, and a `-` at the end is the character `-` itself.
- `min` is 8 to 4096, and `max` is from `min` to 4096. A `max` above 256 needs `blank`,
  or a byte of the prefix that is outside the alphabet, in both cases when `any_case` is
  true: a prefix that can occur inside its token costs up to `max` steps for each byte a
  writer keeps back. With a `max` of 4096, 16 KB of `ak-` repeated, in writes of 1 byte,
  took 15 seconds; with 256, 0.1 seconds.

`mask.Merge(extra)` returns the default shapes and then `extra`, in their order. It
refuses a value outside the bounds of `key-shapes.schema.json`, a name of a default
shape or a name twice, and more than `mask.MaxShapes` (64) shapes in all. `Merge`
reads `mask.Shape` values, so it gets no JSON members: decoding drops an unknown
member, such as `pattern`, and makes a missing `blank` false. When you decode a
deployment's list, refuse unknown members with `json.Decoder.DisallowUnknownFields` or
the `KnownFields(true)` of a YAML decoder, and check the list against
`key-shapes.schema.json` to refuse a missing member. Each error starts with the fix
and counts the entries of `extra` from 1, such as `Rename key shape 1: a default shape
has that name.`
`session.Open` and `gateway.Start` check the lists with `Merge` and return its error.
When you pass a `Masker`, make it with `mask.NewWith(shapes)` and the list
`Merge` returns, and leave `OpenSpec.MaskShapes` empty: `session.Open` refuses both
together. `mask.NewWith` panics on a list that `Merge` would not return.
`mask.ShapesJSON(shapes)` writes a list in the form of `key-shapes.json`.

The run's masker does not cover these, and a value in them is sent or written as you or
the gateway passed it:

- The labels and about of the run request, and the `labels` of `dev.qory.run.started`,
  which stay as the gateway registered them: the gateway refuses a `dev.qory.run.started`
  with other labels.
- The members of `dev.qory.run.policy_applied`, such as the harness's hosts.
- `dev.qory.run.built`'s `image`, `environment_image`, `base` and `commit`.
- `dev.qory.run.exited`'s `reason`, and `dev.qory.run.refused`'s `names`.
- The errors the run's other methods return, such as `HostProxy`, `StackProxy`,
  `EngineProxy`, `AgentEnv`, `SetupEnv`, `Inside` and `Built`, apart from the engine proxy's
  password.
- A value split across two calls of `Step.Log`.
- The files the run writes for the runtime to read, such as the setup script in the
  session's directory, which has the setup commands as given.

Set `HarnessHidden` from `harness_hidden` in the run's documents. When it is true,
each session reads the files in its `HarnessHome` as it starts and masks their text in
what it reports, after the forwarders' passwords: every `dev.qory.run.log` chunk of
the session and every event its runtime's output and hooks map to. `[harness text:
<path>]` replaces text that matches 3 consecutive lines or 200 characters of a file,
`<path>` the file's path relative to the home, such as `skills/implement/SKILL.md`;
text inside a JSON string matches too. The session reads regular files alone. A run
with a hidden harness fails at the join when its harness home contains a link:
`Replace the link skills/implement in the harness home with a copy; the mask reads
only files there.` The session reports the same line through `Report`. A file that
contains a zero byte is not masked, and the session reports it through `Report`: `the
text of the harness file bin/tool is not masked: it contains a zero byte`. The join
fails, and its error starts with the fix and contains the file's path relative to the
home, in each of these cases:

- The home, a directory in it or a file in it cannot be read.
- A file changes between the walk of the home and its read.
- The home has more than `session.HarnessMaxFiles` files.
- A file has more than `session.HarnessMaxFileSize` bytes: `make each harness file at
  most 1048576 bytes: skills/implement/ref.md has 2097152`.
- The files have more than `session.HarnessMaxSize` bytes in all.

Since a match may start in them, the session keeps back up to the last 199 characters
of each stream, and up to its last 3 lines, until more output follows them or the
stream ends. It keeps back at most 64 KiB: of more, it writes the bytes before the
last 64 KiB with the lines of the harness among them replaced. After 64 blank lines,
it writes the lines of the harness before them replaced too. Inside one JSON string,
up to 2 lines of the harness that come after more than 64 KiB of escaped blank lines
are written as they are; a run of 3 or more lines after those blank lines is replaced.
These are never matched: text wrapped to the terminal's width, a line with a
terminal's escape codes in it, text in another Unicode normalisation form, base64,
JSON inside a JSON string, text split across JSON strings, and the deltas of a stream
of messages. These are not masked: the `command` and `args` of
`dev.qory.session.started`; the failure line of a join that fails before the home is
read; the setup steps of a run whose setup runs `outside`; the lines of the host's
steps, which `Step.Log` writes with no session number; the copy of the runtime's
output to `Stdout` and `Stderr`; and the error that `Join` returns. A step
container's lines, `Output` and error are masked when its `StepSpec.HarnessHome` is
set; see [Step containers](#step-containers). False, the default, masks no harness
text. See [`mask.Harness`](../mask/harness.go) for the
matching.

`session.SessionSpec` has each session's: the runtime and its command, the variables,
the mounts, the setup commands and the rest below. `Harness` lists the harness's
sources, each a `source` and a full `commit`; `dev.qory.session.started` records them, a
source that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`,
`qecd_` or `qecm_` as the value's phrase in its place. `ModelProviderCredentialName` is
the credential the join request asks the gateway for, for this session.

- `RuntimeInstall` is where you installed the runtime's program on this machine: `Dir`,
  the folder, an absolute path such as `/opt/runtimes/claude/2.1.320`, and `Version`,
  the version you installed, such as `2.1.320`. The session starts the program from
  that folder, never from the image. A session of a runtime whose descriptor sets
  `install_required`, such as Claude Code, needs it, and a session with no runtime
  leaves it nil. A session of another runtime, such as Codex, may leave it nil: the
  session then starts `Command` as you name it, from the image behind a `Wall`, with no
  folder bound and no `runtime_version`. When you set it, every check below applies.
  The program is a file inside `Dir`:
  `Command`, or, behind a `Wall`, the argument after the first `--` in `Args` when
  `Command` is `wall.HelperPath`, as qory starts the agent:
  `/qory/qory run agent-env … -- <program>`. In that form the session checks only the
  program after the first `--`: you decide the words before it, and they reach the
  helper as you pass them. Without a `Wall`, `Command` is the
  program. Behind a `Wall` the enclosure sees the folder read-only at
  `/qory/runtime/<runtime>`, such as `/qory/runtime/claude`, and the session writes
  `Dir` as that path in `Command`, in each argument and in each variable value it
  prepares. `dev.qory.session.started` reports `Version` as `runtime_version`; the
  session does not run the program to check it. Keep the folder unchanged until the
  run ends. `Join` returns an error that starts with the fix, before the join request,
  and writes nothing, when:
  - `RuntimeInstall` is nil for a session of a runtime that requires it: `set
    SessionSpec.RuntimeInstall for a session of the runtime claude: the session starts
    a runtime only from the folder it was installed in`; or it is set for a session
    with no runtime;
  - `Dir` is not absolute and clean, does not exist, is not a folder, or is a folder
    that others cannot read and enter: `let others read and enter
    /opt/runtimes/claude/2.1.320 (chmod o+rx): behind a wall the runtime runs as a user
    that may not own it`. `Dir` may itself be a symbolic link: the session uses the
    folder it leads to. Behind a `Wall`, `Dir` is, contains or lies inside `/qory` on
    this machine, as given or as it leads;
  - the program's path is not clean (`/opt/rt/x/../bin/claude`), lies outside `Dir`,
    is reached through a symbolic link below `Dir`, is not a regular file that others
    can read and execute, or has a second hard link;
  - `Dir`, a folder between `Dir` and the program, or the program may be written by
    its group or others (`chmod go-w`), or is owned by a user other than root and the
    user that runs Forager;
  - `Version` is empty, has more than 64 bytes, starts with a character other than a
    letter or a digit, or has a character other than a letter, a digit, `.`, `+` or
    `-`;
  - the runtime's name is not a lowercase letter followed by up to 63 lowercase
    letters, digits or `-`, the name of its folder in `/qory/runtime`.

  A program with more than one hard link is refused, so an install through pnpm's
  store or an optimised Nix store fails: install the runtime with npm, or copy the
  program into `Dir`.

  The session does not check the folders above `Dir`: install the runtime under
  folders that only root or the user that runs Forager can write.

  A `Dir` that is, contains or lies in a place a walled run can write fails the
  session before the runtime starts, with or without a `Wall`: `install the runtime in
  a folder no walled run can write: SessionSpec.RuntimeInstall.Dir …`. Those places are
  `Written` and the writable binds of the other walled runs still going, and behind a
  `Wall` also the workspace and the run's writable binds. Without a `Wall` the session
  lists the folder among the walled runs still going, read-only, until it ends, so a
  walled run that starts meanwhile and binds it writable is `mount_shared_with_run`.
  Behind a `Wall`, a mount or a workspace that is, contains or lies inside `Dir` is
  `mount_contains_forager_files`. On Linux `session.Exec` exits 125 when `/qory` or
  `/qory/runtime` is a symbolic link, when a mount lies at or below
  `/qory/runtime/<runtime>` beside the folder's bind and a shiftfs mount on that bind,
  or when the program lies below `/qory/runtime/<runtime>` and no mount lies there, as
  an image's symbolic link can make it. See
  [the contract](../contracts/forager/v1/README.md#the-runtime).
- `Declared` is the egress the harness declared. The record reports it as
  `harness_hosts`, a host that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`,
  `qecg_`, `qeci_`, `qecd_` or `qecm_` as the value's phrase in its place, and it
  decides nothing. `nil` means no declaration.
- `Interactive` runs the session on a pseudo-terminal.
  - The exception: an argument the runtime's descriptor lists as headless is among
    `Args`, such as `-p` for Claude Code. Then the session runs on pipes.
  - Without `Interactive`, the session runs on pipes as well.
  - On pipes, the session reads the runtime's structured output.
- `Forwarder` is the command installed as the runtime's hook. It must call
  `session.Forward(ctx, os.Stdin)`. That passes the hook's input to the run, over a
  socket whose address is in the environment. The socket accepts records of the
  `hooks`, `setup` and `measure` sources and skips a record of the `output`
  source:
  output records come from the runtime's standard output only.
- `CAEnv` lists the names of the variables that point at `ca-bundle.pem` in the run
  directory: the machine's authorities, then the run's certificate. They are in
  `HostProxy.Env`, walled or not, and in the environment of a session without a wall.
  The session writes the bundle when the gateway's answer has an authority. Nil means `wall.DefaultCAEnv`: `SSL_CERT_FILE`, `GIT_SSL_CAINFO`,
  `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `AWS_CA_BUNDLE`.
  Forager takes the names from `CAEnv` alone. The caller sets it: `qory` sets it
  from `wall.ca_env`. Behind a `Wall`, the wall sets the names for the enclosure's
  bundle instead.
- `Wall` starts the runtime behind a wall. See [the wall](wall.md#from-go). A walled
  run needs `Exec`, the command that calls `session.Exec` inside the enclosure, which
  every walled launch starts through, and which runs `After` in After's container. The
  session passes `Exec` its options before `--`: `--unset NAME` for each name to unset.
  For After's container the session passes `--after-only`, `--after-timeout MS`,
  `--after-mount PATH`, the mount that holds `Dir`, when there is one, and
  `--after-word WORD` for each word, and no program.
  `Mounts` are what else of the machine the wall shows, each a `wall.Mount` with its
  `Path`, `ReadOnly` and an optional `Target`, the place inside where the wall shows it,
  such as a composed home at `/var/lib/agent-home` and a read-only file at
  `/var/lib/agent-home/hooks.json`. Empty, the place inside is `Path`. A mount with a
  `Target` is always bound, and two places at one place inside are
  `mount_target_conflict`. See [no bind from a place an agent can
  change](wall.md#no-bind-from-a-place-an-agent-can-change) for the rules.
  `ForagerFiles` are the caller's files, which no mount may contain. See [Forager's
  files](wall.md#foragers-files).
- `Written` are the places of this machine a walled run can write, as the caller records
  them: the workspaces and the writable mounts of the walled runs it starts. A settings
  file the runtime reads from this machine, the one Claude Code is passed with
  `--settings`, is refused when it lies in one of them or in a writable bind of another
  walled run, and behind a `Wall` when it lies in the workspace, read-only or not, in a
  writable bind of this run's or in the folder of the run's setup container. Behind a `Wall`, Claude Code's `--mcp-config`, `--agents`,
  `--plugin-dir`, `--plugin-dir-no-mcp` and `--add-dir` values are checked against the
  same places. An `--mcp-config` or `--agents` file is passed as a copy in the run
  directory. A directory may not lie in or contain one of them, nor hold a link that
  leads into one, and a `.zip` may not lie in one; both are passed as they are. Behind a
  `Wall`, a place whose path goes through a link inside one of them and does not
  resolve into it is no run, `mount_through_link`. See
  [no file read from a place an agent can write](wall.md#no-file-read-from-a-place-an-agent-can-write).
- `Docker` starts a Docker daemon in the agent's container for this session alone,
  in a run whose image has Docker (an `Images` entry or an `ImagePrefixes` entry with
  `Docker`). In a run whose image has none, `Join` refuses it before the join request
  with `image_without_docker`, the image as its name, and writes nothing. A session
  without it gets no daemon, no daemon socket and no capability, also in an image with
  Docker. See the contract's §The wall, Nested Docker.
- `WorkspaceReadOnly` binds the workspace, `Dir`, read-only in the agent's container
  for this session, so a write into it inside fails with `Read-only file system`. With
  `Docker` this is unverified: the enclosure's root, which the agent reaches
  through the inner Docker daemon, may remount the workspace writable (see the
  contract's §The wall, Nested Docker). In a run that does not call
  `(*session.Run).RemoveSetup`, the setup container of `(*session.Run).Setup` still
  binds the working folder writable until the run closes, so a service a setup command
  starts there can still write the workspace, for example when the agent asks it to.
  After `RemoveSetup` the name `qory-setup` no longer resolves and no service of the
  setup container remains. The host steps still write the workspace, so it keeps the
  checks of a writable place, and a settings file in it is refused as in a writable one. A writable
  mount that holds `Dir` is `mount_mode_conflict`; a read-only one is the one
  bind. `Join`, `AgentEnv`, `SetupEnv` and `Inside` return an error before the join request,
  and write nothing, in a run with no `Wall`: `Open the run with a wall to mount the workspace
  read-only: a run with no wall starts the agent on this machine.` They do the same
  beside `Setup`, which runs in the agent's container: `Run the setup with Run.Setup, or
  leave SessionSpec.WorkspaceReadOnly unset: SessionSpec.Setup runs in the agent's
  container, which sees the workspace read-only.` See
  [the contract](../contracts/forager/v1/README.md#the-wall).
- `Setup` is the session's setup commands for `wall.setup: inside`, each a
  `session.SetupCommand` with a `Name`, such as `install` or `start services`, and
  `Args`, the program and then its arguments. The session runs them inside the wall
  before the runtime, one after another, through the run's proxy, and starts the
  runtime once every one exits 0. Each command is a `setup` step with its name, its
  output as the step's lines and its exit status. The session also writes each line,
  masked, to `Stdout` or `Stderr`, as it writes the runtime's output. A command that exits otherwise is
  the run's exit status, and neither a later command nor the runtime starts. Setup
  needs a `Wall` and `SetupRunner`, and `Timeout` counts it. See
  [the contract](../contracts/forager/v1/README.md#the-wall).
- `SetupRunner` is the command inside the enclosure that runs one setup command: a
  binary that calls `session.RunSetupCommand(args, os.Stderr)` and exits with its
  status, such as qory's `/qory/qory run setup-command`. It sends the command's
  records to the run socket, `QORY_RUN_SOCKET`, and the session writes the step from
  them. Where the run socket does not cross into the enclosure, an engine in a virtual
  machine such as a Mac's, the runner exits 125 and the session with it.
- `After` is a command that runs in a new container of the wall once the runtime exits,
  such as qory's commit of what the agent left in the workspace, and `AfterTimeout`,
  above zero, how long it may run. The session removes the agent's container first
  (`Unwrap`), so no process of the agent is left, background jobs and, with nested Docker,
  inner containers included. It then starts After's container from the run's image,
  under the run's container runtime, where After runs as the wall's user with no
  capability, and no nested Docker, on the inside network with the run's proxy. The container binds the
  mount that holds `Dir` and a socket in a directory that no other container binds, and
  none of the run's variables. It binds no installed runtime folder: After runs the
  caller's command, so a path into that folder in `After` is passed as it is. Its proxy URL has no password, so it has no route to the
  caller: a request to the route gets `403` from the gateway's proxy, and one with the
  agent's password gets `503`, since that session ended; the handler is called for
  neither. Forager does not narrow the run's proxy for After: it applies the credentials
  the run's configuration holds, and the push guard as it is. The wall must be a `wall.AfterWrapper` with an `Unwrap`, as the
  Docker wall is: Join returns an error for `After` behind another wall. After runs in `Dir` with no
  input, without the variables that point git elsewhere, with an empty `HOME` and no
  `XDG_*` variable, and with settings that keep git from running a hook, an fsmonitor,
  a credential helper or a signing program, and from reaching a remote other than over
  HTTPS. Its `PATH` keeps the image's directories and leaves out the mount that holds
  `Dir`, the one place of the new container the agent could have changed, and its
  program does not run, exit status 126, when it is in that mount. A write into the workspace,
  also while After runs, cannot change which program After's command finds in the `PATH`. It does not change which
  programs git starts from the workspace's `.git/config`: a filter, `textconv` or merge
  driver that file names still runs as After's user, and on git 2.54.0, which has no
  setting that turns off every `hook.<name>.command`, so does such a hook. qory's check
  of `.git/config` fails on unknown keys. The helper in the container sends the step's
  records over one connection that it opens before After starts, and the session reads
  that connection alone, so a process After starts cannot write the step. It is the
  session's `after` step, with its output as the step's lines, before
  `dev.qory.session.exited`, which keeps the runtime's status. The step ends `succeeded`
  on 0, and on `AfterResultExit` when it is set: 1 to 255 but 125, 126 and 127, and only
  with `After`; its exit code stays that status. At `AfterTimeout` the step
  ends `cancelled` with reason `timeout`; when the kernel kills a process of the
  container for lack of memory, `failed` with `out_of_memory`. A runtime stopped at
  `Timeout`, and a pause, still get After. When the caller's context ends, After still
  runs, and the removal, the start and After together get no more than `StopGrace`; its
  step then ends `cancelled` with `-1`. A run closed before After starts gets none,
  and every other exit gets it, `125` included (`Result.After` is nil only for a spec
  with no `After` and a run closed before After starts; a run closed while After runs
  has `Result.After` `cancelled` with `-1`). Join returns an error and no `Result`, so
  runs no After, when the wall's `Wrap` fails (with the Docker wall, a missing image
  fails there) and when the launch does not start (`ErrNotStarted`), and also when the wait for the launch returns an error that is no exit status. That happens when the runtime exited 0 and a write of its output failed (the writer of `SessionSpec.Stdout` or `Stderr`, or the run's log), or when `Wait` itself failed; the runtime may have changed the workspace then, and no After runs. When the launch failed before any container existed, such as a docker
  run that exited `125` with no container, After still starts on the unchanged
  workspace, and if After's container cannot start for the same cause, the after step
  ends `failed` with `-1`, after the launch's error line. A removal of the
  agent's container that the context's end cuts is tried again as the session ends.
  With After, `Join` may take `AfterTimeout` plus 66 seconds more than its 15 seconds:
  the removal and the start together get 60 seconds, then 5 seconds between SIGTERM and
  SIGKILL and 1 second of output. The session
  removes the setup container first, when the run has one, as `RemoveSetup` does and with
  its wall step "remove the setup container", which comes before the after step: it
  shares the workspace and the inside network with After's container. The run is then as
  one after `RemoveSetup`: a later `RemoveSetup` returns nil, `ContainerKept()` is false
  and a later join finds no setup container. A removal that fails sets `ContainerKept()`,
  ends the wall step `failed`, and After does not run: its step ends `failed` with `-1`
  and a line. `RemoveSetup` then tries the removal again.
  After needs a `Wall` and `Exec`. To run the command outside a session, such as after a
  commit and a merge on this machine, call
  [`RunAfter`](#the-after-step-outside-a-session). See
  [the contract](../contracts/forager/v1/README.md#the-wall).
- `Gateway` is the gateway the run speaks to, `session.LocalGateway(l)` with the local
  link the gateway hands out, `(*gateway.Gateway).LocalLink()`, or a
  `session.RemoteGateway` on a separate machine (see
  [the session behind a separate gateway](#the-session-behind-a-separate-gateway)). The
  session reaches a gateway in the same process in memory, never by its socket's path,
  which serves a session in another process, and which a gateway started with
  `NoLinkSocket` does not make. A `session.Gateway` is printed and logged by its socket
  or, behind a separate gateway, the URL its run key names, never the run key, and a
  `*gateway.Gateway` by its proxy's address and its socket, or a separate gateway by its
  one address. A nil `Gateway` is no run. The server the run reports to and the node's
  policy are the gateway's, `gateway.Config.Server` and `gateway.Config.Policy`. See
  [the server](server.md) and
  [the policy](policy.md#the-node-narrows-the-servers-policy).
- `Labels` and `About` go to the gateway in the run request. `dev.qory.run.started` has
  the labels the gateway answers with, and `About` as the caller passed it.
- The variables come from several sources, and for each name the highest wins. See
  [variables](server.md#variables).
  - `LaunchFixed` is the values the harness computes itself. They win over every source
    but the session's names. The server's variables come next.
  - `Variables.Run` is the run's, `--env`, and `Variables.Machine` the machine's,
    `wall.env`. `Variables` also holds the deny entries and how an unwalled run takes
    the server's.
  - `LaunchDefaults` is the values the harness's author wrote as defaults, and `Env`
    what the run inherits, the lowest.
  - `HarnessHome` is the harness's home on this machine. The session sets
    `QORY_HARNESS_HOME` to its path as the agent sees it.
  - `InputsDir` is the run's inputs directory on this machine, an absolute path. In a
    run with a run key, `dev.qory.session.started` has `<inputs>` in place of each
    occurrence of it in `command` and `args`, as it has `<run>` and `<home>` for the
    run directory and `HarnessHome`.
  - `OnVariables` receives each name, its source and the values that lost, once, before
    the agent starts. For the build join (`SessionSpec.Build`) every value of the
    server, `Variables.Run`, `Variables.Machine` and `LaunchDefaults` is lost as
    `session.WhyBuild`.
  - In a walled run, only a variable of the server, `Variables.Run` or
    `Variables.Machine` whose name starts with `AGENT_`, in exact case, reaches the
    agent, by the rest of its name, with the server's `QORY_RUN_SYSTEM` and
    `QORY_RUN_REPOSITORIES`. See [variables](server.md#variables).
  - `(*session.Run).AgentEnv(spec)` returns the environment a session of `spec` gets
    from the server's variables, `Variables.Run`, `Variables.Machine`,
    `LaunchDefaults` and `Env`, `NAME=value`, sorted by name, in a new slice on every
    call. The result has `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` when the server
    sets them. It resolves the variables as `Join` does, with the deny
    lists and the placeholders, and leaves out the names Forager, the proxy, the wall,
    the bundle and `LaunchFixed` set, the placeholders, and a name of
    `denied-variables.json` that `Env` has, such as `PATH`, which `Join` passes to the
    agent. For a run whose image is a reference, a path in the workspace in
    `LaunchDefaults` is written at `/workspace`, as `Join` writes it. It runs no runtime
    preparation, so a name the preparation sets overrides the value in the agent. It
    writes nothing and sends no request. AgentEnv masks no value: apart from that
    rewrite, it returns each value as the server, the caller or the machine passed it,
    and no value the gateway holds for a placeholder.
    The error is the one `Join` returns for `spec` before its join request, as it
    checks the places of a run whose image is a reference, or as it resolves the
    variables, such as `variable_reserved` or `placeholder_conflict`, or that the run
    is closed, or that another call of the run is running.
  - `(*session.Run).SetupEnv(spec)` returns the setup container's environment, as
    `AgentEnv` does, but with each value of those three sources without the prefix
    under its name, and each `AGENT_X` as `X`, not as `AGENT_X`, when no value of `X`
    is set. Call it before `Setup` with the session's full spec, and pass the result as
    `SetupSpec.Env`; `Setup` accepts `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES`. For
    a forge token or a model key passed by a name without `AGENT_`, it reports the fix
    through `OpenSpec.Report` once per run, on the first call that returns no error.
  - `(*session.Run).Inside(spec)` returns how a path on this machine is written for
    the containers of a session of `spec`. In a run whose image is a reference, by its
    policy or after `SwitchImage`, the function writes a path in the bind that holds
    the workspace below `/workspace`, as `Join` writes it. It leaves every other path
    as it is, also a path in the installed runtime's folder, which `Join` writes at
    `/qory/runtime/<runtime>`. In any other run it returns the path as it is. Spell
    each path as `Dir` spells the workspace: the function matches text, so a path
    through a link, such as `/private/var` for `/var`, stays a path on this machine, as
    in `Join`. The function holds for the next `Join` with the same `spec`. qory passes `inputs.json`'s `qory.outbox` and each
    `qory.start_commits[].path` through it when it writes a session's inputs, after
    the switch. The errors are the ones `AgentEnv` returns for `spec` before it
    resolves the variables. `Inside` writes nothing and sends no request.
- `Inactivity` is how long the runtime may run with no progress, counted from its
  start. Zero means no limit. Each of these is progress:
  - a transcript of the session grows: the main one, or a subagent's, which the session
    measures every second;
  - the runtime writes output, any bytes of it, a part of a line too, or a setup
    command writes a line;
  - a record other than the measure reaches the run socket, such as a hook's.

  At the limit, the session stops the runtime as at `Timeout`, with `StopSignal` and
  `StopGrace`, and sets `Inactive` in the result. Set it longer than the longest single
  shell call of the harness: during one shell call, nothing shows progress. A `Timeout`
  that falls first wins.

  Without a wall, the session measures the main transcript and each file that the
  descriptor's `resume.subagent_path` matches. With `{session_id}` in it, a file under
  another working directory's slug counts too, as after a resume. Without
  `{session_id}`, a file that existed before the runtime's start does not count, and
  one that another session creates after the start does. Behind a wall, the session
  measures every file in the session's transcript directory, at most 8 directories
  down; for an absolute `resume.prefix` in a writable mount, every file below the
  prefix in that mount, other sessions' files too.

  Once half of the limit passed with no other progress, the session measures every
  second, and growth since the last measure counts: progress in a transcript may count
  up to a second late, never early. A measure lists at most 10000 entries; past that,
  the session reports once that old transcripts should be removed, and from then on
  lists every entry. A measure that fails counts as progress, and the session reports
  once that the transcript directories should be made readable, so the limit never
  stops a runtime because its transcripts could not be measured.
  See [the descriptor](../contracts/forager/v1/README.md#the-descriptor).
- `SocketGrace` is how long the run socket keeps accepting after the runtime exits, so
  a hook on its last event is still read. Zero or less means 200 ms. It is for tests:
  production leaves it zero.
- A run or a join refused before it starts returns a `*session.Refusal`, with the
  contract's code and the names it concerns. `errors.As` finds it.
- The stream that gets every event as well is the gateway's, `gateway.Config.Events`.
  See [the record](events.md#following-a-run).

## The result

`session.Result` is what a session came to, as the session knows it:

- `RunID`, `Session`, the session's number, and `Dir`, the run directory with the
  record. See [the record](events.md#where-the-record-is).
- `SessionDir`, the session's directory in `Dir`, `sessions/<n>/` with `<n>` its
  number, `session.SessionsDir` and the number: the session's `output.log`, its
  `preparation.sh` and the files its runtime writes. The build join's is
  `sessions/build/`, and its `Session` is 0.
- `ExitCode` and `Signal`, the runtime's, whatever the session's state.
- `State` and `Reason`, the state and the reason of the session's
  `dev.qory.session.exited`, how the session ended:
  - When the runtime exits by itself, its exit decides: `succeeded` on 0, `failed`
    otherwise, with no reason.
  - At `Timeout`, `cancelled` and `timeout`, with `TimedOut`, when the session's stop
    signal reached the runtime at the limit before its exit was observed. A runtime that
    exited by itself before that signal is decided by its exit.
  - At `Inactivity`, with `Inactive`, the runtime's exit decides, with no reason:
    `failed` for a runtime the stop killed, `succeeded` for one that exits 0 at it. No
    event, reason or field on the wire marks this stop.
  - When the run was stopped from where it was started, a Ctrl-C or a signal to the
    caller, which ends the context, `cancelled` and `interrupted`, with `Cancelled`.
    `ExitCode` and `Signal` are the runtime's, whatever they are.
  - When the gateway's answer to a batch had `stop`, `model_key_limit`, `paused` and
    `model_key_limit`: the run's proxy passed a model provider's limit refusal, or the
    gateway's `429`, to the runtime, because every model key of the run is at its
    provider's limit or at its Use up to percentage, the refused request body was over
    8 MiB, or the next key's credential does not cover the request's path; and the
    session stopped the runtime as at its time limit. A stop in the answer to the batch
    the session posts once the runtime exited by itself counts too. `ExitCode` and `Signal` are the runtime's. The run stays open: run its
    host work, such as a push, then close it `paused` with `model_key_limit` and
    `ExitCode`.
  - When the gateway's answer to a batch had `stop`, `model_key_switch`, `paused` and
    `model_key_switch`: the model provider returned `401` for a key of the session's
    key group, of any format, and a key of the group is usable or has its renewal
    pending. Close the run after its host work `paused` with `model_key_switch` and
    `ExitCode`; Qory Apiary continues it on a usable key, or once the renewal
    returns a value.
  - When the gateway's answer to a batch had `stop`, `model_key_unauthorized`, `failed`
    and `model_key_unauthorized`: every model key of the run is out, and a `401` of the
    model provider took at least one out. Close the run after its host work
    `failed` with `model_key_unauthorized` and `ExitCode`.
  - When the runtime exits by itself, the session posts at least one batch after the
    exit, with a `dev.qory.run.heartbeat` when every event it queued was in a batch
    posted before the exit, and reads the answer before `dev.qory.session.exited`. So
    a stop that the gateway set as the runtime exited still sets the state.
  - A runtime that exits 0 at the session's stop, at the context's end or at the
    limit, has exited 0: `Join` records its `dev.qory.session.exited` and returns its
    `Result`, with no error.
  - When the gateway closed the run, `RunClosed`, the state and the reason its `410`
    says, such as `cancelled` and `no_longer_needed`; `batch_refused` as the reason after
    a refused batch; and `failed` with the code as the reason for an end that carries
    no state, `run_closed` among them.
- `TimedOut` when the session stopped the runtime at `Timeout`, and `Inactive` when it
  stopped it at `Inactivity`: in each, the session's stop signal reached the runtime
  before its exit was observed. A runtime that exited by itself before that signal is
  decided by its exit, and both are false.
- `Cancelled` when the run's context had ended at the moment the session observed the
  runtime's exit, whatever the exit status or the signal, and whoever stopped the
  runtime: the session at the context's end, or the runtime itself at a Ctrl-C that
  reached both. In a race it is whichever the session saw first. A context that ends
  after the exit, while the sinks close, leaves it false, as do the time limit, which
  is `TimedOut`, the inactivity limit, which is `Inactive`, a run the gateway closed
  before the context ended, which is `RunClosed`, and a signal from elsewhere while the
  context lasts: `Cancelled` is never true with `TimedOut`, `Inactive` or `RunClosed`.
  On pipes, the exit is observed when the runtime's standard output and standard error
  close: a descendant that holds them open delays it by up to the stop grace, and what
  it writes after the grace is not kept. When it is true, `dev.qory.session.exited` is
  `cancelled` with `interrupted`.
- `RunClosed` when the gateway closed the run, and `ClosedReason` the code of the
  gateway's `410`, unchanged: `run_closed`, `stopped` when the run's starter ended it,
  `session_lost` when it heard nothing from the session for 3 heartbeat intervals, and
  `batch_refused` when it refused a batch from the run's session. The runtime was stopped as at its time limit. A server's
  `410` closes no run: Qory Apiary records what a run reports and never ends a run it
  did not start.
- `Duration`, how long the session ran: `duration_ms` of its `dev.qory.session.exited`,
  to the nanosecond, on every session that returns a result. It counts from
  `dev.qory.session.started`, so the wall's start and the setup commands are in it, and
  ends once the runtime exited and `After`, when the spec has one, ended.
- `After`, for a spec with `After`, the after step's outcome: `Step`, its number;
  `State`, `succeeded`, `failed` or `cancelled`; `succeeded` also on `AfterResultExit`;
  `ExitCode`, the command's status, `127` for a program the helper did not find, `126`
  for one it could not start or that does not run, and `-1` when the step ended with no
  status, such as when the agent's container could not be removed or After's container
  did not start; and `Reason`, `timeout`, `out_of_memory` or empty. It is nil only for a
  spec with no `After`, and for a run closed before After starts. A caller that set
  `After` treats nil as a failure.

`(*session.Run).Close` takes a `session.Outcome`, the `State`, `Reason` and `ExitCode`
of the run's `dev.qory.run.exited`, and writes that event once. A run no session joined,
closed `failed` with no reason, is `failed` with `no_session` and `-1`. A `timeout` is
`cancelled` with `124`, and an `interrupted` is `cancelled`. After `FetchImage` returns
the refusal `image_missing`, `image_user_root`, `image_access_denied`,
`image_rate_limited` or `image_registry_unreachable`, close a run no session joined with
`failed`, that code and `-1`. Close a run no session joined whose workflow is not in
the harness with `failed`, `workflow_not_in_harness` and `-1`. Close a read run (the
contract's §The events, How a run ends) that no session joined with `failed` and `-1`,
and `read_needs_wall` when the run has no wall, `read_needs_setup_outside` when its
setup is set to run inside the agent's container, or `read_needs_setup_removed` when its
setup container could not be removed. Close a run that no session joined with `failed`,
`write_needs_wall` and `-1` when its access is not read and it has no wall. `Close`
refuses each of the ten codes with another state or exit code, or after a join, as
the gateway does. Close a run whose last session ended with `model_key_limit` with
`paused`, `model_key_limit` and that session's `ExitCode`: Qory Apiary reads it as a
pause of the run. Close a run whose last session ended with `model_key_switch` the same
way, `paused`, and one whose last session ended with `model_key_unauthorized` with
`failed`. `Close` returns an error for `model_key_limit` or `model_key_switch` with
another state than `paused`, for `model_key_unauthorized` with another state than
`failed`, for `paused` with no reason or another reason, for any of the three in a run
with no join, and after a last session that ended otherwise.
Close a failed run with `failed` and a code of yours, before or after the gateway
numbered a join of the run. The code is a lower-case letter, then lower-case letters,
digits and `_`, up to 64 characters, none of Forager's reserved codes and none of the
ten codes from `image_missing` to `write_needs_wall`, which close a run only before
the gateway numbered a join of it. When qory knows the cause, it closes a failed run
with one of its end codes, listed in `$defs/end_codes` of integrations'
`contracts/run/v1/outcome.schema.json`, whether or not a session joined it. The gateway
accepts such a code only `failed`; otherwise it ends the run `failed` with
`batch_refused`. Close a run that failed qory's check of its outputs, `failed` with
`outputs_invalid`, through `(*session.Run).CloseWithOutputs(ctx, out, names)`: it
closes the run as `Close` does and writes the names in `outputs`. Close a run on a
fault of the harness through `(*session.Run).CloseWithFault(ctx, out, fault)`: it
closes the run as `Close` does and writes `fault`, `session.Fault{Module, From}`, the
module that wrote the fault and where it comes from, `qory` or `workspace`. It refuses
a `Module` of no character or of more than 64 and any other `From`, and writes
nothing. `Close` refuses an outcome the contract refuses, and a close while a `Join`
runs. `session.Closed` is what the run came to:

- `RunID` and `Dir`, the run directory with the record.
- `State`, `Reason` and `ExitCode`, those of the run's `dev.qory.run.exited`.
- `Undelivered`, how many of the run's events the gateway did not accept; behind a
  separate gateway they are under the run directory's `undelivered/`. `Close` waits up
  to 15 seconds for the gateway to accept the run's last events, and behind a separate
  gateway up to 180 seconds, so a gateway that restarts in 120 seconds still receives
  them. It returns as soon as the gateway accepts them or the batch gets a `410`.
- `RunClosed` and `ClosedReason`, as `session.Result` has them.
- `WallKept`, true when removing a container of the run's wall failed at some point of
  the run: the agent's container at a session's end, After's container, the setup
  container in `RemoveSetup`, or a container at the close. Any error of the wall's
  `Unwrap`, `UnwrapAfter` or `RemoveSetup` sets it, and so does any error of the close that is not marked
  `wall.ErrNoContainerKept`. A process may have kept writing the run's binds after its
  session ended, so do not trust what is in them. `WallKept` stays true when a later
  removal succeeded. A close whose every failure matches `wall.ErrNoContainerKept`, as
  the Docker wall's failures on a network or the wall's private directory do, leaves it
  false. The run still reports the failure and
  keeps its entry among the walled runs still going, and `(*wall.Docker).Reap` removes
  the network.

What reached the server is the gateway's to say: `(*gateway.Gateway).Close` returns a
`gateway.Delivery`.

The whole sequence, every event type and every file are in the
[contract](../contracts/forager/v1/README.md).

## Layout

The module is a core and three parts over it, the session, the gateway and the wall,
with `e2e` to check them together.

- `contracts/forager/v1/`: the contract. It contains the documents, a JSON schema for
  each, the runtime descriptors and the fixtures.
  [Its README](../contracts/forager/v1/README.md) is the specification.
- The core, at the module's root, which every part may import:
  - `contracts/`: the Go package that embeds the contract and validates every fixture.
  - `accesskey/`: the access key: its secret and Ed25519 key, the signed requests and
    answers, the pin of the server's keys, enrolment, the redemption of a run code, the
    instance id and its file, and
    the refusal codes of the server's answers.
  - `receiver/`: a server of the contract that is not Qory Apiary. It is the
    handler the tests run Forager against. It is tested against the signed fixtures.
    It is a worked example of the contract's receiving rules.
  - `policy/`, `refusal/`, `event/`, `sink/`, `server/` (the client of the contract) and
    `program/`.
  - `link/`: the names the parts agree on: the proxy variables, the relay preamble and
    its line, `RelayLine`, the loopback address, the variables that name the run's socket
    and a tool's socket, the headers the proxy sets for a tool, the placeholder value,
    the names of the gateway's local link: the prefix `qory-link-` of its socket's
    directory, the socket's name and the modes of both; and the wire of a separate
    gateway's link: the binding's words and lines, `BindWord`, `BoundWord`, `BindLine`
    and `BoundLine`, its exporter, `BindingLabel` and `BindingSize`, the message the
    gateway signs, `BindingDomain` and `BindingMessage`, `MaxBoundLine`, the paths,
    `RemotePathPrefix` and `RemoteDiscoveryPath`, and the third line of an answer's
    signature, `AnswerRequest`. `accesskey.LinkAnswerDomain`, `Answer.Link` and
    `PublicKey.VerifyAnswer` sign and verify those answers, and
    `server.NewRemoteLink(runKey, trust, userAgent, digests)` is the session's client
    of the link, `server.HeaderRunID` the header a local batch names its run in.
  - `internal/`: `jcs`; `runkeywire`, the run key's form and payload, which `runkey`
    and `accesskey` both read, since `runkey` imports `accesskey`; and `importrules`,
    the test of the rules below.
- `session/`: the session.
  - `session.Open` opens a run, with the gateway and the wall as values; `Run.Join`
    runs one session in it and returns the exit status, and `Run.Close` ends it. It
    speaks to the gateway over the gateway's link alone:
    the local link on one machine, or a separate gateway's one address over TLS.
  - `session.Resend` sends a separate gateway what a run's session did not deliver.
  - `session.Forward` is the hook forwarder behind it.
  - `session/runtimes/`: the runtime. `runtimes.Runtime` is the interface between the
    session and the program it runs: how a launch is prepared, what the program's records
    mean, how it is stopped.
    - `Described` is a runtime written as a descriptor.
    - `Bare` is a program the session runs and does not read.
    - `session/runtimes/claude` is Claude Code.
    - `session/runtimes/catalog` resolves a name to a runtime.
    - `session/runtimes/runtimetest` is the conformance suite every runtime passes.
  - `session/internal/`: what the session alone uses: `chunk`, `descriptor`, `socket`
    and `variables`.
- `gateway/`: the gateway. `gateway.Start` serves sessions on a local link, or with
  `Config.Listen` the sessions of other machines on one address, with the proxy, the
  credentials and the tools in `gateway/internal/`, and reports every run to the server.
  `gateway.Resend` sends a run's record again. `Start` with its `Config` and the
  `Gateway` it returns, `Resend` with its `ResendConfig` and its lines of a run that
  never opened and of torn lines, `ResendNoServer`, `ResendNotOpened` and `ResendTorn`,
  and the types their fields need are the package's whole surface.
- `wall/`: the wall.
  - The adapter interface, and the Docker adapter.
  - `wall.Relay`, the one peer an enclosure reaches.
  - `wall.Nest`, which starts nested Docker inside it. Experimental.
- `e2e/`: the conformance suite every wall adapter passes before it ships: a real
  session behind the wall, with the gateway between.

`qory run` is to call `session.Open`, `Run.Join` and `Run.Close` with the specs it builds from the composed home and the
launch template. The hook command it installs calls `session.Forward`.

## Two invariants

**Forager takes a spec.** `qory` imports Forager; Forager imports nothing of
`qory`. Stacks, modules, homes and reports stay in `qory`. Inside the module, a test
holds the imports to these rules:

- The core imports no part.
- `gateway` and `wall` import the core.
- `session` imports the core and `wall` for the interface, and no gateway package: it
  speaks to the gateway over the gateway's link alone, the local link on one machine or
  a separate gateway's one address over TLS. Its tests import
  `internal/linktest`, a fake gateway's link, and package `gateway`, to run a session
  against a real one, using only its surface.
- Package `gateway` exports its surface alone. A new export fails the test until its
  list names it.
- Only `e2e` imports `session`, and it imports every part.
- No part imports the core's `internal/` packages, or another part's. The fake gateway
  of `internal/linktest` is for tests alone.

**Documents select; releases add.** A policy, a server document and a descriptor select
among what the binary does. They never add to it. New behaviour arrives only in a
release.
