# Forager contract, v1

What Forager reads, and what it emits. Forager is the security boundary around one
coding agent session: the only thing between the agent and the world. This directory is
its contract: the documents, one JSON schema per document, and the fixtures a reader or
a receiver is tested against.

## Versions

Every document here contains `version: 1`, an integer, and its schema is addressed by
URL under `https://qory.dev/contracts/forager/v1/`. The harness contract of `qory`
spells its version differently, `apiVersion: qory.dev/v1alpha1`, and the difference is
the rule, not an accident. A document a person writes and commits, the stack and the
module manifest, contains the group and the version together, the way a Kubernetes
object does, because the file is read by itself and its format evolves with the product.
A document addressed by a schema URL, read or written by a program, contains an integer
that guards its reader, because the URL already contains the group and the generation.
The policy, the server document, the documents a server returns and the descriptor are
on this side: the objects the command passes to Forager and the ones Qory Apiary
sends over the wire, and the compose report `qory` writes is versioned the same way.
CloudEvents adds its `specversion: 1.0`, which is not ours to change.

**Revisions.** This is `v1`, revision 1. Forager sends the revision as one integer:
the header `X-Qory-Contract-Version: 1` on every request to the server, and
`contract_version: 1` in the body of the run's registration. Forager on revision N reads every section
defined up to N and ignores any other section, and a server may rely on the sections up
to N and no more. An addition is a new revision; a breaking change is `v2`. An addition
made while no release of Forager is in use goes into the revision Forager sends; the
revision is raised only when a release of Forager is in use. Revision 1 is everything this
document describes: the server (§The server), the gateway's link (§The gateway's link),
a run's variables (§Variables), tools (§Tools) and images (§Images), where
`container_runtime` and `docker` belong to an option that is experimental (§The wall),
and nodes, access keys, instances and enrolment (§The server).

**Members a reader does not define.** Four objects that other programs write or read
accept a member that their schema does not define, so a writer at a later revision can
add one. Such a member is ignored, and the rest of the object is read:

- an `auth`, `auth.schema.json`, wherever a document has one: an API credential of a
  run configuration, a credential of the run answer, and a secret or a model key of a
  runtime descriptor;
- an adapter's answer, `credential.schema.json`, and each of its `apply` items;
- the data of a `dev.qory.run.exited`, `events/run.exited.schema.json`;
- each runtime of `runtimes.json`, which has no schema.

The other objects of this contract keep the rule that their section states.
`format`, `api-format.schema.json`, stays a fixed list, and the set of schemes stays
closed: an unknown `scheme` or `format` is a bad value of a member that Forager
defines, and is refused.

- `must_understand`, optional, lists the members that the reader must understand. Each
  is a JSON Pointer ([RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)) counted from
  the object that has the list: `/account_header` in an `auth`, `/apply/0/push_refs` in
  an adapter's answer, `/push_refs` in one of its `apply` items, `/reason` in a
  `dev.qory.run.exited`'s data. An adapter's answer and each of its `apply` items can
  have the list. An item of a list is its index, digits with no leading zero. Write a
  pointer once, at most 32 of them, each of at most 256 characters, with no line feed
  and `~` only as `~0` or `~1`.
- An object whose `must_understand` lists a pointer to a member that the reader does not
  define is refused, and so is the document that contains the object. Each of the three
  schemas accepts a pointer to a member that it defines, and no other.
  `/must_understand` is not a member.
- A bad value of a member that the reader defines is refused.
- Member names match by exact case. `SCHEME` is a member the schema does not define,
  and never sets `scheme`. Forager decodes an adapter's answer, a run configuration, a
  run answer and a runtime descriptor in JSON with `encoding/json/v2`, a descriptor in
  YAML with `yaml.v3`, and the data of a `dev.qory.run.exited` into a map: each matches
  names exactly.
- A new `auth` member that changes how or where the key is sent must be listed in the
  `auth`'s `must_understand`. With the list, the document is refused by a reader that
  does not define the member, and no key is sent. Without the list, that reader ignores
  the member and sends the key as before.
- A new member of an adapter's answer or of an `apply` item that narrows where, when or
  with which token the secret is set must be listed in `must_understand`.

Where Forager is the reader, the document is refused as one that fails its schema: an
API credential's `auth` makes the run configuration `run_configuration_invalid`, an
adapter's answer is refused as an output that does not match `credential.schema.json`,
and the session's batch that contains the `dev.qory.run.exited` is refused on the
gateway's link, `batch_refused`. Forager has no reader of `runtimes.json`: a reader of
it, such as `qory` or a server, follows this section for each runtime, with the
runtime's object as the object that has the list.

Example: an adapter prints `{"version": 1, "token": "…", "apply": [{"hosts":
["git.example.com"], "scheme": "bearer", "not_before": "2026-09-19T13:00:00Z"}]}`. A
gateway that does not define `not_before` sets the token on every request to the host
from the run's start. With `"must_understand": ["/apply/0/not_before"]` beside it, the
answer is refused and the token is set nowhere.

`v1` is the first generation of this namespace, not a stability promise. The Forager
module is at `v0`, which under Go's rules promises no compatibility: while the module is
at `v0`, a document or an event here may change in a way that breaks a reader, and the
changelog lists each such change. With the module at `v1`, a breaking change is a new
event type or a new directory, `v2`, never a change in place.

## The boundary

Forager's duties, in the order that matters when they conflict:

1. **Policy.** Forager reads one policy document, pinned for the run, that can only
   narrow what the binary allows: the egress mode, the allow list, the deny list, the
   paths of a host, and which of the machine's credentials the run may use. A policy
   that cannot be read means no run. No policy means observe everything, with no
   list to deny by. Nothing in a policy grants; a stale or failed policy degrades toward more
   restrictive, never toward more permissive.
2. **Egress.** Forager runs its gateway, an HTTP proxy, on loopback or, behind a wall, on
   the one address the enclosure reaches (§The wall), and starts the session behind it.
   Every connection the session opens through the proxy is observed and recorded as one
   event: the host, the port, whether it was a `CONNECT` tunnel or a plain request, the
   decision, and the rule that made it. A connection to a host the allow_first list
   lists is allowed in either mode, before the other lists are read. Past it, a
   connection to a host the deny list covers is denied in either mode; in enforce mode
   a connection to a host outside the allow list is denied as well. A denied attempt
   is recorded and the session continues; a denial never ends a run.
3. **Credentials.** The session's environment and files contain none of Forager's. On a
   developer machine the session runs with the developer's environment, and the server's
   variables only when the launch spec accepts them (§Variables). With or without a
   wall the gateway keeps the credentials the run's policy selects in memory, outside
   the session, and sets each on the requests to the hosts it is for
   (§Credentials): the session reaches a code host and a model endpoint as itself, and
   its environment and files contain at most a placeholder for the credential. Behind a
   wall the tools the policy selects run outside as well, and the proxy sends them the
   requests to the hosts they serve (§Tools).
4. **Liveness.** A heartbeat while the session runs; the exit as the result.
5. **Reporting.** The session's terminal bytes as log chunks, Forager's observations
   as events, the runtime's output mapped to runtime events by a descriptor. Every event
   goes to files. When a server is configured, every event its configuration lists goes
   there too. When the caller passes a stream, such as standard output, every event goes
   there as well, as the line `events.jsonl` contains; that is how a run with no
   receiver is followed.
6. **The harness reports over a local socket**, never over a network. A hook the
   runtime calls forwards what it received to the session's socket; the gateway is the
   only thing that sends to a receiver.

## Limits

Stated so a receiver reads the record for what it is.

- The proxy sees host names and ports, never the content of a TLS connection: a
  `CONNECT` tunnel is a blind relay once established. The exception is stated in the
  run's record: for a host the run has a credential for, with or without a wall, and
  behind a wall for a host with path rules or one a tool serves, the proxy ends the
  session's TLS itself and reads each request's method
  and path. `dev.qory.run.policy_applied` lists those hosts as `terminated`, and no
  other host is read. A credential's `*.` entry there is not for a name under it that
  ends in `.local`, `.internal` or `.home.arpa`, such as `x.home.arpa` under `*.arpa`
  (§Credentials). An entry under which every name has such an ending, such as
  `*.local`, is not listed for the credential; it is listed when a tool serves it or
  it has path rules.
- On a terminated host the session's side of the connection is HTTP/1.1, so a protocol
  that needs HTTP/2 end to end, such as gRPC, does not work there, and a program that
  pins the host's certificate refuses the run's. A host that sends a request's headers
  back, an echo service, returns to the session the credential the proxy set. A path rule
  reads a path and nothing else: where a host, such as a GraphQL endpoint, takes every
  request on one path, the path is reachable or it is not, and what the request may
  touch behind it is bounded by the credential's scope, not by the gateway.
- Only proxy-aware programs are seen. The agent CLIs, git over HTTPS, curl, the package
  managers and the language runtimes read the proxy variables; SSH, and any program that
  ignores the variables, is not seen. Without a wall, enforce mode is
  advisory against such a program. Enforcement against bypass belongs to the wall (§The
  wall): the session runs outside and the agent in an enclosure whose only route
  out leads to the proxy. The three outcomes: a connection through the proxy is decided
  by the policy and recorded, on any machine; a connection around the proxy succeeds
  unseen without a wall, and fails unseen behind one. The gateway records what passes
  through it and nothing else; a record of attempts a wall refuses is the container
  layer's logging, or the network's.
- Without a wall, Forager gives the run only placeholders, but the agent can read every credential the machine already holds; run a brokered run on a machine that holds none.
  An unwalled run inherits the starting process's environment, apart from the
  variables the machine's credentials are read from, and it can read the machine's
  files. A connection it opens around the proxy sends only the placeholder, and is
  not recorded.
- A wall decides which process may connect, not where the machine may connect. A packet
  filter in front of a node cannot distinguish the agent from the gateway, so its list is
  the union of both; the run's policy can only be enforced at the proxy. Neither
  distinguishes two accounts on one allowed host: a code host, an object store and a
  model endpoint each deliver data to whoever owns the account the request specifies.
- A credential the run passes into the enclosure's environment is the agent's; one the
  policy selects stays outside (§Credentials). The built-in deny list leaves out a value
  of a model key's or a forge token's variable that the server, the run, the machine or
  the harness passes (§Variables, Denied names). What is passed in is the agent's: a
  checkout that keeps a secret in the repository's configuration passes the secret in with
  the workspace. Behind a wall the enclosure can read only the session's directory in the
  run directory, `sessions/<n>/`, read-only, and, for a runtime with `resume`, the
  session's transcript directory, `transcripts/<n>/`, writable. The rest of the run
  directory lies outside every place the run binds writable, so the agent can neither
  read, change nor move `events.jsonl`, nor read another session's files. The server's copy is out of reach
  as well.
- Behind a wall the exit status is the adapter's command's. With Docker that is the
  runtime's status, except that `125` is the engine failing to start the container,
  `126` and `127` the program not being startable in the image, and a runtime killed by
  a signal arrives as `128` plus the signal's number, with `signal` absent.
- The proxy behind a wall listens where the enclosure reaches it, which other
  containers of the same engine, or other processes of the machine, reach too. It
  serves none of them: the run has a secret that never enters the enclosure, every
  connection the run's forwarder passes on opens with `QORY-RELAY`, or
  `QORY-UNPRIVILEGED`, a space, the secret and a newline before the first byte of HTTP,
  and a connection that opens otherwise is closed unanswered and reported once. The relay
  opens each connection to the forwarder with the run's hop token, a second secret, which
  the forwarder checks and takes off.
- On an engine inside a virtual machine, such as a Mac's, the hook socket does not cross the
  file share, so a walled run there has no runtime events from hooks; the log, the
  egress record and the structured output are unaffected. The forwarder's only
  transport is the local socket (§The local socket).
- The runtime events are what the runtime reports through its hooks and its
  structured output. A runtime that reports nothing produces no runtime events; the log
  and the egress record come from Forager and are always there. In an image by
  reference the image can change or forge the runtime events, and the runtime's
  settings and hooks are no boundary (§Images).
- A descriptor matches and copies. The one thing it computes is a rule's `sum`, which
  adds named numbers over the members of one object. A mapping that needs any other
  program is a Forager change, never a configuration change.
- A continuation resumes the runtime's session from the transcript as Forager masked it.
  A secret or a hidden harness's text in the transcript reaches the resumed runtime as
  its replacement; how much that changes the resumed session has not been measured. The
  transcript's format is the runtime's, and a version of the runtime that changes it can
  fail the resume, after which the continuation starts the runtime without a resume.
- The server is trusted with what it is sent. The access key authenticates Forager to
  the server. Every answer is signed under the key Forager pins, so Forager
  authenticates the server over `https` and over loopback `http` alike.

## Sequence

One run, on a developer machine, with a server configured:

1. Forager receives a launch spec: the program, its arguments, its environment and
   directory, whether the session is interactive, the policy document, the server
   document with the access key secret and the instance id and name, the egress the
   harness declared, the run's and the machine's variables, the harness's computed
   values and defaults, and the runtime name. The spec comes from the `qory` command,
   which reads the policy and the server from its configuration; Forager receives
   nothing about what composed it or where it was read.
2. The session creates a run id, a UUID version 7, and the run directory `<id>/` in the
   runs directory the caller passes, else in `.qory/runs/` in the checkout. A walled
   run's runs directory lies outside every place the run binds (§The wall).
3. It validates the server document once, when one is passed; without a pinned
   `apiary_public_key` the run does not start, `apiary_public_key_missing`, before any
   request. It fetches the server's configuration document with a signed `GET` (§The
   server), and verifies every answer's signature under the pin before it reads the
   body or the headers. It registers the run with one signed `POST` to the run endpoint
   the document defines, `run.url`, whose body carries the run id, its labels, what it is
   about and the heartbeat interval, and waits for a signed `200`, whose body is the
   run's run configuration; heartbeats start once the registration is accepted. A fetch
   that fails, a document the schema refuses, an answer that does not verify, or a
   registration not accepted means the run does not start: a run configured to be
   observed never runs unobserved by accident. The gateway tries the registration again
   for up to 120 seconds as a run opens, with the same bytes each time (§The gateway's
   link, Tries as a run opens).
   The `--local` flag of the command runs with the file sink alone and contacts no
   server. With no server configured there is no fetch and no registration, and the run
   starts at once, files only.
4. It determines the policy. With a server, the run configuration the registration's
   answer carries decides it: its `security_policy`, narrowed by the policy the command
   passes, is the policy, and its `variables` are the server's (§Variables); anything but
   a signed `200` to the registration is no run. Without a server, or when the run
   configuration has no `security_policy`, the policy is the one the command passes. It
   validates the policy once.
   Refused by the schema: the run does not start. Absent: mode `observe`, everything
   allowed and recorded. Present: pinned, with the digest of its canonical JSON as its
   stamp. The allow list and the deny list are the policy's entries; the hosts the
   harness declared are reported and decide nothing (§The policy).
5. It starts the proxy on a loopback port and sets `HTTP_PROXY`, `HTTPS_PROXY` and
   `NO_PROXY` in the session's environment, in upper and lower case, with
   `NO_PROXY=localhost,127.0.0.1,::1` so a local MCP server or model endpoint still
   answers. It sets `NODE_USE_ENV_PROXY=1` as well, without which Node's `fetch` and
   `https` connect directly and ignore the other variables. Without a wall the proxy
   URL contains a password that only the run's forwarder has, which the forwarder
   checks (§The gateway's link, Agent traffic). Behind a wall, a session of a run with a
   route or a run API gets a proxy URL with a password as well (§The route to the
   caller), apart from a build session, `SessionSpec.Build` in Go, whose image no
   password may reach: its proxy URL is `http://qory-proxy:3128`. It opens the
   local socket and sets `QORY_RUN_SOCKET` to its path, `QORY_RUN_ID` to the run id,
   `QORY_SESSION` to the join answer's `session`, `QORY_RUN_API` to the run API's base
   URL for a run with Qory Apiary (§The run API), `QORY_HOST_URL` to
   `http://host.qory.invalid` for a run with a route to its caller (§The route to the
   caller), and `QORY_HARNESS_HOME` to the harness's home when the launch spec has one.
   The build join's session gets neither `QORY_SESSION`, `QORY_RUN_API` nor
   `QORY_HOST_URL` (§The gateway's link, The build join).
   `QORY_SESSION` is the number the gateway assigns to the session's join, counted from
   1 in the run; the gateway also numbers a join that it refuses. Nothing else of
   Forager's enters the environment but the variables (§Variables) and the placeholders;
   in a walled run the runtime's declared, reserved and denied variables and the node's
   denied ones that nothing sets are unset inside (§The wall).
6. It has the runtime prepare the launch (§The runtime): for a runtime that takes hooks,
   Forager's forwarder as a command hook for each event the runtime lists. For Claude
   Code that is a copy of the first settings file the launch passes, written as
   `settings.json` in the session's directory, `sessions/<n>/` in the run directory, and
   passed in its place, and, for an interactive session whose API key is a placeholder,
   a script that pre-approves the placeholder value in Claude Code's configuration
   before it starts (§The descriptor). What is prepared goes into the session's
   directory (§The record files); the composed home is not modified.
   Claude Code reads only the last `--settings` it is passed. A launch that passes
   `--settings` more than once, counted anywhere in its arguments, does not start,
   walled or not: "Pass one --settings file. This launch passes --settings more than
   once, and Claude Code reads only the last one, so the run does not start." In a
   launch whose last argument is a bare `--settings`, that flag is given the path of the
   run's `settings.json`.
   A settings file that lies in a place a walled run can write, whose path has a `..`
   name, that is a link or that is not a regular file of at most 1 MiB is not read, and
   the run does not start. The
   places are the ones the caller records as written by walled runs, the writable binds
   of the other walled runs in the registry and, behind a wall, the workspace, read-only
   or not, the run's writable binds and the folder of the run's setup container.
   A walled launch's `--mcp-config`, `--agents`, `--plugin-dir`, `--plugin-dir-no-mcp`
   and `--add-dir` values are checked against the same places, and the run does not
   start when one fails. A value that starts with `~`, is relative or has a `..` part is
   refused. A value of `--mcp-config` or `--agents` that Claude Code takes as JSON
   passes unchanged; a file is checked as the settings file is and passed as a copy in
   the session's directory, `mcp-config-<n>.json` or `agents-<n>.json`. A `--plugin-dir` or
   `--plugin-dir-no-mcp` directory must not lie in, be reached through or contain such
   a place, and no link under it may lead into one, no file under it may have more than
   one name, and it may have at most 10,000 entries; a `.zip` is checked as a file. An
   `--add-dir` directory is checked the same way, with only `<dir>/.claude` and
   `<dir>/CLAUDE.md` read. An unwalled launch passes these flags unchecked.
   In a walled launch the files of the three system-prompt file flags are checked and
   copied the same way, and a launch that passes `--project-config-root` does not
   start: "Remove --project-config-root from the walled launch. This launch passes
   --project-config-root, and Claude Code reads project settings, .mcp.json and the
   .claude trees from that directory, which Forager does not check, so the run does not
   start." The programs those files start, and the checkout's `.claude/`, `.mcp.json`
   and `CLAUDE.md`, are not checked (§The wall).
7. It emits `dev.qory.session.started` and `dev.qory.run.policy_applied` with the
   session's variables, then starts the program: on a pseudo-terminal when the caller is
   interactive and no argument the descriptor lists as headless is among the runtime's,
   on pipes otherwise. The run's `dev.qory.run.started` and a first
   `dev.qory.run.policy_applied` come before, at the open (The run and its sessions,
   below). `dev.qory.session.started` records the command and the arguments as the
   runtime prepared them: for an interactive Claude Code whose API key is a placeholder,
   `command` is `/bin/sh` and `args` hold the script in the run directory, then `claude`
   and its arguments.
8. While the program runs: every chunk of output is one `dev.qory.run.log`; on a
   pseudo-terminal every resize is one `dev.qory.run.resized`; every connection through
   the proxy is one `dev.qory.run.egress`; every record the descriptor matches is one
   runtime event; every thirty seconds one `dev.qory.run.heartbeat`, from the accepted
   registration with a server and from the open without one, until the final event.
9. The program exits. The session drains the socket, so a hook on the runtime's last
   event and the helper's measure of the enclosure are still read, and emits
   `dev.qory.session.exited`, behind a wall with the enclosure's peak memory and CPU
   time (§The events, The measure of the enclosure). When the caller closes the
   run, the session emits `dev.qory.run.exited` with the caller's outcome, waits up to
   fifteen seconds for the sinks to flush, and reports what the server has not accepted.
   Behind a separate gateway it waits up to 180 seconds: the 120 seconds a restart of
   the gateway may take, and the 60 seconds the session may wait between two tries of a
   batch. It stops waiting as soon as the gateway accepts the last batch or the batch
   gets a `410`.
   A runtime killed by a signal exits as `-1` with `signal` set.

A run may have a time limit, which covers the run's host work and every session. When
the runtime still runs at the limit the session stops it, and `dev.qory.session.exited`
contains `reason: timeout` with the state `cancelled`; the run's `dev.qory.run.exited`
contains `reason: timeout`, the state `cancelled` and `exit_code` 124, also when the
limit comes during the host work. A runtime that exited by itself before the session's
stop signal is decided by its exit.

A run stopped from where it was started (a Ctrl-C, or a signal to the program that runs
the session) is stopped the same way: when that stop came before the session observed
the runtime's exit, `dev.qory.session.exited` contains `reason: interrupted` with the
state `cancelled`, beside the runtime's `exit_code` and `signal`, whatever they are, and
the run's `dev.qory.run.exited` contains `reason: interrupted` with the state
`cancelled`, and the last session's `exit_code`, `-1` when no session ran. A denied
connection never ends a run; the limit is the one thing of Forager's that does. A
server's `410` never ends a run: Qory Apiary records what a run reports and never ends a
run it did not start, so its signed `410` stops the deliveries alone, and the run goes
on (§The server).

The session stops a runtime the same way at the limit and when the session's context
ends: a signal that requests the runtime's exit, then SIGKILL after a grace. The signal
is one of SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1 and SIGUSR2, since runtimes differ
in what each means: one closes its session on SIGINT and drops it on SIGTERM, another
the other way round. So the runtime defines which and how long (§The runtime), the run
may set others over it, and with neither it is SIGTERM and ten seconds. Behind a wall
the enclosure passes the same signal on to the runtime inside.

Forager makes the run id, a UUID version 7, unless the caller already has one: a
caller's id is a UUID in the canonical lower-case form, since it is every event's
`subject` and the run directory's name, and anything else is no run. What else the caller
identifies the run by, a key in its queue, a repository, an issue, goes in `labels` on
`dev.qory.run.started`: at most 16, a key of 1 to 64 of `a-z`, `0-9`, `_`, `.` and `-`, a
value of at most 256 bytes. Forager reads nothing into them. It copies them into
`dev.qory.run.started`, and no other event repeats them: a receiver joins on `subject`.
It sends them, all of them, in the body of the run's registration (§The server), never
in a URL, and the server decides which labels identify what the run works on. The `qory` command, for one,
labels a run in a git checkout with `forge` and `repository` from its origin remote, and
a server that keys its policies on those finds them there.

Behind a wall, three steps differ and no event does. Before step 5 the gateway starts the
tools the policy selects and waits until each listens (§Tools), then has the wall
prepare the enclosure and listens on the address the wall returns, not on loopback.
After step 6 it passes the wall the launch, the proxy's address, the socket and the
session's directory, read-only, and starts the command the wall returns, on the same pseudo-terminal or
pipes; the proxy and socket variables inside contain the addresses the enclosure reaches
them on. After step 9 it closes the wall, which removes everything it created, and stops
the tools.
`dev.qory.run.started` contains `wall`, and `dev.qory.session.started` contains `image`,
and `image_name`, `container_runtime` and `docker` when the image is one the machine
defines. The image's fetch, when the policy's image is a reference, and the
wall's start are the session's image and wall steps (§The events, Steps).

When the session and the gateway are two processes, the requests of steps 3 and 8 go
to the gateway over its link, unsigned, and the gateway is the node toward the server
(§The gateway's link): the session fetches the link's discovery, opens the run with a
`POST` of its run request, joins each session with a `POST` of a join request, and
posts its events without `sequence`; the gateway registers the run with the server. No
access key and no server key pin are on the link.

### The run and its sessions

A run is opened once and closed once, and has 0 or more sessions in between, one after
another. `qory run`, for one, opens the run, fetches the repository and composes the
harness, then joins a session.

1. **The open.** Steps 1 to 5 above, for the run: the link, the registration, the policy
   and the proxy. The open writes `dev.qory.run.started`, with `opened_by: "run"`, the
   Forager version, the host, apart from a run with a run key, `wall` for a walled
   run, `machine` and `setup` when the caller passes them, and the run's `labels` and
   `about`, then `dev.qory.run.policy_applied` with an empty `variables`. Heartbeats
   start and run until the run's final event.
2. **Host work.** Programs on the machine reach hosts through the run's proxy while no
   session runs, such as a fetch of the run's repositories, a compose of the harness or
   a push of the run's commits, through the host proxy, a forwarder on loopback with a
   password, for every run, walled or not (§The gateway's link, Host work). Each
   connection is a `dev.qory.run.egress`, after the open's
   `dev.qory.run.policy_applied` and outside every session. The caller
   writes its host work as steps, such as a fetch and then a compose,
   before the first join, between joins, or after the last join and before the close,
   and never during a join (`(*session.Run).StartStep`). A session with no runtime
   may join during a `copy` step (§The events, Steps). Each
   step is a `dev.qory.run.step_started`, the step's lines as `dev.qory.run.log` with
   `stream: stderr`, its number as `step` and no `session`, and a
   `dev.qory.run.step_exited` (§The events, Steps); the run's masker replaces each
   forwarder's password in them, as in a session's output. The fetch of a walled run's
   image by reference is host work too, a step of kind `image`
   (`(*session.Run).FetchImage`, §Images). For
   every run with a certificate authority, walled or not, the open writes
   `ca-bundle.pem` into the run directory when the machine has a CA bundle
   (§Credentials, Termination).
3. **A join.** The session sends the gateway its join request with the session's
   `passes` (§The gateway's link, Joining a session) and receives the session's number,
   from 1. It writes `dev.qory.session.started`, with that number as `session` and what
   the session starts: `runtime`, `runtime_version`, `bare`, `command`, `args`, `dir`,
   `interactive`, `terminal`, the image's members, `setup_commands`, and `harness`, the
   harness sources the session's compose used, when the caller passes them, apart from
   a run with a run key (§The events, A run with a run key). It then
   writes `dev.qory.run.policy_applied` with that session's `variables`,
   `credential_variables` and `harness_hosts`, and steps 6 to 9 run. The session's
   `dev.qory.run.log`, `dev.qory.run.resized` and runtime events contain its number as
   `session`, so a reader of a run with several sessions shows each session's terminal
   and events apart. They lie between its
   `dev.qory.session.started` and its `dev.qory.session.exited`, which has `session`,
   `state`, `exit_code`, `signal`, `reason` and `duration_ms` (§The events, How a
   session ends).
4. **A refused join.** A join that the gateway answers with a `403`, or that fails the
   session's checks, such as a mount check, writes no `dev.qory.session.started`. It
   writes `dev.qory.session.exited` with `state: failed`, `exit_code: -1`, the refusal's
   code as `reason`, such as `mount_mode_conflict`, and `duration_ms: 0`. A refusal of
   the wall, such as `image_user_root`, comes after the session's
   `dev.qory.session.started`, as every failure of the wall does (§The events, How a
   session ends). The run stays open, and what follows is the caller's: `qory run`
   closes the run as failed.
5. **The close.** The session writes `dev.qory.run.exited` once, with the outcome the
   caller gives (§The events, How a run ends). The gateway then closes the run and
   releases its credentials and its proxy. When the gateway ends the run while a join
   is open, the gateway writes that session's `dev.qory.session.exited` and then the
   run's `dev.qory.run.exited`, both with the state and the reason of its ending
   (§The gateway's link, The end of a run at the gateway).

### What a run is about

What the run is about, as the caller passed it, goes in `about` on
`dev.qory.run.started`. Every member is optional, and Forager copies it and reads
nothing into it:

- `kind`: the kind of run, the caller's word, 1 to 64 bytes.
- `title`: the run's title, 1 to 256 bytes.
- `subjects`: what the run works on, 1 to 16, each an object of `type` and `ref`, and
  `url` and `title` when the caller has them. `type` is an open name the caller
  chooses: words of `a-z` and `0-9`, each joined to the next by one space, underscore,
  dot or dash, at most 64 bytes. `ref` is the subject's reference, 1 to 256 bytes;
  `url` is where the subject is shown, an absolute `http` or `https` URL of at most
  2048 bytes, and a `url` never carries a user name or password; `title` is the
  subject's title, 1 to 256 bytes. No two subjects have the same `type` and `ref`: a
  subject is identified by its type and ref.
- `details`: a JSON object of the caller's, at most 8192 bytes as the event contains
  it, compacted, with `<`, `>` and `&` written as `\u003c`, `\u003e` and `\u0026`, and
  nested at most 4 levels deep: `details` is level 1, and an object or an array inside
  it is level 2. A key is 1 to 64 bytes. `details` is shown to every reader of the run,
  so it never holds a secret.

No string in `about`, key or value, contains a control character: U+0000 to U+001F,
U+007F to U+009F, U+2028 and U+2029. The schema states every rule but these, which
Forager alone checks: the byte limits, the 8192 bytes of `details`, that no two subjects
have the same `type` and `ref`, a `url`'s syntax and host, that a `url` carries no user
name or password, and that no member name appears twice in `details`. The schema's
lengths count characters, so they are upper bounds of the byte limits. Forager holds
`about` to every rule here before it contacts the server: an `about` that breaks one is
no run.

Only `dev.qory.run.started` contains `about` among the events. Toward the server, the
run's registration contains it (§The server, The run endpoint); on the gateway's link
the run request contains it (§The gateway's link). It is for display: it never selects
or changes a security policy. An empty `about` is left out, and one whose every member
is left out for a secret is sent as `{}`.

## The policy

`policy.schema.json`. The document the command passes to Forager, from the machine's
configuration, never from inside the checkout, where the agent it constrains can write
it: for `qory`, the `gateway.egress` section of `~/.config/qory/forager.yaml`. The same
document a server's run configuration contains as `security_policy` (§The server), so
nothing is designed twice.

```yaml
version: 1
egress:
  mode: enforce                # or observe
  allow:
    - api.anthropic.com
    - github.com
    - "*.github.com"           # every host below github.com; not github.com itself
  deny:
    - gist.github.com          # denied in either mode, whatever allow contains
```

| Field | Meaning |
|---|---|
| `version` | `1`. Forager refuses a version it does not read, and the error contains that version |
| `egress.mode` | `observe`: every connection is recorded, and only a host `deny` covers is denied. `enforce`: a connection to a host outside `allow` and `allow_first` is denied as well, and recorded |
| `egress.allow` | lower-case host names, or `*.` followed by a name for every host below it. No ports, no paths, no schemes. An entry that names a host, not a `*.` suffix, is a host name or an IPv4 address in canonical form, four decimal parts with no leading zero; a document with any other is refused as one the schema refuses. Absent is empty, and `enforce` with an empty list reaches only the hosts `allow_first` lists |
| `egress.allow_first` | hosts the session may reach in either mode, checked before `deny` and `allow`: a lower-case host name or an IPv4 address in canonical form, with no `*.` pattern, at most 64 entries. A host an entry matches is allowed, and the entry is the rule reported; a host below an entry is not matched. The guard of a walled proxy (§The wall), `wall:host-form`, `wall:plain-request`, the run limits and `paths` still apply. A document with any other entry is refused. Absent is empty |
| `egress.deny` | hosts the session may not reach, in `allow`'s grammar, in either mode: a host an entry covers is denied before `allow` and the mode are consulted, unless `allow_first` lists the host, whatever `allow` contains, and the entry is the rule reported. Absent is empty |
| `egress.paths` | by host, in `allow`'s grammar, the paths the session may request on it: a path matched whole, or up to a final `*` as a prefix, in the path grammar (§The policy, The path grammar). A host listed is terminated, which needs a wall; a host not listed is reached on every path. A host several entries cover is held to the most specific one: its name itself, else the `*.` entry with the longest suffix. An empty list is no path at all |
| `credentials` | the credentials of the machine's the run may use: `name`, and an `argument` for an adapter, such as a repository, of at most 4096 characters. A policy defines none (§Credentials) |
| `tools` | the tools of the machine's the run may reach: `name`, and an `argument` when the definition takes one, of at most 4096 characters. A policy defines none (§Tools) |
| `image` | the image the run starts in: the machine's name for one of its images, or a reference pinned by digest, `NAME@sha256:` and 64 lower-case hexadecimal digits, under one of the machine's `images.allow` prefixes; absent is the machine's start image when it has one, else its default. A policy defines no image (§Images) |

**A node narrows a server's policy.** The server leads; the node only narrows. A node,
through an agent that writes its configuration for example, is easier to compromise
than the server, so on a node connected to a server what the node contributes can only
take away from the run. The node's policy is the policy document of the gateway's
configuration, `gateway.Config.Policy` in Go. A fetched `security_policy` and the node's policy combine by
narrowing. Without a server's `security_policy` the node's policy is the run's. One
exception: for a run behind a separate gateway, with or without a wall, with a selection of credentials,
the node policy's `credentials` member only caps that selection (the `credentials` row).
With a server's policy and no node policy, the server's applies as it is.

| Field | The run's |
|---|---|
| `egress.mode` | `enforce` when either side sets `enforce`, else `observe` |
| `egress.allow_first` | each side's entries that the other side allows, the server's first, each entry once: an entry lifts only the `deny` and `allow` of the side that lists it. A host the other side's `deny` covers, or that the other side's `allow` does not cover under `enforce`, is left out, and the run's `deny` and `allow` decide it |
| `egress.allow` | under `enforce`, a host the run's `allow_first` does not list passes only when the allow list of every side under `enforce` covers it; a side under `observe` allows every host its `deny` leaves open. Forager reports the entries of each side under `enforce` that every other such side's list covers, the server's first, each entry once, which is exactly the hosts both allow; with neither side under `enforce`, the server's entries |
| `egress.deny` | the union: a host either side's `deny` covers is denied, in either mode, unless the run's `allow_first` lists it, and recorded with that entry as its rule |
| `egress.paths` | a host either side lists is terminated, and a request to it must match an entry of every side that lists its host. The run's mode decides what a miss does: under `enforce` it is denied; under `observe` it passes; either way it is recorded with an empty `path_rule`. A request every such side matches is recorded with the narrowest entry that matched |
| `tools` | the server's selection, narrowed by the node's `tools` member: absent, it leaves the selection as it is; present, each selected tool must be listed in it by name, and by argument when the node's entry has one, so `tools: []` allows none. A selected tool outside it is no run, `tool_unknown`, as a tool the node does not define |
| `credentials` | the server's selection, narrowed by the node's `credentials` member as `tools` is; a selected credential outside it is no run; behind a separate gateway, when the server's selects none, a run, with or without a wall, gets the gateway's selection, which lists only credentials that take no argument |
| `image` | when both sides select one, it must be the same, else no run, `image_unknown`; when one does, that one; else the machine's start image when it has one, else its default |
| `variables` | the server's, over every source of the node's but the fixed names; the node's apply to the names the server leaves alone (§Variables) |

`image` selects one thing, so its narrowing is agreement: two different selections are
no run rather than a choice. The node's policy is fixed for the run: a reload replaces
the server's side, and the run applies the new `security_policy` narrowed by the same
node policy; the reload rules (§The server) hold for the result.
`dev.qory.run.policy_applied` reports the run's `mode`, `allow_first`, `allow` and
`deny` as the table computes them, the server's `paths`, `source` `fetched` with the
server's `url`, `digest` and `run_configuration`, and the node's policy as
`node_policy` (§The events).

**The harness's declared hosts.** The harness compose reports the hosts its modules
declare, the command passes that list to Forager, and `dev.qory.run.policy_applied`
reports it as `harness_hosts`; it decides nothing. The policy alone decides: `allow` is
the policy's list, a declared host the policy does not cover is denied under `enforce`
like any other, and one `deny` covers and `allow_first` does not list is denied in
either mode. The grammar of a declared host is that of `egress.allow`, defined here
once; the harness contract copies it and cites this document.

**Matching a connection.** The host of a `CONNECT` request is its authority; the host of
a plain request is the authority of its absolute-form target, never its `Host` header.
Host names are compared lower-case; an IP literal matches only an identical entry.
A host name is resolved as given, with no search domain added: a short name reaches
only a host of that exact name, from the hosts file or a name server.
A host that is neither a name of ASCII letters, digits, hyphens and dots nor an IP
address in canonical form is denied in either mode before any list, with the rule
`wall:host-form`. An IP address is in canonical form when it is an IPv4 address of four
decimal parts with no leading zero, or an IPv6 address in RFC 5952's form, in either
case, with no zone, and not in ::/96 (except ::1), ::ffff:0:0/96, ::ffff:0:0:0/96 or
64:ff9b::/96, ranges that each hold an IPv4 address in their last 32 bits. A host whose
last label is all digits, or 0x followed by hex digits or none, in either case, ends in
a number and is an address. `allow_first` is decided first, then `deny`: when an
entry of `allow_first` is the host itself, the connection is allowed in either mode and
that entry is the rule reported, and a host below an entry is not matched. Otherwise,
when an entry of `deny` covers the host, the connection is denied in either mode and
that entry is the rule reported; only then `allow` and the mode decide. `deny` beats
`allow` whatever the shapes: `allow: ["*.example"]` with `deny: ["tracker.example"]`
denies `tracker.example` and reaches `api.example`, and a host both lists cover is
denied. `allow_first` beats `deny`: `allow_first: ["status.example"]` with
`deny: ["*.example"]` reaches `status.example` and denies `x.status.example`. A denied
host is never reached, so its paths and a credential for it never apply; the guard of a
walled proxy (§The wall) decides before every list. In each list the first entry that
matches is the rule reported. A denial
is a `403 Forbidden` with a one-line text body containing the host and the mode; a tunnel
is never opened for it.

**The path grammar.** An entry of `egress.paths`, of a credential's `paths` and of an
apply item's `paths` starts with `/` and contains no `?`, `#` or white space. A final
`*` makes the entry a prefix: `/repos/example-org/app/*` matches every path that starts
with `/repos/example-org/app/`. A segment written exactly `{}` matches one segment that
is not empty and contains no `/`: `/repos/example-org/app/pulls/{}` matches
`/repos/example-org/app/pulls/12`, and neither `/repos/example-org/app/pulls/12/merge`
nor `/repos/example-org/app/pulls/`. A `{}` may stand at any segment, and beside a final
`*`: `/repos/{}/app/*` matches `/repos/example-org/app/pulls`. A `*` anywhere but at
the end, and a `{` or `}` anywhere but in a `{}` segment, fails validation when the entry
is loaded. So a list can allow a repository's pull requests and leave out their merge:
`/repos/example-org/app/pulls/{}` and no entry for `/repos/example-org/app/pulls/{}/merge`.

**Matching a path.** On a terminated host every request is decided by the policy's
paths for the host and by the paths of the host's credentials. It passes when every
list of the policy's that lists the host has an entry that matches it, and the paths of
the credential that the proxy sets on it match it. A credential without `paths` is the
host's only credential and covers every path. Of the credentials with `paths`, the proxy
sets the one whose paths match the request; no path of one overlaps a path of another
(§Credentials). A request that no credential's `paths` match passes with no credential
set when the run policy's `egress.paths` for the host match it, and every other list
that lists the host, the node's or a ceiling's, matches it too, so a public repository
on a host whose credential is for another repository is reached with no token on its
requests. A credential with `methods` is set only on a request whose method the list
contains, compared exactly, so `get` and `PROPFIND` match no list. A request with
another method gets no value from the item, and the gateway decides it as a request to
a path that no apply item covers. The comparison of paths is exact, case
included: on a host that ignores case this denies a spelling the host accepts,
never the reverse, so whoever writes a path writes it as the host does. A path
that could be read two ways is denied in either mode, with the rule
`wall:ambiguous-path`: an encoded slash, backslash, dot or percent sign, a backslash, an
empty segment, a dot segment. A segment counts by its part before its first `;` or
`%3B`, since a server such as Tomcat drops a segment's parameters from the `;` on and
reads `/allowed/..;/secret` as `/secret`: `..;`, `.;`, `..;x` and `..%3B` are dot
segments, and `;x` an empty one. A `;` after a name, such as `/a/b;jsessionid=1/c`,
starts a parameter of a normal segment, and the path passes. A request target with no
slash after its scheme, such as `https:..;/secret`, is denied the same way: its text is
sent upstream as the path. On a host that gets a credential, a `TRACE` or `TRACK`
through `CONNECT` is denied in either mode with a `405`, with the rule
`wall:echo-method` (§Credentials, The answer). A request to a tool's host from a step
container or a setup container started with `Unprivileged` is denied in either mode with
a `403` and the rule `wall:unprivileged` (§The gateway's link, The unprivileged mark), and
one from there to a host of a credential with `steps: "read"` with a method other than an
exact `GET` or `HEAD`, `TRACE` and `TRACK` aside, or with a method-override header, with
a `403` and the rule `wall:steps-read` (§Credentials, Steps and package sources). Under
`observe` a path no entry matches is recorded as
allowed with an empty `path_rule` and passed on, as a host no entry matches is recorded
as allowed with an empty `rule`, but the credential is set only where the credential's
paths match: observe mode sends no secret to a path nobody configured. The host
requested upstream is the one the connection was opened to and decided on, whatever
`Host` a request contains. A denial of a path is a `403` containing the method, the host and the path.
A plain request is decided by the same paths, and the proxy never sets a credential on it.
A plain request to a host that gets a credential and that the policy allows, `http://`
or an absolute-form `https://` sent without `CONNECT`, is denied in either mode with a
`403` and the rule `wall:plain-request`, before anything is sent: the proxy sets the credential, and
replaces it in answers, only inside a `CONNECT` it terminates.

*Reading without writing.* Paths define what a run does on a host as well as where. git
over HTTPS requests three paths of a repository, on any host that serves it:
`/<repo>.git/info/refs`, then `/<repo>.git/git-upload-pack` for a fetch or
`/<repo>.git/git-receive-pack` for a push. A run allowed the first two and not the third
clones and fetches, with the credential set, and its push is refused before it leaves
the machine: git reports `HTTP 403` and fails, the record contains the denied `POST`, and
nothing reaches the repository, whatever the credential itself permits. Rules match the path
and never the query, so the `info/refs` a push requests first is allowed; it lists the
same refs a fetch reads.

*What a path rule does not read.* A rule reads the request's path and nothing else: not
its query, not its headers, not its body. What a request specifies there is outside the
rule: a subresource requested in the query, such as `?acl`; a listing whose prefix is a
query parameter, on a host that lists at `/`; a copy that sets its source in a header,
which writes under an allowed path what it reads from another; a GraphQL body that
selects any repository the credential reaches. A path rule limits a run to the paths it lists
and guarantees nothing about the rest. The rest is bounded by the credential's scope, or
by what serves the host, and whoever writes the policy for a host that accepts such
requests checks them there or leaves the host out.

**Run limits.** Each run on a gateway has two limits, so that one run cannot slow down
the other runs on the gateway. The gateway's operator sets them for every run alike:
`gateway.RunLimits` in Go, `gateway.run_limits` in `qory`'s `forager.yaml`. A run's
policy does not set them. Each run has counters of its own.

| Field, Go | `forager.yaml` | What it limits | Default | Range |
|---|---|---|---|---|
| `Connections` | `connections` | the connections open at once | 256 | 1-65536 |
| `RequestsPerSecond` | `requests_per_second` | the requests a second | 50 | 1-10000 |
| `Burst` | `burst` | the requests at once after a pause | 200 | 1-100000 |

A connection is a `CONNECT` tunnel, blind or terminated, or a plain request in flight.
A request is a `CONNECT`, a plain request, or a request inside a terminated tunnel; the
bytes inside a blind tunnel are not read, so they do not count. Every request takes a
token from the run's bucket before the policy decides it, so a request the policy
denies takes one too. The bucket holds `Burst` tokens at most and gains
`RequestsPerSecond` tokens a second. Only a connection the policy allows counts as open.

- **At the connection limit**, the next connection is refused at once: `429 Too Many
  Requests`, `Retry-After: 1`, and the `text/plain` body `qory: retry once one of this
  run's connections closes. The run has 256 connections open through the gateway, the
  most gateway.run_limits.connections allows.`, with the run's limit in place of 256.
  Nothing is dialled for it.
- **At the rate limit**, a request waits up to 5 seconds for a token. With none by then,
  it is refused: `429 Too Many Requests`, `Retry-After: 1`, and the `text/plain` body
  `qory: retry in 1 second. This run's requests came faster than 50 a second, the most
  gateway.run_limits.requests_per_second allows, and this request waited 5 seconds.`,
  with the run's limit in place of 50.
- **While as many requests wait as the run may have connections open**, the next
  request that needs a token is refused at once, so a run cannot pile up waiting
  requests on the gateway: `429 Too Many Requests`, `Retry-After: 1`, and the
  `text/plain` body `qory: retry in 1 second. This run's requests came faster than 50 a
  second, the most gateway.run_limits.requests_per_second allows, and 256 of its
  requests were already waiting.`, with the run's limits in place of 50 and 256.

A refusal is a `dev.qory.run.egress` with `decision: denied`, `outcome: refused` and the
rule `wall:connection-limit` or `wall:rate-limit`, in either mode. At most one refusal
per limit is recorded per second for a run, so a run at its limit adds at most two
events a second to the record, and the record does not show how many requests were
refused. `gateway.Start` refuses a field outside its range, in the text `Set
RunLimits.Connections to a number from 1 to 65536, or 0 for the default of 256. It is
-3.`, with the field, its range, its default and its value.

## Credentials

A credential is a secret the gateway keeps outside the enclosure and sets on the
requests it applies to; the session's environment and files contain at most a
placeholder for it.
The machine defines credentials; the run's policy selects among them by name and
defines none, so whoever writes a policy chooses among the programs the machine's owner
installed and never specifies one. The gateway sets them for every run, with or without
a wall: the agent's environment contains only their placeholders. Without a wall a
program that ignores the proxy sends only the placeholder, and its connection is not
recorded (§Limits); a wall makes such a connection fail.

A definition defines where the secret comes from, exactly one of:

| Source | The secret is |
|---|---|
| `env` | a variable of Forager's environment, read once when the run starts |
| `file` | a file's content, read again whenever it is used, so whatever rotates it notifies no one |
| `adapter` | what a program of the machine's prints |

**An adapter** contains what one kind of host needs: a source code host, an artifact
store. Forager contains nothing specific to any host. The gateway starts the adapter
outside the enclosure, with Forager's environment without the access key's
variables, a minute to answer, and `${argument}`
in its arguments replaced by the policy's argument, which the definition's pattern must
match whole: one word of the command line, never a shell's. It prints one document,
`credential.schema.json`, and exits 0; anything else is no run, and the line it writes
to standard error is the reason reported. The gateway ignores a member of the answer
that the schema does not define, unless the answer's `must_understand` lists it
(§Versions, Members a reader does not define).

```json
{"version": 1, "token": "…", "expires_at": "2026-09-19T14:00:00Z",
 "apply": [
   {"hosts": ["git.example.com"], "scheme": "basic", "username": "x-access-token",
    "paths": ["/acme/shop.git/*", "/acme/shop/*"]},
   {"hosts": ["api.git.example.com"], "scheme": "bearer",
    "paths": ["/repos/acme/shop", "/repos/acme/shop/*"]}],
 "placeholders": ["GIT_HOST_TOKEN"]}
```

The adapter's answer defines how its secret is used, because hosts differ in it: which
hosts, which scheme, and which paths make up what the run requests. The schemes are a
closed set, `bearer`, `basic` with a `username`, `header` with a header's name; an
adapter chooses among what the gateway implements and adds nothing to it. A credential
with `paths` is set on those and no other, so one repository's credential does not open
another organization's on the same host. An item with `methods` is set on those methods
alone, such as `["GET", "HEAD"]` for a credential that only reads: a `POST` to its paths
gets no value from the item, and the gateway decides it as a request to a path that no
apply item covers; if it passes, the host gets it with no credential. A
path that no credential of the host matches, such as the host's GraphQL endpoint, is
reached only when the run policy's `egress.paths`
for the host match it, and then with no credential set (§The policy, Matching a path). A
definition may set `hosts` and `paths` for an adapter: the most the adapter may claim.
For `env` and `file`, which have no adapter to define the use, the definition's `hosts`,
scheme and `paths` are the use itself.

**A model key.** A definition with `format` is a model key, the key of a model API. In
place of `hosts`, `paths` and `placeholders` it has `format`, one of
`api-format.schema.json`, and `endpoint`, the base URL of the model API in the grammar
of an API credential's (From the server, below). Its scheme may have `oauth`, beside
`bearer` alone, and it may have `key_prefixes`, as an API credential may. In
forager.yaml, with `env`, `file` or `adapter` as for any definition:

```yaml
gateway:
  credentials:
    model:
      env: MODEL_API_KEY
      format: anthropic-messages
      endpoint: https://api.model.example/anthropic
      auth: {scheme: header, header: x-api-key}
      key_prefixes: [sk-ant-]
```

The gateway sets the key on every path and on any port of the endpoint's host alone,
the host `policy.EndpointHost` reads. The gateway refuses a definition that cannot be a model
key when it reads the machine's configuration: a format outside the list, an endpoint
from which it reads no host or with a query or fragment, `hosts`, `paths` or
`placeholders` beside the endpoint, `oauth` beside another scheme than `bearer`, and
`key_prefixes` outside their grammar. A definition with `endpoint`, `oauth` or
`key_prefixes` and no `format` is refused too. An adapter for a model key sets the key
with the definition's scheme, header and username, claims no host but the endpoint's,
and lists no `placeholders`; any other answer is no run. A token from `env`, `file` or
an adapter that starts with none of `key_prefixes` when the run starts is no run:
`credential model: give the model key model a token that starts with "sk-ant-", its
key_prefixes: the token starts with none of them`. A token read again from `file` that
starts with none of them is not taken, and the token read when the run started stays.
The session gives the key to the runtime as it gives a model key from the server (From
the server, The variable of a model key, below).

**Private hosts.** The proxy sets a credential on a private host only through a `hosts`
entry equal to the host, compared without regard to case, and never through a `*.`
pattern. A private host is an IP literal in `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16` or `fc00::/7`, a name of one label such as `litellm`, or a name that
ends in `.local`, `.internal` or `.home.arpa`. A credential whose `hosts` are
`["*.local"]` sets nothing on `litellm.local`; list `litellm.local` itself. A
credential's key is sent only over TLS whose certificate the gateway machine's system
trust store verifies.

Before the run starts every selected credential is resolved, and any of these is no run:
a name the machine does not define, an argument it does not provide for, a host two
credentials claim, unless both are model keys or both have `paths` and no path of one
overlaps a path of the other, a claim above the definition's, and under `enforce` a
credential's host that no entry of the run's allow list covers: `add api.model.example
to the run's egress allow list, or remove the credential model: the credential model is
for api.model.example, which no allow entry covers`. Two credentials that claim one
host where one has no `paths` or their paths overlap are `credential_conflict`, a `403`
from `gateway` whose names are the two credentials' names, or the one credential's
name for two of its apply items, and never a value. The host of a model key, whether
stored in Qory Apiary or a local model provider credential, is its endpoint's
host. The gateway runs an adapter again five minutes before `expires_at`, and when a
host returns 401 to a request it set the secret on, at most once every thirty seconds.
The new answer changes the secret and nothing else: one that lists other hosts, schemes,
paths or methods is refused and reported, and the old secret stays, because what a run
reaches is fixed when it starts.

**Placeholders.** A program often needs a credential set to start. A definition, or an
adapter's answer, lists variables the agent's environment gets with the value
`qory-sets-the-credential-outside-the-enclosure`, which is no credential anywhere; the
proxy replaces what the program sends. A model key has no `placeholders`: the session
sets the variable of the default model provider credential, the model key the runtime
starts with, to the value `qory-`, the key's name and
`-sets-the-credential-outside-the-enclosure`, such as
`qory-model-sets-the-credential-outside-the-enclosure` (From the server, The default
model provider credential, below). A session that passes a value for such a variable
does not start: its join fails, `placeholder_conflict`, and the run stays open.

**Several credentials on one host.** Two credentials may claim one host when each has
`paths` and no path of one overlaps a path of the other: two paths overlap when one
request path can match both, such as `/example-org/*` and `/example-org/harness.git/*`,
or `/repos/{}/app` and `/repos/example-org/{}`. A `{}` segment overlaps every segment.
The proxy sets the credential whose paths match the request, and a request that no
credential's paths match gets none. A credential without `paths` stays alone on its
hosts. Two items of one credential with the same scheme, username, header and
`push_refs`, as a set, that differ only in `methods`, as sets, are exempt from both
rules, for work, harness and push credentials alike. The proxy sets the first of them
whose methods and paths match a request: for a credential of the run configuration,
which has one value, either one sets the same value the same way, and of an adapter's
items with a `token` each, the first item's token is set. So an item with `["GET",
"HEAD"]` and an item with `["POST"]` may share a path. An item without `methods` and an
item with all seven differ too. Every answer from the host has the value of each of its
credentials replaced (The answer, below). Two installation tokens on `github.com`, one
for `/example-org/product.git/*` and one for `/operator-org/harness.git/*`, reach two
organizations in one run.

**Termination.** For the hosts the credentials are for, and the hosts with path rules,
the proxy ends the session's TLS itself, answering as the host with a certificate of an
authority created for the run. The authority's key is in the gateway's memory and nowhere
else, and gone with the run; its certificate is what the wall adds to the enclosure's
trusted bundle (§The wall). For every run with an authority, walled or not, the open
writes `ca-bundle.pem` into the run directory when the machine has a CA bundle: the
first of
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
`/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem` that is a regular file with a
certificate in it, then the run's certificate. The file contains certificates and no
key. Programs of the run's host work, such as a fetch, read it. Without a wall the
session points the variables the caller gives, `OpenSpec.CAEnv` in Go, or the wall's default
list (§The wall), at that file. For programs that read those variables the bundle
replaces the machine's trust, so a root that exists only in another store, such as the
macOS Keychain, is not trusted. On a machine with none of the four files, a run without
a wall does not start: `install a CA bundle at /etc/ssl/cert.pem or
/etc/ssl/certs/ca-certificates.crt: the run's tools trust the gateway for the
credentials' hosts only through a bundle, and this machine has none of the files Forager
reads`. A walled run starts without the file, and its host proxy does not start:
`install a CA bundle at /etc/ssl/cert.pem or /etc/ssl/certs/ca-certificates.crt:
programs that use the host proxy trust the run's certificate only through a bundle, and
this machine has none of the files Forager reads`. The proxy verifies the real host
against the machine's roots. Every other host stays a tunnel the proxy does not read,
and a run with no credential and no path rule has no authority at all, unless it has a
server.

**The answer.** A host can send back what it received: the answer to a `TRACE`, a
debug endpoint, an error page. On a host that gets a credential and that the policy
allows, the proxy denies a plain request with a `403` and the rule `wall:plain-request` (§The policy, Matching
a path). Through `CONNECT`, it denies a `TRACE` or `TRACK` with a `405` and the rule
`wall:echo-method`. Both are denied in either mode, before anything is sent. The proxy
replaces the value of each credential of the host with its placeholder in every answer
it passes on, also on a path that gets no credential: in the headers, those of a
`1xx` and the trailer included, in their names and values in any case, and in the body
as it streams. For `basic` it also replaces the base64 of the username and the value, with or
without its padding, in the standard and the URL alphabet, with the base64 of the
username and the placeholder. Each form is also looked for percent-encoded and
JSON-escaped where that changes it. The request goes upstream with `Accept-Encoding:
identity` and without `Range`, `If-Range`, `Upgrade` and `Connection`, and with no
trailer: a trailer the session sends could carry a header the proxy sets, such as a
model key's account header, beside the proxy's value. An answer with
another `Content-Encoding` and a body, or a `101`, is a `502` from the proxy, and the
record contains the host's status. An answer with a body has no `Content-Length` and
comes chunked, since the placeholder and the value differ in length; an empty answer may
have `Content-Length: 0`. A part of the value, another case of it in
the body, another encoding of it, a copy inside a compressed payload such as a zip
file, and a value from before a renewal are not replaced. Nor is anything from another
name or address of the same server that no credential is for: the proxy replaces the
value only in answers from a host a credential is for. A tool's answers are the tool's.

**The push branch.** On a host of a credential the gateway sets, the proxy reads every
git push before it sends a byte of it, in either mode. A push is a request whose path or
`Content-Type` contains `receive-pack`, in any case. Only `POST` to a path that ends in
`/git-receive-pack`, with `Content-Type` `application/x-git-receive-pack-request` and no
content coding other than `identity`, is read; any other form of push gets `403`. The
credential the proxy sets on the push must have `push_refs` (§From the server): a push
with no credential set, or with one that has no `push_refs`, gets `403`. A credential
the machine defines with `env` or `file` has no `push_refs`, so no push goes through it;
an adapter's answer may have `push_refs` on an item, as a run configuration's may. An
item with `push_ref` fails `credential.schema.json`, so the run does not start. The
proxy reads the request's `shallow` lines, then its ref commands up to their flush, each
`<old id> <new id> <ref>`: every command must name a ref of `push_refs`, so the push
creates, updates or deletes those branches alone. One command for any other ref gets the
whole push `403`. The first command may ask only for the capabilities `report-status`,
`report-status-v2`, `side-band`, `side-band-64k`, `quiet`, `atomic`, `ofs-delta`,
`delete-refs`, `agent`, `object-format` and `session-id`: a push with push options
(`push-options`), which ask some hosts to act on another branch, such as a merge into
the default branch, gets `403`, and so does any other capability, and a capability list
with a tab or another control character. After the flush the body ends, or a pack
(`PACK`) follows: anything else gets `403`. A signed push (`push-cert`), a line of
another form, and commands longer than 64 KiB (65536 bytes) or slower than 10 seconds
get `403`. A request body of a flush alone, git's probe before a large push, names no
ref and passes; a flush followed by more bytes gets `403`. A push that passes goes on as
it came. A push that gets `403` has a two-line text body before anything reaches the
host, and its `dev.qory.run.egress` is `denied` with the `path_rule` `wall:push-ref`; it
has no `dev.qory.run.target_write`. Such texts are `qory: push only the refs of the push
credential.` with the line `The push of "refs/heads/main" to
git.example/example-org/app.git/git-receive-pack was not sent: it creates, updates or
deletes that ref.` and `qory: push through qory's push step, with a credential that
allows a push.` with the line `The run's credential for git.example allows no push, so
the push was not sent.`. git shows the status alone: `The requested URL returned error:
403`. A push through a tunnel the proxy does not terminate is not read; a host of a
credential is always terminated. The guard covers git's push over HTTP alone: a host's
API that changes a ref, such as a merge, is left out by the item's `paths` (§The policy,
The path grammar).

**The record.** `dev.qory.run.policy_applied` contains each use, `name`, `argument`,
`hosts`, `scheme` and `paths`, and the `terminated` hosts. Its `credential_variables` lists the
variables each credential's placeholder is in (§Variables, The record of the
variables). A credential's `*.` pattern
among the `terminated` hosts is for no private host under it, such as `x.home.arpa`
under `*.arpa`, and a pattern under which every name is a private host, such as
`*.local`, is not listed for the credential; it is listed when a tool serves it or it
has path rules. `argument` is the policy's
argument to the credential, the same on every use of one credential and absent when the
policy passes none, so the record shows what each secret is minted for, such as the
repositories of a source code host. On a terminated host `dev.qory.run.egress` is one
event per request, `method: HTTPS` with `request_method`, `path` without its query,
`path_rule`, and `credential`, the name of the one the proxy set. No event, no report
and no error contains a secret.

**From the server.** A run configuration may have `credentials`, the credentials whose
values the server stores for the run, at most 16, and
`default_model_provider_credential_name` (`run-configuration.schema.json`):

```json
"default_model_provider_credential_name": "model",
"credentials": [
  {"name": "model", "group": "con_49cey7zrc2eb9qgn", "format": "anthropic-messages",
   "endpoint": "https://api.model.example/anthropic",
   "auth": {"scheme": "header", "header": "x-api-key"},
   "key_prefixes": ["sk-ant-"]},
  {"name": "forge",
   "apply": [{"hosts": ["git.example"], "scheme": "basic", "username": "x-access-token",
              "paths": ["/example-org/app.git/*"]},
             {"hosts": ["api.git.example"], "scheme": "bearer", "paths": ["/repos/example-org/app/*"]}],
   "placeholders": ["GIT_TOKEN"]}]
```

An entry is one of two kinds. An API credential, with `format`, is a model key, and has
`name`, `format`, `endpoint`, `auth` and optionally `paths` and `key_prefixes`, beside
the members of several model keys (Several model keys, below). A host credential,
with `apply`, is any other secret, and has `name`, `apply`, and optionally
`placeholders` and `purpose` (Harness credentials and Push credentials, below). An entry has no member beside those of its kind, and no
value: the server seals each value to the access key in the answer to the secrets
request (§The server, Secrets).

- `name` is a credential's name, `^[a-z0-9][a-z0-9_.-]{0,63}$`, each once in the
  document.
- `auth` is one of the closed set of schemes, `auth.schema.json`: `bearer`, `header`
  with its `header`, or `basic` with its `username`. `oauth`, `true` and beside `bearer`
  alone, marks the value as an OAuth token, such as a Claude subscription login's: the
  proxy sets it as any bearer, and the session reads it to pick the runtime's variable
  (The variable of a model key, below). `account_header` and `account_claim`, both or
  neither and only with `oauth`, are the header the proxy sets beside the token and the
  JSON pointer of its value in the token's payload (Paths and an account header of a
  model key, below). Only an API credential's `auth` has them; a runtime descriptor's
  `auth` has neither. An `account_header` that `server.ReservedHeader` reports, a header
  that frames the request, is hop-by-hop or that the proxy sets, or `Authorization`, in
  any letter case and with `_` for `-`, is `run_configuration_invalid`.
- `format` is the API format the endpoint serves, one of `api-format.schema.json`
  (§The descriptor).
- `endpoint` is the base URL of the model API, at most 2048 characters: `https`, a
  host, an optional port and path, and no user information, query or fragment. The
  gateway sets the value on the endpoint's host alone, the host `policy.EndpointHost`
  reads, in the form `policy.Host` returns, and on any port: on `paths`, or on every
  path without them. The proxy matches credentials by host, so the port is not
  compared. The path, such as `/anthropic`,
  reaches the runtime alone, through its endpoint variable.
- `paths`, optional, are 1 to 32 paths of the endpoint's host the value is set on, in a
  host credential's grammar. A path with a part the proxy denies in a request's path,
  such as the `..` segment of `/a/../b`, is `run_configuration_invalid` (Paths and an
  account header of a model key, below).
- `key_prefixes`, optional, are 1 to 4 literal prefixes, each 1 to 32 characters of
  printable ASCII without a space, none twice, such as `sk-ant-`. A value that starts
  with none of them is `run_configuration_invalid` (below). Absent, any value is taken.
- `apply` is 1 to 16 items, each where and how the value is set: `hosts`, `scheme`,
  `username` with `basic` alone, `header` with `header` alone, and optionally `paths`,
  `methods` and `push_refs`. An item is credential.schema.json's without `token`, with
  exact hosts. A `header` is a token of RFC 9110, at most 64 characters.
- Each of an item's `hosts`, 1 to 16, is exact: a lower-case DNS name whose last label starts
  with a letter, an IPv4 address of four decimal parts with no leading zero, or an IPv6
  address of lower-case hex groups with no leading zero, without brackets or a zone;
  never a `*.` pattern or a port. The server writes an IPv6 address in RFC 5952's form,
  the form `policy.Host` returns: the schema does not check which run of zero groups
  `::` replaces.
- An item's `paths`, 1 to 32, are in the policy's path grammar, absent meaning every
  path. A path with a part the proxy denies in a request's path, such as the `..;`
  segment of `/a/..;/b`, is `run_configuration_invalid`, as for an API credential's
  `paths` (Paths and an account header of a model key, below).
- An item's `methods`, 1 to 7, are HTTP methods in upper case, none twice, of `GET`,
  `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`, absent meaning every method.
  The proxy sets the value only on a request whose method the list contains, compared
  exactly. A request to the item's hosts and paths with another method gets no value
  from the item, and the gateway decides it as a request to a path that no apply item
  covers (§The policy, Matching a path). The push proxy, which returns `403` for a path
  that no push item covers, sends such a request on a covered path with no value. A git
  push among them gets the branch guard's `403`, as on a path that no item covers (Push
  credentials, below). A request with an `X-HTTP-Method-Override`, `X-HTTP-Method` or
  `X-Method-Override` header gets no value from an item with `methods`. A host that
  reads the method from the body, such as a `_method` form field, can still get another
  method with the value. With `["GET", "HEAD"]`, an item sets a forge token on
  the reads of a repository, and a `POST` that would open a pull request reaches the
  forge with no token.
- An item's `push_refs`, optional, are the 1 to 64 branches a git push through the item
  may change, none twice, each `refs/heads/` and a name, at most 255 characters, such
  as `refs/heads/qory/wi_01` (§Credentials, The push branch). Absent, the item allows
  no push.
- `placeholders` are variables for the enclosure to get with the placeholder value.

Forager checks a run configuration's `credentials` against the schema, then refuses a
name twice and a header, an API credential's `auth.header` or an item's `header`, that
frames the request or that the proxy sets:
`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `TE`, `Trailer`,
`Upgrade`, `Keep-Alive`, `Expect`, `Cookie`, and any name that starts with `Proxy-`,
`X-Qory-` or `Qory-`, case ignored and `_` read as `-`. It also refuses a placeholder
that an entry of the built-in deny list's `names` or `patterns`, `denied-variables.json`,
covers, case ignored, such as `GIT_SSL_CAINFO`, `HTTPS_PROXY` or one of Forager's `QORY_`
names, while a name of its `forge_tokens` or `model_keys`, such as `GH_TOKEN`, is a
placeholder a credential may take, and an
endpoint from which `policy.EndpointHost` reads no host, such as one with port 0. Each
is `run_configuration_invalid`, and a name that contains an access key secret, a run
key, a run code or an enrolment code is shown as a phrase, in the text and in the
refusal's `names`.

`default_model_provider_credential_name` is the name of the default model provider
credential, the model key the runtime starts with: an API credential of `credentials`,
or a local model provider credential that the run's policy selects. A run with two or
more model keys, the server's and the local ones together, needs it; in a run with one,
that one is the default model provider credential, and
`default_model_provider_credential_name` may name it. Each of these is
`run_configuration_invalid`: a `default_model_provider_credential_name` that names a
host credential of the document; none beside two or more API credentials, whose message
is `Set default_model_provider_credential_name to the model provider credential the
first session uses: the document lists model, backup.`; and, when the gateway resolves
the run's credentials, a name of no model key of the run, and none beside two or more
model keys, the server's and the local model provider credentials together.

The gateway sets these credentials for every run, with or without a wall. A run
configuration with `credentials` from a server whose discovery lists no `secrets` is
`run_configuration_invalid`. When the run
starts, the gateway sends the secrets request under the access key, for the
document's credentials in its order and the digest it computes of the document's bytes,
and opens the answer with `sealed.Open` under the pinned `apiary_public_key` and the
machine's clock. It sends the request again for the values that expire (Renewal,
below). A pin or an access key that is a published fixture key is
`run_configuration_invalid`: the registration or the attach has been sent, and the
secrets request is not. While Qory Apiary is away as the run starts, the gateway sends
the request again (§The gateway's link, Tries as a run opens). A value with a control character other
than tab, or a space or tab at its start or end, is `run_configuration_invalid`, and so
is a model key's value that starts with none of its `key_prefixes`, `run configuration
https://apiary.example/v1/run-configuration: store in Qory Apiary a value of the
credential "model" that starts with "sk-ant-": the stored value starts with none of its
key_prefixes`, and an answer `sealed.Open` refuses, but one whose envelope signature
does not verify, `answer_unsigned`. Each is `run_configuration_invalid` too: a value
whose `expires_at` is not after the machine's clock, `Tell whoever runs Qory
Apiary: credential "forge" expired before the run started`, and an `apply` item that is
not within one of its entry's items. The refusal shows what differs: a host
of no entry item, `Tell whoever runs Qory Apiary: credential "forge" applies to
git2.example, outside its entry`; else, on the item's first host that no entry item
takes, the first of the scheme, the username, the header, the `push_refs` as a set,
the methods and the paths that no entry item with the host has, such as `Tell whoever
runs Qory Apiary: credential "forge" sets git.example with another scheme`, `…
sets git.example with other push_refs`, `… sets git.example on other methods` or `…
sets git.example on other paths`;
else, for hosts of two entry items in one item, `Tell whoever runs Qory Apiary:
credential "forge" merges two apply items of its entry`. No message contains a value. A credential from the
server replaces each credential of the machine's whose hosts claim one of its hosts, or
a host above or below one; the host of a model key, from the server or a local model
provider credential, is its endpoint's. A key from `env` or `file`, such as a local
model provider credential for that host, is then not read; an adapter still runs, and
its answer is dropped. The run answer, the record and `placeholders` list the server's
credential instead. The replaced credential may have the same name: the local model
provider credential `model` on `api.anthropic.com` and a run configuration's `model` on
`api.anthropic.com` give the run the server's `model`. A credential of the machine's
that stays, because its hosts claim none of the server's credential's hosts, and that
has the same name is no run, so the record lists each name once. Without `credentials`
the run gets the machine's credentials as before.

**Renewal.** A value of the answer may have `expires_at`, when it stops working, and
`apply`, where it is set (`sealed-plaintext.schema.json`). Each `apply` item is within
one of its entry's items: its hosts among that item's hosts, the same `scheme`,
`username`, `header` and `push_refs`, as a set, `methods` among that item's `methods`,
and no `methods` only when that item has none, and paths that the item's paths cover. An
item that lies within the union of two entry items, and within neither alone, is outside
its entry. An API credential's item is its endpoint's host with its `auth`. The items
may narrow the entry and never widen it. The gateway sets the value on the answer's
items, or on the entry's when the answer has none.

The gateway sends the secrets request again for a value with `expires_at`: 5 minutes
before it expires, and after a host answers `401` to a request that the value was set
on. It waits at least 30 seconds between two requests for one entry. A request lists
only the entries that are due, in the document's order, with entries due within 30
seconds of each other in one request, under the digest it computes of the run
configuration in force, a reload's once the reload is committed. A model key goes in a
request that names it alone, since the server returns `409` to a whole request when it
cannot seal one of its names. A value without `expires_at` is never asked for again,
after a `401` either: a model key without it leaves its key group after a `401`
on the model API's path (Keys out after a 401, below).

The answer's value takes the old value's place, whose bytes the gateway overwrites with
zeros, if it passes the checks of the start, has an `expires_at` after the machine's
clock, and its `apply`, or the entry's when it has none, is the start's. Otherwise, and
when the request fails, the gateway keeps the old value, reports `run <run id>: If this
repeats, check Qory Apiary: credential "forge" was not renewed: ` and the cause,
such as `its apply differs from the start`, `the answer has no expires_at` or `its
expires_at has passed`, and asks again 30 seconds later. At
`expires_at` with no renewal, the gateway writes one `dev.qory.run.log` line to the
run's record, `Start another run once Qory Apiary answers: credential "forge"
expired at 2026-10-24T13:00:00Z`, and sets the value no more: the host's `401` reaches
the client as the host sent it. The gateway judges `expires_at` by the machine's clock.
A reload resolves the credentials again and keeps the run's renewals, and the run's
end stops them.

**The default model provider credential.** The gateway holds every model key of the run,
from the server and the machine, and its proxy sets one of them at a time: the key of
the running session, the default model provider credential before the first session and
between sessions, or, for a key of a key group, that group's active key (Several model
keys, below). It sets the key only on a request to the key's host that contains the
key's placeholder where the key goes: in the key's header, or in `Authorization` with
the key's scheme. A model key's placeholder is `qory-`, the key's name and
`-sets-the-credential-outside-the-enclosure`, such as
`qory-model-sets-the-credential-outside-the-enclosure`, so two model keys of a run have
two placeholders, apart from the keys of one key group, which share the placeholder of
the group's first key. A request to the host without the placeholder gets no key. Under
`enforce`, a request to a host that only model keys other than the running session's
cover passes with no key set and needs no path rule: a model provider is an integration,
so a policy cannot deny its hosts. The proxy sets no value of such a key, and replaces
each model key's value with its placeholder in every answer from the key's host. The run
answer's `default_model_provider_credential_name` is the default model provider
credential's name (§The gateway's link).

**Several model keys.** A run can have several model keys of one provider, so that the
run goes on when the provider returns a limit refusal for one key. Each API credential
of `credentials` has `group`, the public id of the provider of the run's model choice
(its `con_` id). The API credentials with one `group` value are one key group, and a run
can have several key groups, such as one of Anthropic keys and one of OpenAI keys. The
gateway sets the keys of each group one at a time, with a rotation, cooldowns and a stop
apart from every other group's. The keys of one group have one `format`, `endpoint` and
`auth`: a key whose `format`, `endpoint`, `auth.scheme`, `auth.username`, `auth.header`
(letter case ignored), `auth.oauth`, `auth.account_header` (letter case ignored) or
`auth.account_claim` differs from the group's first key's is
`run_configuration_invalid`, with the two lines `Give all keys of a key group the same
format, endpoint and auth.` and `The credentials "model" and "model-2" of group
"con_49cey7zrc2eb9qgn" differ in endpoint`. An API credential without `group` fails the schema, and
so does a host credential with one. The order of a group's entries in `credentials` is
the order in which the proxy sets them, the default model provider credential's place
included. The default model provider credential's group starts on the default model
provider credential, wherever its place in the order, and every other group on its first
key. A run configuration has at most 6 API credentials, across every key group. A local
model provider credential, from `forager.yaml`, has no `group` and is never in a key
group: a session on it gets that key alone, with no rotation, cooldown, model keys
report entry or renewal after a `401`. Each key of a group may have `pause_for_s`,
`resets_at`, `schedule_resets_at`, `cooldown_until`, and `use_up_to_percent` with
`use_up_to_windows` (`run-configuration.schema.json`). `pause_for_s` is the key's
cooldown in seconds after a limit refusal with no reset, for a key without
`schedule_resets_at`. A key without `pause_for_s` has a cooldown of 60 seconds for an
API key, and of 3600 seconds for a subscription, a key whose `auth` has `oauth`. A
`pause_for_s` below 1 fails the schema, and the gateway checks it on each key of every
group too: a key of the group with one below 1 is `run_configuration_invalid` with the
key's name, `set pause_for_s on the model key "model-2" to a value from 1 to 604800, or
remove it for the default cooldown: pause_for_s is 0`.

`use_up_to_percent` is the key's Use up to percentage, 1 to 99, and `use_up_to_windows`
are the limit windows it applies to: 1 to 11 names, none twice, each in the grammar of a
model keys report's `window`, such as `["five_hour", "seven_day"]` (§The server, The
model keys). A name outside the 11 windows the gateway reports never puts the key in
cooldown. The server sends the windows of the provider's catalogue entry, Qory Apiary's
`limit_windows`. Runs use the key while the `utilization` of every listed window is
below the percentage. While a listed window's `utilization` is at or above it and the
window's `resets_at` is after the gateway's clock, the key is in cooldown until that
`resets_at`, the furthest one when several listed windows are at the percentage. The
`utilization` comes from the provider's responses to the run's requests and from the
answers to the run's model keys reports, so a key that another run took to its
percentage is in cooldown too. The response that took the key to its percentage goes to
the session as the provider sent it, and the proxy sets the next key of the group on the
next request. The gateway stores no `cooldown_until` for it: the window's entry in a
model keys report is as the provider's response has it. A window with no `utilization`,
or with no `resets_at` after the gateway's clock, does not put the key in cooldown. The
gateway checks the percentage on each response, so a key can pass it by the requests in
flight on the key when the response arrives, and by the rounding down of `utilization`.
At the claim, the server sends `cooldown_until`, the window's reset, for a key whose
stored `utilization` is at or above its percentage. Without `use_up_to_percent`, runs
use the key up to the provider's limit. The two members come together. A
`use_up_to_percent` outside 1 to 99, one of the two members without the other, and a
`use_up_to_windows` of more than 11 names, with a name twice or with a name outside the
grammar, fail the schema, and the gateway checks them on each key of every group too: each
is `run_configuration_invalid` with the key's name, such as `set use_up_to_percent on
the model key "model-2" to a value from 1 to 99, or remove it and use_up_to_windows to
use the key up to its limit: use_up_to_percent is 100`, `set use_up_to_windows on the
model key "model-2" to the limit windows use_up_to_percent applies to, or remove
use_up_to_percent: the key has use_up_to_percent 90 and no use_up_to_windows`, `set
use_up_to_percent on the model key "model-2" to a value from 1 to 99, or remove
use_up_to_windows: the key has use_up_to_windows and no use_up_to_percent`, `list at
most 11 windows in use_up_to_windows of the model key "model-2": it lists 12`, `list
each window once in use_up_to_windows of the model key "model-2": "five_hour" is there
twice`, and `set each window in use_up_to_windows of the model key "model-2" to 1 to 64
of a-z, 0-9 and underscore, starting with a letter, such as five_hour: window 1 is
"Five_Hour"`.

The server sends each group's keys in the order that breaks ties: the keys out of
cooldown at the claim, then the keys in cooldown, each with `cooldown_until`; in each
part the provider's default key in Qory Apiary first, then the others by when they
were added. The run starts on the key in `default_model_provider_credential_name`, which
can be another key than the provider's default key in Qory Apiary. When the active
key goes into cooldown, the gateway makes active a key out of cooldown: a key with no
known reset first, ties broken by the order the server sent; then the key with the
closest reset; among equals, the first by that order (step 2 below). When the run's API
credentials, across every group, would pass 6, the keys out of cooldown come first, then
the keys in cooldown by the earliest `cooldown_until`. The gateway starts a key with
`cooldown_until` in cooldown until that time, or until a later state of the key allows
it: a `2xx` response of the provider to the key, or an entry of the key in a model keys
report's answer that is not `rejected` and whose `observed_at` is after the run's start.
The default model provider credential is never in cooldown: a default model provider
credential whose `cooldown_until` is after the gateway's clock is
`run_configuration_invalid`, `Set default_model_provider_credential_name to a model key
out of cooldown.` with `The default model provider credential "model" is in cooldown
until <time>` on a second line.

The keys of a group share one placeholder, the placeholder of the group's first key in
`credentials`, such as `qory-model-sets-the-credential-outside-the-enclosure` for a
group whose first key is `model`. Two groups never share one, since each key is in one
group and names are unique in a run. While a session runs on a key of a group, the proxy
sets that group's active key on each request to the endpoint's host that contains the
group's placeholder, and sets no key of another group. The session gives the runtime the
group's placeholder in the variable of the session's key, with the key's endpoint (The
variable of a model key, below). A join request whose `model_provider_credential_name`
is a key of a group gets the group's active key; when no session used the group yet, and
it is not the default model provider credential's group, the join gets that key, or,
when that key is in cooldown or out, the key step 2 below makes active; with no key of
the group usable, the join gets that key. A join request with no
`model_provider_credential_name` gets the default model provider credential, or the
active key of the default model provider credential's group (§The gateway's link,
Joining a session). Keys outside every group keep the rules of The default model
provider credential, above.

A limit refusal is a `429` from the model provider, the endpoint's host. The gateway's
`429` of its run limits (§The policy, Run limits), a `5xx` and an `overloaded` error are
not limit refusals. The proxy keeps a copy of each request body to the endpoint's host,
up to 8 MiB, until the answer's status arrives, and then drops the copy. It sends a
larger body without a copy. A body that the proxy is still sending when the status
arrives goes whole and unchanged, and its bytes leave memory once it is sent or closed. On a limit refusal of the active key, the proxy passes
nothing of the refusal to the session, and:

1. Puts the key in cooldown. The cooldown ends at the reset in the refusal: the latest
   `-reset` of the windows whose status in the refusal's `anthropic-ratelimit-unified-*`
   headers is `rejected`; for a ChatGPT subscription, the latest reset of the
   `x-codex-*` windows at 100 percent or more; for an API key, the latest reset of the
   header families whose `remaining` is 0, or `retry-after` seconds after the refusal.
   After a refusal with no reset, the cooldown ends at the key's `schedule_resets_at`,
   or at that time plus 7 days once it has passed; for a key without
   `schedule_resets_at`, it ends `pause_for_s` seconds after the refusal, or, for a key
   without `pause_for_s`, 60 seconds after it for an API key and 3600 seconds for a
   subscription. The gateway takes a reset, or a `retry-after`, of at most 31 days
   after the answer arrived: a later one counts as 31 days after the answer.
2. Makes another key of the group that is not in cooldown the active key: the first
   key, by the order, with no known reset or a reset that has passed; else the key with
   the closest reset, keys whose resets fall in the same minute by the order. A key's
   known reset is the earliest time after the gateway's clock among: the `resets_at` of
   its windows (§The server, The model keys); while no window has one, the key's
   `resets_at` in the run configuration; and the key's `schedule_resets_at`, or that
   time plus 7 days once it has passed.
3. Sends the request again with that key, from the copy, and passes the new answer to the
   session in place of the refusal. When that answer is a limit refusal too, the proxy
   starts again at step 1.

The proxy passes the limit refusal to the session when no key of the session's group is
left out of cooldown, when the refused body was over 8 MiB, since there is no copy to send
again, or when no `apply` item of the next key covers the request's path (an `apply` of
the start's answer can narrow a key's paths, §Credentials, From the server). The key
still goes into cooldown. From then until the session's join ends, the proxy sends no
request with the placeholder to the provider and returns a `429` to each, with no
`Retry-After`. The gateway's answer to the session's next batch then has `stop`,
`model_key_limit`: the session stops, and the run pauses at that session (§The
gateway's link, A stop in a batch's answer). A key of another group never takes the
place of the session's group.

A group of the format `openai-responses` keeps one key for each session: Codex sends its
reasoning encrypted for one account, so a request with another key could fail. The proxy
keeps no copy of such a request's body and sends no such request again. The provider's
first limit refusal puts the key in cooldown, as in step 1, and the proxy passes the
refusal to the session; the proxy's `429` and the `stop` then follow, as for any refusal
it passes. The key stays the active key until the next join the gateway accepts, which
makes another key active as in step 2. A join that is refused, or sent again for its
answer, makes no other key active. A gateway that starts again while a session is open
sets that session's key, in cooldown or not. A key that goes into cooldown during a
session with no refusal, from the answer to a model keys report or at its Use up to
percentage, stops the group the same way: the proxy sets no other key, and returns its
`429`. So no request of the session goes with another key. Codex 0.167.2 ends its turn
on a refusal of a usage limit or a quota, and retries another `429` only after a
`Retry-After`, so the proxy's `429` ends its retries.

A provider may also end a streaming `200` with a limit event. The proxy reads the stream
of one request alone: a `POST` with the group's placeholder to the stream path of the
model API under the endpoint, with any query. For `anthropic-messages` the path is the
endpoint's path and `/v1/messages`, such as `/anthropic/v1/messages` for
`https://api.deepseek.com/anthropic`, and the limit event is an event whose `event`
field is `error` and whose `data` is an error of the type `rate_limit_error`,
`{"type":"error","error":{"type":"rate_limit_error"}}`. For `openai-responses` the path
is the endpoint's path and `/responses`, such as `/backend-api/codex/responses`, and the
limit event is one whose `event` field is `response.failed` or absent, and whose `data`
has the type `response.failed` and an error code that Codex reads as a limit:
`rate_limit_exceeded` or `slow_down`, or one of the quota codes below, which are
`spend_limit`, such as
`{"type":"response.failed","response":{"error":{"code":"rate_limit_exceeded"}}}`. The
same words in any other event, such as a text delta, and in an answer to any other
request do not count. The proxy reads an event whose lines and `data` are each at most
4096 bytes for `anthropic-messages`, and at most 1 MiB (1,048,576 bytes) for
`openai-responses`: a `response.failed` event can repeat the request's instructions and
tools, and its `data` line can come before its `event` field. A longer event is passed
on unread. The proxy then puts the key in cooldown and passes the stream on as it came.
For `anthropic-messages` the next key becomes the active key, as in step 2, and the run
does not pause: Claude Code 2.1.316 sends the same request again without streaming about
20 ms later, and that request gets the next key. For `openai-responses` the key stays
active and the gateway stops the group as after a refusal it passed: Codex retries a
stream's rate limit, and each retry gets the proxy's `429`. A runtime that does not send
the request again ends its session as it ends one after any failed request.

A group's active key stays active across the run's sessions and joins. A key in
cooldown in the answer to a model keys report is not set either (§The server, The model
keys). When every key of the session's group is in cooldown, the proxy sets no key:
until the session's join ends, it sends no request with the group's placeholder to the
provider and returns a `429` to each, and the gateway's answer to the session's next
batch has `stop`, `model_key_limit`, as after a limit refusal it passed: the session
stops, and the run pauses at that session.

**Paths and an account header of a model key.** An API credential may have `paths`,
1 to 32 paths of the endpoint's host in a host credential's grammar
(`run-configuration.schema.json`, `credential_paths`), such as
`["/backend-api/codex/*"]`. Its `auth` may have `account_header` and
`account_claim`, both or neither, and only with `oauth` (`auth.schema.json`); a runtime
descriptor's `auth` has neither:
`account_header` is the header the proxy sets beside the token, and `account_claim` is
a JSON pointer (RFC 6901, with `~1` for `/` and `~0` for `~` inside a member name) to a
string in the token's JWT payload. A ChatGPT subscription is such a key:

```json
{"name": "subscription", "group": "con_8k2mxq0rt5vw7yzb", "format": "openai-responses",
 "endpoint": "https://chatgpt.example/backend-api/codex",
 "auth": {"scheme": "bearer", "oauth": true, "account_header": "chatgpt-account-id",
          "account_claim": "/https:~1~1api.openai.com~1auth/chatgpt_account_id"},
 "paths": ["/backend-api/codex/*"]}
```

The proxy sets a key with `paths` on a request whose path one of them matches, as it
sets a host credential with `paths` (§The policy, Matching a path). A request to
another path of the host gets no key: it is denied with `403` under `enforce`, unless
the run policy's `egress.paths` for the host match it, and then it goes with no key
and no account header. Such a key may share its host with a host credential whose
paths overlap none of the key's, such as `["/backend-api/files/*"]` beside the
subscription above; a key without `paths` is still alone on its host beside a host
credential. A path with a part the proxy denies in a request's path, a `.` or `..`
segment, an empty segment, a backslash, or an encoded slash, backslash, dot or percent
sign, such as `/a/../b`, is `run_configuration_invalid`: the proxy denies every
request path with one (`wall:ambiguous-path`), so the path would match none. A segment
counts by its part before its first `;` or `%3B` (§The policy, Matching a path), so
`/a/..;/b` and `/a/;x/b` are refused, and `/a/b;jsessionid=1/c` is taken. The same
rule applies to each path of a host credential's `apply` items. In a path that ends in `*`,
the text after the last slash is the start of a segment, so `/a/.*` is taken, and
`/a/..;*` is refused.

With `account_header`, the proxy sets the header, on each request it sets the key on,
to the string `account_claim` points at in the key's value: the payload of a JWT, the
second of its three parts separated by dots, base64url. The proxy checks no signature;
the model provider checks the token. The gateway decodes at most 8 KiB of payload,
which bounds what it decodes of a value each time it loads one. The header the session
sends under that name, in any letter case and with `_` for `-`, is taken off every
request to the key's host, so the session's value never reaches the provider. A
request to a host that gets a credential goes with no trailer (§Credentials, The
answer), so no trailer carries the header either.

The gateway reads the claim of each key's value when the run opens. It reads the
syntax of the whole payload, and decodes only the objects and lists on the pointer's
way, each object with each member name once. A key whose value is no JWT, whose payload
is over 8 KiB, is no base64url or no JSON object, has an object with a member name
twice on the way, or has no string at `account_claim` that a header value can hold,
leaves the key group for the run. The proxy never sets it, and the run's record has
one line that starts with the fix and contains why, never the value or the claim, such
as:

```text
Store in Qory Apiary a value of the model key "subscription" with a string at its account_claim; the run does not set the key: the value's JWT payload has no string at account_claim "/https:~1~1api.openai.com~1auth/chatgpt_account_id"
```

When no key is left in a key group of the run, the default model provider credential's
group or another, the run is refused at its start, `run_configuration_invalid`. A
renewed value without the claim is a renewal refused for its form: the run keeps the
value it had, and the gateway reports the renewal that failed.

**Keys out after a 401.** A model provider may return `401` for a key that a person
revoked or whose subscription ended. The contract has three parts for such a key:

- The secrets request's `unauthorized` (`secrets-request.schema.json`): 1 to 6 names,
  each in `credentials`, of the model keys whose renewal follows a provider's `401`, so
  the server can distinguish such a renewal from one before `expires_at`.
- The model keys report's `unauthorized` (`model-keys-report.schema.json`): 1 to 6
  entries `{credential, at}`, each key the gateway no longer sets after a `401` that no
  renewal brought back, and `at`, when the `401` arrived (§The server, The model keys).
- Two reasons of a stop in a batch's answer, `dev.qory.session.exited` and
  `dev.qory.run.exited`: `model_key_switch`, `paused`, when the provider returned `401`
  for a key of the session's group and a key of the group is usable or has its renewal
  pending, for every format; and `model_key_unauthorized`, `failed`, with no
  continuation, when every key of the session's group is out and a `401` took at least
  one out (§The gateway's link, A stop in a batch's answer).

The gateway acts on a `401` to a request with a model key to the model API's path under
the key's endpoint: the endpoint's path and `/v1/messages` for `anthropic-messages`, and
the endpoint's path and `/responses` for `openai-responses`. A `401` on another path of
the host, such as an account check, reaches the session as it came, and the gateway
requests the key's value again as for any credential (§Credentials, From the server).
After a `401` on the model API's path:

1. The proxy sets the key no more, and the gateway writes one line to its log, with the
   key's name and no value. A key whose value has `expires_at` is renewed at once, in a
   secrets request that names it alone, with its name in `unauthorized`: a `200` with a
   value puts the key back in the group; the server's signed `409` takes it out for the
   run, and so do a first value the run cannot set, for a key with no value yet, and
   `expires_at` with no renewal; any other failure, such as a `503` or a renewed value
   the run cannot set, keeps it out of use, and the gateway tries again after 30
   seconds. A key without `expires_at`
   leaves the group for the run at once.
2. For `anthropic-messages`, the proxy sends the request again with the next usable key,
   as after a limit refusal (Several model keys, above). For `openai-responses`, and
   when no key is usable, the proxy passes the `401` to the session, and from then until
   the session's join ends returns its `429` to each request with the placeholder.
3. The gateway's answer to the session's next batch has `stop` with the reason the
   gateway sets in its first such answer, for every format, by the first of these that
   applies: `model_key_unauthorized` when every key of the group is out and a `401` took
   at least one out; `model_key_switch` when the proxy passed a `401` and a key of the
   group is usable; `model_key_limit` when a key of the group that is not out is in
   cooldown, also when a `401` took another key out of use; `model_key_switch` when no
   key is usable and a key's renewal is pending, also for a session that joins while the
   renewal is pending and gets the gateway's `429` for its first request; otherwise
   `model_key_limit`. A session whose `429` was the gateway's for a pending renewal,
   with no key in cooldown, has `model_key_switch` also when the renewal returns a value
   before the answer. Qory Apiary continues a run that ended with `model_key_switch` on a
   usable key, or once the renewal returns a value; `stop` has no member for a key. The
   session writes `dev.qory.session.exited` `paused` with `model_key_switch`, or
   `failed` with `model_key_unauthorized`, and the close and the gateway accept each
   only with its state, after a last session that ended with it (§The events, How a run
   ends).
4. Each model keys report lists the keys out of use after a `401` in `unauthorized`,
   until a renewal brings a key back (§The server, The model keys).

A separate gateway keeps the stop's reason and the keys out after a `401` in the run's
record, so a gateway that starts again (§The gateway's link, A restart) puts the same
stop in its answers. Its first secrets request leaves those keys out, and it renews each
key whose renewal was pending in a request that names it alone. When no credential of
the run is left to request, it sends no secrets request.

**The variable of a model key.** The session gives the default model provider credential
to the runtime. The run answer's `credential_hosts` has each model key's `format`,
`endpoint` and `auth` (§The gateway's link). Of the runtime's descriptor's `model.keys`
(§The descriptor), the session takes the key whose `format` is the default model
provider credential's and whose `auth` has the default model provider credential's
scheme, header name, case ignored, and `oauth`. The session then sets two variables:

- the key's variable, to the default model provider credential's placeholder, which for
  a key of a key group is the placeholder of the group's first key in the run answer's
  `credential_hosts`, by the entries' `group`; the variable joins the default model
  provider credential's `placeholders` and the run's;
- the runtime's model endpoint variable, `ANTHROPIC_BASE_URL` for Claude Code, to the
  default model provider credential's `endpoint`. Every other value of the endpoint
  variable loses to it, and the endpoint rule does not apply (§Variables, The model
  endpoint).

The runtime's other variables of `model.keys` get no value in the runtime's process
environment: a value of each, from the server, the run, the machine, the harness's
defaults, the harness's computed values or the environment the run inherits, is left out
and recorded as `fixed`. A value the runtime's preparation sets is left out too, and is
not recorded as `fixed`. Behind a wall the name is unset inside, so an image's value
does not reach the runtime either. The runtime would send such a value to the default
model provider credential's endpoint. For Claude Code with a default model provider
credential in `ANTHROPIC_API_KEY`, no value of `ANTHROPIC_AUTH_TOKEN` or
`CLAUDE_CODE_OAUTH_TOKEN` reaches its process environment, with one exception
(§Variables, The model endpoint): when the run has an authority, a variable that points
at the CA bundle is set to the bundle's path, even one of `model.keys`. Claude Code also
applies the `env` object of a settings file: the session drops every variable of
`model.keys` and the endpoint variable from the `env` of the `--settings` file. It also
drops the file's top-level `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`,
`gcpAuthRefresh` and `modelOverrides`: Claude Code ranks `apiKeyHelper` above
`CLAUDE_CODE_OAUTH_TOKEN`, and the others set cloud credentials or a provider's model
ids. The session does not read Claude Code's other settings files, so a value set in one
of them can reach Claude Code (§Variables, The model endpoint).

For Claude Code:

| The default model provider credential's `auth` | Claude Code's variable |
|---|---|
| `{"scheme": "header", "header": "x-api-key"}` | `ANTHROPIC_API_KEY` |
| `{"scheme": "bearer"}` | `ANTHROPIC_AUTH_TOKEN` |
| `{"scheme": "bearer", "oauth": true}` | `CLAUDE_CODE_OAUTH_TOKEN` |

So an API key that a provider takes as a bearer goes into `ANTHROPIC_AUTH_TOKEN`. The
other model keys get no variable and no placeholder. Each of these is
`run_configuration_invalid` with the default model provider credential's name: a runtime
whose descriptor has no `model` section; a `format` for which the descriptor lists no
key, `give the model key "model" a provider whose API the runtime claude reads keys for:
the descriptor of the runtime lists keys for anthropic-messages, and the key's API is
openai-chat`; and an `auth` that no key of that format has, `set the auth of the model
key "model" to one the runtime claude reads: it reads anthropic-messages keys as the
header x-api-key, a bearer or a bearer with oauth, and the key's auth is the basic
scheme`. The chosen variable is a placeholder like any other: a value a session passes
for it fails the session's join, `placeholder_conflict`, and Claude Code's approval of
the stand-in covers it (§The runtime). The session takes the variable from the runtime's
descriptor, which the gateway does not read.

A session with no runtime, `session.SessionSpec.Runtime` nil, has no default model
provider credential. The session sets no model key's variable and no endpoint variable,
adds no placeholder for a model key, and does not check
`default_model_provider_credential_name` or the number of model keys: every model key
stays as the run answer has it, with no placeholder. Its join request has `model_key`
false, so the proxy sets no model key for the session's program from the join's `200`
until the session's `dev.qory.session.exited` (§The gateway's link, Joining a session).

A placeholder goes only into a variable for a credential. A placeholder of a host
credential from the server is `run_configuration_invalid`, with the credential's name,
when the runtime's descriptor lists it in `denies`, in its model `overrides` or in
`reserves`, when it is the model `endpoint`'s variable, or when the runtime reads a
model key from it, a variable of `model.keys`: only the default model provider
credential sets a model key's variable. A host credential of the machine's with a model
key's variable among its `placeholders` is `run_configuration_invalid` with the
credential's name: `remove ANTHROPIC_API_KEY from the placeholders of the credential
"model" in forager.yaml: the runtime claude reads a model key from it, and only a model
key sets it; a model key has format, endpoint and auth`. The session checks the run
answer's `placeholders` too, the machine's credentials and tools included: one that the
descriptor denies, lists in its overrides or reads its endpoint from, one the runtime
reads a model key from, and one the runtime declares or reserves that no credential has
among its `placeholders`, is `run_configuration_invalid` with the placeholder's name. A
host credential gets the variables its `placeholders` list, such as a tool's
`GITHUB_TOKEN`.

The credentials and `default_model_provider_credential_name` are fixed when the run
starts. Each of these three reloads fails with its fix on the first line, and the policy
in force stays; the gateway reports it with `the reload failed: ` at the start of the
second line. A reload whose `credentials` differ fails with `Start a new run to use
other credentials.`, and `run configuration <url>: a run's credentials from Qory
Apiary are fixed when it starts, and this run configuration has other credentials than
the run started with; the policy in force stays` on a second line. A reload that sets,
changes or removes `default_model_provider_credential_name` fails too, even when the
value is the key the run uses: `Start a new run to change
default_model_provider_credential_name.`, with `run configuration <url>: the run started
with default_model_provider_credential_name unset, and this run configuration sets it to
"first"; the policy in force stays` on a second line, or `run configuration <url>: the
run started with default_model_provider_credential_name "first", and this run
configuration leaves it unset; the policy in force stays` when the reload removes the
field. So does a reload whose default model provider credential differs from the run's,
without `default_model_provider_credential_name`: `Start a new run to change the default
model provider credential.`, with `run configuration <url>: the run started with the
model key "first"; this run configuration has one model key, "second", and no
default_model_provider_credential_name; the policy in force stays` on a second line. For
a reload with no model key the second line is `run configuration <url>: the run started
with the model key "first"; this run configuration has no model key; the policy in force
stays`, and for a run that started with no model key it is `run configuration <url>: the
run started with no model key; this run configuration has one model key, "first", and no
default_model_provider_credential_name; the policy in force stays`. The active key
changes during the run, and a reload is compared with the default model provider
credential, never with the active key. A private host gets a value only through an exact
entry, as a credential of the machine's does, and the proxy verifies the host's
certificate against the gateway machine's trust store. A host on the gateway machine
gets a value only when the node's policy names it, as for every name on the machine. On
a host that gets a credential, from the server or the machine, a `TRACE` or `TRACK`
through `CONNECT` is denied with the rule `wall:echo-method` (§Credentials, The answer).
The values stay bytes until the proxy sets the header, and are overwritten when the run
ends.

**Stack hosts from the server.** A run configuration may have `stack_hosts`, the
hosts the run's stack proxy allows beside `gateway.stack_hosts` (§The gateway's link,
The stack fetch), such as the hosts qory fetches a harness definition from:

```json
"stack_hosts": ["git.example", "api.git.example"]
```

`stack_hosts` has 1 to 32 entries, none twice, each in the grammar of the policy's
`egress.allow`, `policy.schema.json#/$defs/host_entry`: a lower-case host name, an
IPv4 address, or a `*.` suffix. The stack proxy sets only the run's harness
credentials (Harness credentials, below). The node's policy decides each host, and the node only takes away: a host an
entry matches passes when the node's policy allows it, `policy.Egress.Allows` under
its mode, and has no path rule for it, in `egress.paths` or a side put beside it. The
stack proxy does not check the node's path rules, so a host with path rules is refused
rather than reached past them. Behind a wall or a separate
gateway the run configuration's entries open no address of the gateway's machine and
no private network address: the stack proxy reaches those only for a host that
`gateway.stack_hosts` and the node's policy both list by name. On an unwalled run on
one machine the stack proxy is not guarded, as for `gateway.stack_hosts`. `dev.qory.run.policy_applied` at the open lists `stack_hosts` as
the document has them. They are fixed when the run starts: a reload whose
`stack_hosts` differ, in any order, fails with `start another run to use other stack
hosts: a run's stack_hosts are fixed when it starts`, and the policy in force stays.

**Harness credentials.** A host credential may have `purpose`: `harness` for qory's
fetch of the run's harness definition through the stack proxy, before the first session
joins, `push` for qory's push of the work item's branch through the push proxy (Push
credentials, below), or `work`, the same as no `purpose`, for the run's work. An
API credential has no `purpose`.

```json
{"name": "harness-1", "purpose": "harness",
 "apply": [{"hosts": ["git.example"], "scheme": "basic", "username": "x-access-token",
            "paths": ["/example-org/harness.git/*"]}]}
```

The stack proxy sets a harness credential on its hosts and paths, and the run's proxy
never does: the run answer's `credential_hosts` and `placeholders` have no entry for one,
and no session, host proxy or setup step gets its value. A run with a harness credential
has a certificate authority, and on a harness credential's host the stack proxy ends the
fetch's TLS with it, as the run's proxy does on a terminated host: it sets the value on
the credential's paths, passes the host's other paths with no value, and writes one
`dev.qory.run.egress` per request. The gateway fetches and renews the value as any
other credential's from the server. At the run's first join request it overwrites the
value with zeros and stops its renewals. Each of these is `run_configuration_invalid`,
with the credential's name in `names`: a harness credential with `placeholders`,
`Remove placeholders from the harness credential "harness-1": no session gets it`; a
host of one that the stack proxy does not allow, `Add git.example to a stack_hosts
list: the harness credential "harness-1" is for it`, or, for a host of the run
configuration's `stack_hosts`, `Allow git.example in the node's policy: the harness
credential "harness-1" is for it` and `List git.example in gateway.stack_hosts: the
node's path rules cover this host of "harness-1"`; and two harness credentials that
claim one host, `Claim git.example in only one harness credential, "harness-1" or
"harness-2": one has no paths` when one has no paths, and `Give the harness
credentials "harness-1" and "harness-2" paths that do not overlap on git.example` when
their paths overlap. Two apply items of one harness credential on one host get `Claim
git.example in only one apply item of the harness credential "harness-1": one has no
paths` and `Give the apply items of the harness credential "harness-1" paths that do not
overlap on git.example`. A work credential on a harness credential's host
is no conflict, since no proxy sets both. The open's `dev.qory.run.policy_applied`
lists each harness credential in `credentials`, with `purpose: harness`; a join's lists
none (The run answer, `applied`).

A run configuration's `harness_hidden`, `true`, is for a harness the run's workspace may
not see, such as one of another organisation. The open's `dev.qory.run.policy_applied`
then lists each harness credential by `name` and `purpose` alone, and the stack proxy's
`dev.qory.run.egress` records have no `path` and no `path_rule`. It is fixed when the
run starts: a reload's `harness_hidden` is ignored.

**Build-only credentials.** A host credential with `build_only: true` is for a run that
builds its image before the agent's session, such as one that pushes the image it
builds to a registry. The run uses it for its build join alone (§The gateway's link,
The build join), and the switch of the run's image leaves it out for the rest of the
run.

```json
{"name": "registry_build", "build_only": true,
 "apply": [{"hosts": ["registry.example"], "scheme": "basic", "username": "build",
            "paths": ["/token"]}]}
```

- A run has at most one build-only credential. It is a work credential: `purpose`
  `work` or none, no `placeholders` and no `steps`. Anything else is
  `run_configuration_invalid`.
- On each of its hosts it may claim a path that one other credential claims too, such
  as the read credential of the same registry. The proxy sets the build-only
  credential there only while the build join runs: from the gateway's `200` to the
  build join until the gateway receives its step's `dev.qory.run.step_exited`, and
  never for a build join whose step exited before its `200`. Before and after that, the
  other one. The session refuses a build join while the run's setup
  container runs, and a setup during the build join, so no setup container gets the
  build-only credential. At the build join's start and end the proxy
  closes every terminated tunnel to its hosts. When a host the build-only credential
  alone claims makes the hosts the proxy terminates change there, the gateway gives
  new members, as a reload does: the reload answer's `applied` lists the hosts it
  terminates now in `terminated`, and the `dev.qory.run.egress` from then on follows
  the session's `dev.qory.run.policy_applied` of them. A second credential on that host and
  path is refused as any overlap is, and the error names the host.
- A run that holds a build-only credential is in its build phase until it switches its
  image. At the switch the gateway drops the credential's value, stops its renewal, and
  closes every terminated tunnel of the run's proxy to the credential's hosts. Every
  `dev.qory.run.policy_applied` after the switch leaves it out, and so does a reopened
  run after the switch, or one whose record has a numbered join.
- A push token the registry issued before the switch stays valid for the push token
  lifetime Qory Apiary sets for the registry. Only the build container could
  have kept one.

**Push credentials.** A host credential with `purpose: push` is for qory's push of the
work item's branch. Qory Apiary lists only the repository's git paths, such as
`/example-org/app.git/*`, in a push credential's items: the forge's adapter opens the
pull request. Forager does not check which paths the items list; the push proxy sets
the push value on every path an item covers. Forager has no access level: Qory Apiary
sends a push credential only for a `write` run, beside a read work credential, and a
run with no push credential opens no push proxy.

```json
{"name": "push-1", "purpose": "push",
 "apply": [{"hosts": ["git.example"], "scheme": "basic", "username": "x-access-token",
            "paths": ["/example-org/app.git/*"],
            "push_refs": ["refs/heads/qory/wi_01", "refs/heads/feature/login"]}]}
```

The run's push proxy sets a push credential on its hosts and paths, with the branch
guard of each item's `push_refs`, and the run's proxy never does: the run answer's
`credential_hosts` and `placeholders` have no entry for one, and no session, setup step,
After, image step or host proxy gets its value. A push from any of them through the
run's proxy gets the branch guard's `403`, `wall:push-ref`, when no work credential
there has `push_refs`. The push proxy allows the push credentials' hosts alone, in
`enforce` mode, and returns a `403` for every other host and for every path of those
hosts that no item covers. On a path an item covers, a request gets the push value when
the item has no `methods` or lists the request's method; a request with another method
goes out with no value. A git push among them gets the branch guard's `403`, as on a
path that no item covers. A request with an `X-HTTP-Method-Override`, `X-HTTP-Method`
or `X-Method-Override` header gets no value from an item with `methods`. So under the
item `/example-org/app.git/*` a `GET` of
`/example-org/app.git/info/refs` and a `POST` of `/example-org/app.git/git-receive-pack`
pass, while `/example-org/other.git/info/refs` gets a `403`. The branch guard limits
each git push to the item's `push_refs`. The paths of the push items pin the repository:
an item with no paths covers every path on its hosts. Its decisions are
`dev.qory.run.egress` records with `channel: push`. It opens with the run and stays open
until the run closes, through every join, since qory pushes after each session. A run
with a push credential has a certificate authority, and the push proxy ends TLS with it
on every host. The gateway fetches and renews the value as any other credential's from
the server.

Each of these is `run_configuration_invalid`, with the credential's name in `names`.
At the start: a push credential with `placeholders`, `Remove placeholders from push
credentials: no session gets a push credential.`, with the credential's name on a
second line; two items of push credentials on one host when one has no paths, `Give
paths to every apply item of a push credential on a host that another push item is
for.`; and two whose paths overlap on one host, `Change the paths of push credential
items on one host so that they do not overlap.` At the start, and at every reload, where
the reload fails and the policy in force stays: a host of one that the policy in force
does not allow under `enforce`, `Add each push credential's host to the run's egress
allow list.`; one a deny entry covers, `Remove each push credential's host from the
egress deny lists.`; and one a path rule of the node's covers, `Remove the node's path
rules for each push credential's host: the push proxy checks none.` The texts of hosts
and of items have a second line with the credentials' names and the host. A work credential on a push credential's host and paths is
no conflict, since no proxy sets both. Every `dev.qory.run.policy_applied`, the open's
and each join's, lists each item of a push credential in `credentials`, with `purpose:
push`.

On the local link the run answer's `push_proxy_secret` opens the push proxy, after
`QORY-RELAY` on the proxy's address; behind a separate gateway, `QORY-PUSH` and the run
key open it on the one address. A run with no push credential has no push proxy: its
answer has no `push_proxy_secret`, and the gateway closes a `QORY-PUSH` connection for
it unanswered. The push proxy's secret and the run key stay in qory's process: no wall,
relay or container gets them.

**Steps and package sources.** A host credential may have `steps: "read"`, so a step
can download from a private package source, such as an npm, PyPI, Maven or NuGet
registry. Without it no step gets the credential, and the source answers `401`. Every
`apply` item of such a credential needs `paths`; the schema refuses one without them.

```json
{"name": "pypi-source", "steps": "read",
 "apply": [{"hosts": ["pypi.example.com"], "scheme": "basic", "username": "reader",
            "paths": ["/simple/*", "/packages/*"]}]}
```

On a connection with the unprivileged mark (§The gateway's link, The unprivileged mark),
from a step container or a setup container started with `Unprivileged`, the run's proxy
sets the credential only on a `GET` or `HEAD`, written exactly so, whose path the
credential's paths match, with no `X-HTTP-Method-Override`, `X-HTTP-Method` or
`X-Method-Override` header, empty or not, in any case or with an underscore. The proxy
replaces an `Authorization` the step sent, so the step needs no login, and the step gets
no value, variable or placeholder. A `GET` to a path outside the paths passes as the
run's policy allows it, with no credential. Every request of the mark to the
credential's hosts with another method, or with one of those override headers, on any
path, gets a `403` from the proxy and never reaches the host, so a header the step set
itself, such as a token in `Authorization`, never reaches the host on a write; the rule
is `wall:steps-read`, and the first line is `qory: run this from the session: steps send
only GET or HEAD here, with no method-override header.` A `TRACE` or `TRACK` gets the
`405` of every credential's host instead, with the rule `wall:echo-method`
(§Credentials, The answer). Sessions, host work and the setup without `Unprivileged` get
the credential as without `steps`.

A step's `GET` or `HEAD` with a query parameter named `scope`, in any case and with any
suffix, such as `scope[]`, gets the credential only when each scope is
`repository:<name>:pull`. Scopes may be separated by spaces. A registry's token
request has this form, so a step can get a pull token and nothing more. For a
registry, give the credential `basic` auth on its token host, with `paths` that cover
only the token path, such as `/token`: on `/v2/*` it would replace the step's bearer
token. A step's request with another scope, such as `repository:app:push`,
`repository:app:*` or `registry:catalog:*`, an empty one, or with `offline_token`,
passes with no credential, and the registry answers `401`. Give steps a pull-only
credential.

The token's scope is the limit: a step can do everything the token allows with a `GET`
on the credential's hosts and paths. Store a token that can only read packages, and
leave the host's login endpoint out of the paths. Paths never match the query string.

Each of these is `run_configuration_invalid`, with the credential's name in `names`:
`steps` with a value other than `read`, on an API credential, or with an `apply` item
without `paths`, which the schema refuses; for a document not read from bytes, `Give
paths to every apply item of a credential with steps: a step gets it only on those
paths.`, for empty `paths` too; and `steps` on a harness or a push credential, `Remove
steps from push credentials: only a work credential reaches a step.`, and `Remove steps
from harness credentials: only a work credential reaches a step.` Each of these texts
has a second line with the credential's name. A credential of the machine's takes
`steps: read` too: one without `paths` is refused with `credential npm-source: add
paths`, and a model key with it with `credential model: remove steps`, each with the
reason on a second line. `dev.qory.run.policy_applied` lists each use of such a
credential with `steps: "read"`, and a step's request that got it is a
`dev.qory.run.egress` with `credential` set to its name.

**Session secrets.** A run configuration may have `session_secrets`, the names of
values the agent's process reads from its environment, such as a signing key a test
needs; the server stores the values. The proxy cannot set such a value on a request,
so the container gets it:

```json
"session_secrets": ["SIGNING_KEY", "DATABASE_PASSWORD"]
```

`session_secrets` has 1 to 128 names, none twice, each a variable's name, `^[A-Za-z_][A-Za-z0-9_]{0,127}$`.
Variables and session secrets together have 128 names at most. Only a walled run takes
them: a run without a wall is `wall_required` with `session_secrets` in `names`, before
any secrets request. The gateway asks for the values only when the run starts, in the
secrets request with the credentials, or alone when the run has no credential
(§Credentials, From the server); a renewal and a reopen's request list none. A value
has 1 to 16384 bytes of UTF-8, may have line breaks, and has no NUL. The run answer
carries the values in `session_secrets` (§The gateway's link); the reload answer never
does. The values are fixed when the run starts: a reload whose `session_secrets` differ
keeps the start's. The agent's and the setup container get each value under its name,
with no `AGENT_` rule, and the build session's container gets none (§Variables). The
run's masker replaces each value of 8 characters or more. Each of these is
`run_configuration_invalid`, its fix first and the reason on a second line: a name that
is also a variable, `List SIGNING_KEY once, as a variable or as a session secret.`; a
name that is a placeholder of a credential of the run configuration, or one of the
built-in deny list, forge tokens and model keys included, `Give the session secret
SIGNING_KEY another name.`; more than 128 names, `Remove variables or session secrets
until the run has 128 names at most.`; and a run answer of more than 1 MiB, `Remove
session secrets or variables until the run answer has 1048576 bytes at most.` A name
that is a placeholder of a machine's credential is `placeholder_conflict`, and a name a
machine's credential is read from is `variable_reserved`, with the same first line.

## Tools

A tool is a program of the machine's that serves hosts, for what a run reaches that
needs more than a secret in a header: a request signed with a key that stays outside the
enclosure, a protocol with a custom exchange, a service that exists only on the machine,
such as an MCP server. Forager implements no protocol and a tool implements one, so no
protocol, cloud or provider enters Forager. The machine defines tools; the run's policy
selects among them by name, with an argument, as it selects credentials, and defines
none. Tools need a wall.

| Definition | Meaning |
|---|---|
| name | what a policy selects it by, in a credential's grammar |
| command | the program and its arguments; `${argument}` in an argument is replaced by the policy's argument |
| argument | a regular expression the policy's argument must match whole; none means a policy passes none |
| serves | the hosts whose requests go to the tool, in `egress.allow`'s grammar; at least one |
| placeholders | variables the enclosure gets with the placeholder value, as a credential's (§Credentials) |

```yaml
# the run's policy
egress:
  mode: enforce
  allow: [files.tools.internal]
  paths:
    files.tools.internal: [/media/acme/shop/*]
tools:
  - {name: files, argument: acme/shop}
```

**Starting.** Before the runtime starts, the gateway starts every selected tool outside
the enclosure: the command, with `${argument}` replaced by the argument, one word of the
command line and never a shell's; Forager's environment, without the variables the
machine's credentials are read from and without the access key's,
`QORY_ACCESS_KEY_SECRET`, `QORY_ACCESS_KEY_ID` and `QORY_APIARY_PUBLIC_KEY`, with
`QORY_TOOL_LISTEN`, the path of a Unix
socket in a private directory of Forager's, mode `0700`, and `QORY_RUN_ID`. The tool
listens there within a minute; one that exits first, or does not listen in time, is no
run, and the last line it writes to standard error is the reason reported. Once it
listens, what it writes to standard error is reported as Forager's lines and its
standard output is discarded. A tool that exits while the run goes on is reported and
not started again: a request to it is a failed dial. When the run ends, once the proxy
is closed, the gateway sends SIGTERM to the tool's process group, SIGKILL after five
seconds, and removes the socket.

**Reaching one.** For the hosts a tool serves, the proxy ends the session's TLS as for a
credential's host, decides the host and the path by the policy as for any host, and
sends the tool over the socket every request it allows, as HTTP/1.1, streamed both ways:
the request as the session sent it, its query, headers, body and trailers, placeholders
included, with the `Host` the connection was decided on. Under `observe` that includes a
request whose path no rule covers, which is recorded as allowed with an empty
`path_rule`. A plain request to
such a host goes the same way. The proxy never dials a host a tool serves, so the host
need not exist: a tool with no real host serves a name the machine's owner chooses, such
as one under `.internal`, a domain reserved for private use, and the session reaches it
like any host. The proxy sets two headers, after removing every header and trailer whose
name starts `Qory-` from the request, in any case and with an underscore for the dash,
so the values a tool reads are the proxy's, and a session that lists them in
`Connection` cannot remove them:

| Header | Value |
|---|---|
| `Qory-Request-Id` | the proxy's id of the request, 32 lower-case hex digits: the `request_id` of its `dev.qory.run.egress` |
| `Qory-Path-Rule` | the path rule that matched the path; `none` when the host has path rules and none covers the path, which happens only under `observe` and which a tool that enforces its rules refuses; absent when the host has no path rules |

The argument is not repeated per request: a tool started for the run has it on its
command line.

**What the tool decides.** A path rule reads the path and nothing else (§The policy), so
what a request specifies in its query, its headers or its body is the tool's to check,
against its argument and the path rule it receives. A tool refines inside what the
gateway allows and never widens it: a request the rules refuse never reaches it. What a
tool forwards, and where, leaves from the machine directly, not through the proxy; the
record contains only the request that reached the tool. A tool that forwards a request
unchanged sends the placeholder with it; replacing or dropping it is the tool's.

**Refused before the run starts:** a name the machine does not define, a tool selected
twice, an argument the definition does not provide for, a host two tools serve, a host a
tool serves and a credential is for, under `enforce` a host the run's allow list does not
cover. A session that passes a value for a tool's placeholder does not start: its join
fails, `placeholder_conflict`, and the run stays open. The tools a run has are fixed
when it starts: a run configuration that selects other tools, or another argument, fails
the reload, and the policy in force stays.

**The record.** `dev.qory.run.policy_applied` lists the tools, `name`, `argument` and
`hosts`, and their hosts among `terminated`. `argument` is the policy's argument to the
tool, absent when the policy passes none, so the record shows what each tool is started
for, such as a repository. Every request to a tool's host is one
`dev.qory.run.egress`, a tool invocation: `method: HTTPS`, or `HTTP` for a plain
request, with `request_method`, `path` without its query, `path_rule`, `tool`, the
tool's name, `request_id`, and, once the tool answers, `status`. A request a path rule
refuses contains the tool it did not reach, with `decision: denied`; a connection the
policy refuses by its host, by the deny list, the guard or the allow list, contains
none. The gateway reads no body, so what an invocation does beyond its method and its
path is not read by the gateway, and the tool checks it; the runtime's hooks report the
MCP call an agent makes (`dev.qory.runtime.tool_started`), as the runtime reports it
from inside, which an image by reference can change (§Images).

## Variables

A run's variables reach the agent's process and, in a walled run, the setup container.
The session adds them to the launch's environment; the tools, the relay, the agent's
Docker daemon and the wall's `docker` command keep their environment.

**The agent's names.** In a walled run, the name of a variable of the server, the run or
the machine sets which containers get it. This is the one rule:

- A name that starts with `AGENT_`, in exact case, reaches the agent's container with
  that prefix removed once. `AGENT_AGENT_X` arrives as `AGENT_X`.
- The rest of the name must be a variable name: a letter or `_`, then letters, digits or
  `_`.
- The rest is then checked like any name: `AGENT_QORY_X` becomes `QORY_X`. From the
  server it is recorded as `denied`; from `--env` or `wall.env` it is
  `variable_reserved`. Either way, the record cites `AGENT_QORY_X`.

Every other name of those sources stays out of the agent's container, recorded as
`not_agent`, but the server's `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES`, which
reach it by these names. In the record, `with_prefix` shows whether the value would
reach the agent under `AGENT_` and the name (The record of the variables, below). The
setup container gets each name without the prefix under that name, and each `AGENT_X` as
`X`, not as `AGENT_X`; when both are set, the value of `X` wins there. A setup whose
commands run in the agent's container gets the agent's variables alone, and the session
reports the names to prefix. A server's name that starts with `AGENT_` and has no
variable name after it, such as `AGENT_` or `AGENT_9X`, reaches no container: it is
recorded as `not_agent`, and the session reports the name to change. From `--env` or
`wall.env` such a name stops the run, with the fix first: `Rename AGENT_9X: the agent's
container would get 9X, which is not a variable's name.` The fixed names, the harness's
defaults and the environment the run inherits are not split. An unwalled run takes each
name as it is. In Go, `AgentEnv` returns the agent's set and `SetupEnv` the setup
container's.

**The order.** Several sources may set one name. For each name the run takes the value
of the highest source that sets it:

| Source, highest first | What it is | In the launch spec, Go |
|---|---|---|
| `fixed` | Forager's names, `QORY_RUN_ID`, `QORY_SESSION`, `QORY_RUN_SOCKET`, `QORY_RUN_API`, `QORY_HOST_URL` and `QORY_HARNESS_HOME`; the proxy's (§Sequence step 5); the names the wall sets (§The wall); the runtime's preparation (§The runtime), a descriptor's `fixed` among them (§The descriptor); the placeholders (§Credentials, §Tools); the default model provider credential's endpoint in the runtime's model endpoint variable (§Credentials, The variable of a model key); and the values the harness computes itself | `SessionSpec.HarnessHome`, `SessionSpec.LaunchFixed` |
| `secret` | the server's: the run configuration's `session_secrets` (§Credentials, Session secrets), in a walled run, under their names, with no `AGENT_` rule; none for the build session | |
| `apiary` | the server's: the run configuration's `variables` | |
| `run` | the run's variables, `qory run --env` | `SessionSpec.Variables.Run` |
| `machine` | the machine's variables, the `wall.env` of `forager.yaml` | `SessionSpec.Variables.Machine` |
| `harness` | the harness's written defaults | `SessionSpec.LaunchDefaults` |
| `shell` | the environment the run inherits | `SessionSpec.Env` |

Behind a wall the server's, the run's and the machine's values come twice in this
order: first under their names as passed, then their values of `AGENT_` names by the
rest of the name, before the harness's defaults. So the server's `AGENT_X` wins over
`--env AGENT_X`, and in the setup container a value of `X` wins over any `AGENT_X`.

The server resolves its variables among its levels, a lock included, and sends the
resolved values alone, a name and a value each; Forager reads no level. So the server's
value of a name wins over the node's whenever the run applies it, and a node source
applies to the names the server leaves alone and to a name whose server value is left
out. Among the fixed names, Forager's, the proxy's, the wall's, the preparation's and
the placeholders win over the harness's computed values. Names are compared exactly
between sources; the deny list matches regardless of case. A value that loses is left
out, the record lists it with its source and the reason (§The record of the variables),
and the run starts.

**Refusals first.** Before it resolves anything, the session checks every value the node
passes: what the run inherits, the harness's computed values and defaults, and the run's
and the machine's variables. They keep the node's secrets and the stand-ins out of the
enclosure. A walled run that passes a `QORY_` variable, or a variable a value of the
machine's is read from, into the enclosure is no run, `variable_reserved`; `QORY_RUN_ID`
and `QORY_RUN_SOCKET` are exempt, and `QORY_SESSION` is refused like any other `QORY_`
name. So `--env QORY_X` or `wall.env: [QORY_X]` behind a wall stops the run, and so
does `--env AGENT_QORY_RUN_ID`: the two names are exempt only when passed as they are.
Behind a wall the checks read the name a container gets, and a refusal cites the name as
passed, such as `AGENT_QORY_RUN_ID` or `AGENT_GITHUB_TOKEN`. A session
that passes a value for a placeholder does not start, with or without a wall: its join
fails, `placeholder_conflict`, and the run stays open. Without a wall, a value of a
placeholder the run inherits is not passed: the placeholder wins over it. Without a
wall, the variables the machine's credentials are read from, the run answer's
`reserved`, are left out of what the run inherits. These are the only refusals before
the variables are resolved; after, a run without a model key is `model_key_missing` (A
model key, below). The server's values are never refused; its `QORY_` names are left out
by the deny list, apart from two (below). `QORY_HARNESS_HOME` is one of Forager's names
when the launch spec has a harness home, and the session sets it after the check. Behind
a wall, a value any node source passes for it is `variable_reserved`, as any `QORY_`
name is. Without a wall, the deny list leaves out a value of the server, the run, the
machine or the harness for it, and Forager's value wins over the one the run inherits:
the record lists that one as `shell`, lost as `fixed`, when another source set the name
too. `QORY_RUN_API` is one of Forager's names in every run (§The run API). Behind a
wall, a value any node source passes for it is `variable_reserved`. Without a wall, the
value the run inherits is left out, and a run without Qory Apiary has no such
variable. `QORY_SESSION` is one of Forager's names in every run (§Sequence step 5).
Behind a wall, a value any node source passes for it is `variable_reserved`. Without a
wall, the deny list leaves out a value of the server, the run, the machine or the
harness for it, and Forager's value wins over the one the run inherits: the record lists
that one as `shell`, lost as `fixed`, when another source set the name too.

**Denied names.** The deny list leaves out a value of the server, the run, the machine
or the harness's defaults whose name it matches: the built-in list
`denied-variables.json`, the session's runtime's `denies` (§The descriptor), and the
names the node's owner adds in the launch spec, `SessionSpec.Variables.Deny` in Go, such
as `[NAME, PREFIX_*]`. The built-in entries apply to the harness's computed values as
well, so a computed `DOCKER_HOST` or `NODE_EXTRA_CA_CERTS` is left out too; the
runtime's `denies` and the node's entries leave them in, since the harness computes such
values for the runtime. Behind a wall, the names in the runtime's model `overrides`
(§The descriptor) are entries of the deny list too, and they leave out the harness's
computed value of such a name as well; without a wall they leave nothing out. What the
run inherits is matched against no entry: it is the developer's environment. A denied
value is left out, recorded as `denied`, and the next source's value of the name
applies. Where the endpoint rule applies, the runtime's `denies` leave out no value of
the variable of the runtime's model `endpoint`: the endpoint rule applies to it, and in
a run with a default model provider credential the variable is a fixed name (The model
endpoint, below). Each built-in entry undermines the wall, the proxy, Forager or a
refusal of the runtime. An entry is a name or a pattern, `^[A-Za-z0-9_*]{1,128}$` with
at least one character other than `*`. It matches a whole name: `*` matches any run of
characters, the empty run included, anywhere in the entry. Matching ignores case,
because programs read `http_proxy` and `HTTP_PROXY` alike. `denied-variables.json`,
`{"version": 1, "names": [...], "patterns": [...], "forge_tokens": [...], "model_keys":
[...]}`, is the built-in list for every source the deny list covers, the harness's
computed values included.
`forge_tokens` and `model_keys` are names too, of the variables a code forge's token and
a runtime's model key are read from: the deny list covers them as it covers `names`, a
credential's `placeholders` may contain them, and `Setup` refuses one with the fix of
removing it, as the agent gets the credential from the gateway. When the deny list
leaves out a value of one, the run reports, with no value, `Define <NAME> as a
credential in the run configuration, not as a variable: the run leaves out the value
that the server passes, ...` for the server's value, and `Remove <NAME> from <SOURCES>:
the gateway gives the agent its forge token.` (or `model key`), then `Without a run key,
define the token under gateway.credentials in forager.yaml.` (or `the key`), for the
node's sources, joined with ` and `; a placeholder of the run has no line. For a node's
name passed with the prefix, such as `AGENT_GH_TOKEN`, the line is `Remove
AGENT_GH_TOKEN from <SOURCES>: without the AGENT_ prefix it is GH_TOKEN, and the gateway
gives the agent its forge token.`, then `Without a run key, define the token under
gateway.credentials in forager.yaml.` `model_keys` has every variable a runtime
descriptor's `model.keys` lists, and `CODEX_API_KEY`, which Codex reads a key from
beside `OPENAI_API_KEY` and which its descriptor denies. It contains every row of the
table but the rows that depend on the node and the run: the names the wall sets for the
run's bundle, and the runtime's `denies` and `overrides`, which `runtimes.json` lists.

| Name | Why |
|---|---|
| `QORY_*`, apart from the server's values of `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` | Forager's names |
| `*_PROXY`, `NO_PROXY` included, in any case | the session sets the proxy variables (§Sequence step 5), and any other routes around the proxy |
| `NODE_USE_ENV_PROXY` | the session sets it to `1` (§Sequence step 5); `*_PROXY` covers it already, and `names` lists it so that a reader of the file finds it |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO` | the wall points them at the run's bundle (§The wall), and another value would replace it |
| `SSL_CERT_DIR`, `GIT_SSL_CAPATH` | they point the same programs at another store beside the bundle the wall sets |
| every name the wall sets for the run's bundle | the node's names for the run's bundle |
| `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY` | they choose the daemon the agent's Docker client reaches under nested Docker (a Docker daemon inside the wall, separate from the machine's), and how |
| `DOCKER_CONFIG` | the wall sets it for a session with nested Docker |
| `PATH` | the enclosure resolves the launch's program through it, and which program runs is the node's choice (§Images) |
| `NODE_OPTIONS`, `BUN_OPTIONS`, `LD_PRELOAD`, `BASH_ENV` | they load code into node, into Bun, as in a runtime built with Bun such as Claude Code's native binary, into any dynamically linked program, or into bash before the launch's program starts |
| `HOME` | the image sets it to a writable place (§Images), and the agent and its tools read their configuration under it |
| `IS_SANDBOX`, `CLAUDE_CODE_BUBBLEWRAP` | either one lets Claude Code started as root run in its `bypassPermissions` mode, which asks before no tool call; whether a session may do that is the node's choice, not the run's. Claude Code's copy of the env of a harness's `--settings` file leaves them out too; the image's `ENV` is not changed |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, and every variable a runtime descriptor reads a model key from | a model key passed in is the agent's to read and send anywhere; the gateway holds it and the session sets the variable to its placeholder (§Credentials) |
| `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GITLAB_TOKEN`, `GL_TOKEN`, `BITBUCKET_TOKEN` | a forge token passed in is the agent's; a credential's placeholder takes the variable instead |
| the session's runtime's `denies` | they move the runtime's model credential or run its commands (§The descriptor) |
| behind a wall, the session's runtime's model `overrides` | they would override the model id or effort value a composer writes (§The descriptor) |

**The model endpoint.** In a run with a default model provider credential, the model key
the runtime starts with (§Credentials, The default model provider credential), the
session sets the variable of the runtime's model `endpoint` (§The descriptor),
`ANTHROPIC_BASE_URL` for Claude Code, to the default model provider credential's
`endpoint`, with or without a wall. The name is then one of the run's fixed names: a
value of the server, the run, the machine, the harness's defaults or the harness's
computed values is left out and recorded as `fixed`, the value the run inherits loses to
it as well, and the endpoint rule does not apply. The runtime's other variables of
`model.keys` (§Credentials, The variable of a model key) are left out the same way, the
value the run inherits and the one the runtime's preparation sets included, and the
session sets none of them in the runtime's process environment. One exception applies:
when the run has an authority, a variable that points at the CA bundle is set to the
bundle's path, even one of `model.keys`. Without a wall these are the names the caller
gives in `OpenSpec.CAEnv`, or `wall.DefaultCAEnv` when it is nil; `qory` is to set it
from `wall.ca_env`. Behind a wall they are the names in `CAEnv` of `wall.Docker`, or
`wall.DefaultCAEnv` when it is nil, then the variables of its `CATrust` (§The wall, The
run's authority in the image's trust stores), each set to `/qory/ca-bundle.pem`. No check compares
these names with `model.keys`, and a walled run does not unset them. Claude Code also
applies the `env` object of a settings file. The session copies the `env` of the
`--settings` file into the run's `settings.json` without these names: in every run the
runtime's `denies`, the names of `forge_tokens` and `model_keys` of
`denied-variables.json`, for Claude Code `IS_SANDBOX` and `CLAUDE_CODE_BUBBLEWRAP`, and,
behind a wall, the runtime's model `overrides`, matched regardless of case, the names of
the descriptor's `fixed`, matched regardless of case too, and in a run with a default
model provider credential the endpoint variable and the variables of `model.keys`, the
default model provider credential's included, matched by exact name. It keeps every
other member, a harness's `PATH` among them, and then sets the descriptor's `fixed`
variables in it. For a name of `forge_tokens` or `model_keys` the copy leaves out, other
than a placeholder of the run and a variable the default model provider credential sets
or leaves out, the run reports `Remove <NAME> from the env of --settings: the gateway
gives the agent its model key.` (or `forge token`), then `Without a run key, ...`
(Denied names). In a run with a default model provider credential the copy also leaves
out the file's top-level `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`,
`gcpAuthRefresh` and `modelOverrides`: Claude Code ranks `apiKeyHelper` above
`CLAUDE_CODE_OAUTH_TOKEN`, and the others set cloud credentials or a provider's model
ids. Without a default model provider credential the copy keeps them. In a run whose
image is named by its reference, a path in it is written as the enclosure sees it. The
session does not read Claude Code's other settings files, such as
`~/.claude/settings.json`, or the workspace's `.claude/settings.json`, which Claude Code
reads unless the launch passes `--setting-sources user`. So a value of the endpoint
variable or of a model-key variable set in one of them can reach Claude Code.

In a run without a default model provider credential, the endpoint rule sets whether a
value of the endpoint variable applies: behind a wall, and without one for a run whose
answer has `credential_hosts`. It checks each value of the server, the run, the machine,
the harness's defaults and the harness's computed values, after the other entries of the
deny list, and the other rules for the server's values (Also left out, below), that
apply to that source; it checks no value the run inherits. A model credential is a
credential of the run answer's `credential_hosts` whose `placeholders` include a
variable the runtime declares or reserves. A value applies only when
`policy.EndpointHost` reads a host from it, which needs an `https` URL without user
information, and that host is a host of a model credential by the rule the gateway's
proxy picks a request's credential by, `policy.CredentialFor`. When such a value
applies, the name's entry in the record, if the record lists the name, has `kept` (The
record of the variables, below). Any other value is left out, recorded as
`endpoint_unreadable` or `endpoint_uncovered`, and the next source's value applies. When
the rule leaves out one of the harness's computed values of the name, it leaves out all
of them; when it keeps all of them, the last one alone applies. Behind a wall, an answer
without `credential_hosts` has no model credential, so every value is left out. Without
a wall and without `credential_hosts` the rule does not apply, and the deny list treats
the name as any other.

**A model key.** A run whose answer has `credential_hosts` needs a model key for its
runtime when the runtime's descriptor has a `model` section with `keys` (§The
descriptor): behind a wall, and without one when a credential of `credential_hosts` has
a model key's variable among its `placeholders`. After the variables are resolved, the
session refuses the run, `model_key_missing` with the model keys' variables, unless one
of these holds:

- `credential_hosts` has a model key, an entry with `format`: a credential stored in
  Qory Apiary, or a local model provider credential.
- A value of a model key's variable reaches the runtime: the run's, the machine's, the
  harness's, the runtime's preparation's or one the run inherits, unless it is a
  placeholder.

The refusal's text, for Claude Code: `give the run a model key for the runtime claude,
in the run configuration or in forager.yaml: the gateway holds credentials for the
run, and none of them is a model key; a model key has format, endpoint and auth`. A run whose answer
has no `credential_hosts` is not checked: its runtime may use a login the session does
not see, such as the developer's, one in a mount or one in the image. Nor is a run
without a wall none of whose credentials has a model key's variable among its
`placeholders`: its runtime may use the developer's login, such as Claude Code's. The
session refuses a host credential with such a placeholder before this check
(§Credentials, From the server), so a run without a wall is not refused this way. The
refusal is posted on the link, as the session's other refusals are.

**The run's system and repositories.** The server's variables may set two `QORY_`
names, `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES`: the system and the repositories a
session's setup commands may use (§The wall), as the server sets them. Behind a wall
they reach the agent's container and the setup container by these names, with no
`AGENT_` prefix. Forager reads nothing into their values. The built-in `QORY_*` entry leaves the server's values of them in,
by these names exactly, in upper case: a name that only begins with one, such as
`QORY_RUN_SYSTEMX`, or one in lower case, is denied as any `QORY_` name. The runtime's
`denies` and the node's entries still apply to them, and an unwalled run takes them as
it takes any server variable. A value of either from any other source is held to the
rules of any `QORY_` name: `variable_reserved` behind a wall, denied without one.
Neither value is a secret, so the run's masker leaves both out by name, and a step's
`name` keeps them, as in `fetch github.com/example-org/app`. The masker replaces every
other server variable's value of 8 characters or more, so a variable with the same value
as one of these two still masks it.

**Also left out.** A value of any source below the fixed names for a fixed name is left
out and recorded as `fixed`: the fixed value applies. The server's value of a variable
the session's runtime declares, reserves or reads a model key from (its descriptor's
`model.keys`), where the stand-in goes or which is unset, and of one a value of the
machine's is read from, such as a credential's `env` (§Credentials), whose value stays
outside the enclosure, is left out and recorded as `denied`. A value the node passes for
a variable the runtime declares or reserves reaches the runtime as passed, unless it is
a placeholder of the run (`placeholder_conflict`). A value the server or the node passes
for a variable of `model.keys` is left out and recorded as `denied`, since
`denied-variables.json` lists it in `model_keys` (Denied names, above); the session sets
the default model provider credential's variable to its placeholder, that of its key
group for a key of one. In a run with a default model provider credential, a value the
server or the node passes for another variable of `model.keys` is left out and recorded
as `fixed`, not `denied` (§Credentials, The variable of a model key). Behind a wall,
every variable the runtime declares, reserves or reads a model key from that neither a
placeholder, a source, the runtime's preparation, Forager nor the wall sets is unset
inside the enclosure, so an image's `ENV` cannot set one, and the runtime never sees it
empty, which a program may read as set. So is every name the runtime `denies` or lists
in its model `overrides` or as its model `endpoint`, or the node's deny list removes, by
its exact name, that nothing sets: a pattern unsets none, and a name Forager, the wall
or the preparation sets keeps its value. One exception limits this: in a session with
nested Docker, `DOCKER_CONFIG` is never unset, and a non-empty value in the enclosure's environment,
the image's included, takes the place of the wall's docker configuration (§The wall,
Nested Docker).

**Unwalled runs.** The launch spec decides whether an unwalled run receives the server's
variables, `SessionSpec.Variables.Unwalled` in Go: `ignore`, the default, or `accept`. With
`ignore`, an unwalled run starts without them; each is recorded as `unwalled`, and the
node's sources apply. With `accept`, they apply as in a walled run, the deny list first.
The deny list protects the wall and Forager, not the developer, so `accept` opens the
developer's shell to the server. The run's variables, `qory run --env`, apply with or
without a wall.

**The record of the variables.** `dev.qory.run.policy_applied`'s `variables` lists the
run's variables by name, never a value, sorted by name: each `name`, as the agent's
container gets it, `from`, the source whose value the run applies, `given`, the name
that value was passed by when it differs from `name`, and `lost`, the values left out,
in the order of the sources (The order, above), each with its source, `from`, `given`
when the name it was passed by differs, and the reason, `why`: `overridden`, `denied`,
`fixed`, `unwalled`, `not_agent`, the value does not reach the agent's container (The
agent's names, above), `endpoint_uncovered`, the endpoint's host is none of the hosts of
the run's model credential, or `endpoint_unreadable`, the value is not an `https` URL
with a host Forager reads. `with_prefix` is `applies`, or a value of `why`: what would
happen to a value left out as `not_agent`, whose name does not start with `AGENT_`, if
the same source passed it as `AGENT_` and the name, absent when that source passed
`AGENT_` and the name too, and on every other loss. It is `not_agent` for a name whose
`AGENT_` form is not a variable's name either, such as `MY-VAR`. An entry has `kept`,
behind a wall, when the value that applies is one of the model endpoint's variable whose
host is a host of the run's model credential: `why` `endpoint_covered` and the
credential's name, `credential`. A run with a default model provider credential has no
`kept`: the default model provider credential's endpoint is a fixed value.

```json
[{"name": "DEPLOY_REGION",
  "lost": [{"from": "machine", "why": "not_agent", "with_prefix": "applies"}]},
 {"name": "DEPLOY_TARGET", "given": "AGENT_DEPLOY_TARGET", "from": "apiary",
  "lost": [{"from": "apiary", "why": "not_agent"}]},
 {"name": "HARNESS_PROFILE", "from": "harness", "lost": []},
 {"name": "LOG_LEVEL", "given": "AGENT_LOG_LEVEL", "from": "apiary",
  "lost": [{"from": "run", "why": "overridden", "given": "AGENT_LOG_LEVEL"}]},
 {"name": "PATH", "lost": [{"from": "machine", "why": "denied"}]}]
```

- A name is listed when the server, the run, the machine or the harness's defaults set
  it, and when the built-in list or the endpoint rule leaves out a value the harness
  computed.
- A fixed name is listed only when it won over one of those sources, with `from:
  fixed`, so Forager's, the proxy's and the wall's names do not fill every record.
- A name the run inherits is listed only when one of those sources set it too, so the
  developer's whole shell does not fill the record of an unwalled run.
- A name no source's value applies to has no `from`: a value left out by the deny list
  with nothing below it, or a variable the runtime declares, which behind a wall goes in
  empty.
- The sources and the reasons are open lists: a receiver shows a word it does not know
  as it is.

The record is empty at the open and fixed when a session starts: every further
`policy_applied` during that session repeats it, and the next session's
`policy_applied` has that session's list. The
launch spec's `OnVariables`, in Go, receives the same list once, before the agent
starts, so `qory` prints a line for an `--env` value that lost.

`credential_variables` lists the variables the agent gets a placeholder in, with or
without a wall, for a credential, never a value: one `{credential, name}` per credential
and variable, in the order of the run answer's `credential_hosts` and of each
credential's `placeholders`. The default model provider credential's one entry is the
variable the session gives it (§Credentials, The variable of a model key); the other
model keys have none. A credential's name or a variable that contains `qak_`, `qrk_`,
`qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` in any case is `(a name
that contains an access key secret)` in its place, `(a name that contains a run key)`
when it contains `qrk_` and no `qak_`, `(a name that contains a run code)` when it
contains `qecr_` and neither of the others, or `(a name that contains an enrolment
code)` when it contains `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` and none
of the others, so the record contains none of them. `credential_variables` is absent
when there is no entry and at the open, and every further `dev.qory.run.policy_applied`
during the session repeats it.

```json
[{"credential": "forge", "name": "GITHUB_TOKEN"},
 {"credential": "model", "name": "ANTHROPIC_API_KEY"}]
```

**The document.** `variables` maps each name to an object with its `value`:
`{"LOG_LEVEL": {"value": "info"}}`. The object is open: Forager ignores a member beside
`value` it does not recognise; one it must honour needs a new revision.

**Limits.** At most 128 variables, with the session secrets 128 names together
(§Credentials, Session secrets), each name `^[A-Za-z_][A-Za-z0-9_]{0,127}$`, each
value a string of at most 4096 bytes of UTF-8 with no NUL, carriage return or line feed.
The schema's `maxLength` counts characters, so Forager counts the bytes beside it. A
document beyond them is `run_configuration_invalid`. The variables are fixed when the
run starts: a reload leaves them as they were. Events carry their names alone.

## The events

Every event is a [CloudEvents 1.0](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md)
event in the [JSON format](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/json-format.md).
`event.schema.json` is the envelope: the published CloudEvents schema, vendored as
`cloudevents.schema.json`, plus what this contract fixes. Every type starts `dev.qory.`,
the reverse-DNS name of qory.dev, the domain that roots every identifier of the
contract, as it roots the schema URLs.

| Attribute | Value |
|---|---|
| `specversion` | `1.0` |
| `id` | a UUID, unique per event. A receiver deduplicates on it |
| `source` | `urn:qory:run:<run id>`. One run is one source, so `sequence` orders within it |
| `subject` | the run id. A receiver creates the run on the first event with an unknown subject |
| `type` | one of the types below, and nothing else. A breaking change to a type's data is a new type |
| `time` | Forager's clock, RFC 3339, UTC |
| `sequence` | the [sequence extension](https://github.com/cloudevents/spec/blob/main/cloudevents/extensions/sequence.md): the Forager-assigned order of the event within the run, a decimal zero-padded to ten digits, from `0000000001`, contiguous. A receiver orders by it, never by arrival |
| `dataschema` | `https://qory.dev/contracts/forager/v1/events/<type without dev.qory.>.schema.json`, the schema of `data` |
| `datacontenttype` | absent, which the JSON format reads as `application/json` |
| `data` | a JSON object validating against `dataschema` |

The types, one namespace. Forager's:

| Type | When | Data |
|---|---|---|
| `dev.qory.run.registered` | the server accepted the run's registration, or behind a separate gateway its attach: the gateway writes it as the first event of its record, sequence 1, before the runtime starts; in the record alone, never posted to the server, which has its values from the access key and the registration; absent when the run has no server | `workspace`, the one id discovery's `workspaces` lists, and `node_id`, discovery's; `instance_id`, the instance id the registration was signed with, as its `X-Qory-Instance-Id` contained it; `forager_version`, `events`, `contract_version`, `interval_seconds`, the registration's; `qory_version`, qory's version, when the gateway's caller passes one (`gateway.Config.QoryVersion`). Behind a separate gateway `workspace`, `node_id` and `instance_id` are the run key's, `forager_version`, `events`, `contract_version` and `interval_seconds` the attach's, and `labels` and `about` the attach answer's, each absent when the starter's registration had none |
| `dev.qory.run.started` | the run is open: the open wrote it, before the run's host work and before any session; `dev.qory.run.started` or `dev.qory.run.refused` is the first event after `dev.qory.run.registered`, heartbeats aside | `opened_by`, `forager_version`, `qory_version` when the caller passes it (`OpenSpec.QoryVersion`), `host` apart from a run with a run key, behind a wall `wall`; `machine` when the caller passes it, and `setup` when the run has setup commands (§The events, Where the run and its setup ran); and `labels` when the caller passes any, and `about` when the caller passes one |
| `dev.qory.session.started` | a session joined the run: its runtime is about to start; one per join that starts | `session`, `runtime`, `runtime_version` when the session has `SessionSpec.RuntimeInstall`, the version the caller installed (§The runtime, The installed program), `bare` when the session started with no runtime (§The events, A session with no runtime), `command`, `args`, `dir`, `interactive`, on a pseudo-terminal `terminal`, behind a wall `image`, and when the machine's definition sets them `image_name`, `container_runtime` and `docker`, and `setup_commands` when the session has setup commands inside the wall (§The wall); and `harness` when the caller passes the harness sources the session's compose used, apart from a run with a run key |
| `dev.qory.run.policy_applied` | right after `dev.qory.run.started`, with an empty `variables`; right after each `dev.qory.session.started` and before the session's wall starts, also for a session whose wall then fails to start, with that session's `variables`, `credential_variables` and `harness_hosts`; again at the sequence where a new run configuration takes effect | `mode`, `allow`, `deny`, `source`, `variables`, and with them set `allow_first`, `url`, `digest`, `run_configuration`, `node_policy`, `harness_hosts`, `paths`, `credentials`, `tools`, `image`, `terminated`, `stack_hosts` |
| `dev.qory.run.step_started` | a step of the run's host work started, such as a fetch or a compose; after `dev.qory.run.started`, numbered from 1 in the order the steps start (Steps, below) | `step`, `name`, `kind`; `started_at` when the step started before this event |
| `dev.qory.run.step_exited` | a step ended; one per step, after its `dev.qory.run.step_started` and after every `dev.qory.run.log` of the step | `step`, `state`, `exit_code`, `duration_ms` |
| `dev.qory.run.built` | the run's caller wrote the result of a build of an image of an environment (`(*session.Run).Built`); at most one per run, after `dev.qory.run.started` and before `dev.qory.run.exited`, outside every session and every step. Forager checks the form of each member, and `Built` returns an error for an image, an environment image or a base image that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` in any case | `image`, the image by its digest, `NAME@sha256:` and 64 lower-case hexadecimal digits; `size`, its size in bytes, 1 or more; `commit`, the full commit id the image was built from, 40 or 64 lower-case hexadecimal characters; `environment_ref`, the caller's reference to the environment the image is for, 1 character or more, with `qory-proxy-password` in place of a forwarder's password, and a phrase in place of a reference that contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_`, as in a step's `name`; and, when the caller reports them, `environment_image`, the environment image the build pushed or started from, and `base`, the base image the build pulled, each by its digest, of the form of `image` |
| `dev.qory.run.log` | one per chunk of a session's output, with the session's number as `session`, or of the run's host work outside every session, which the caller writes with `stream: stderr` and no `session`, and with the step's number as `step` inside a step: on pipes one line or 4096 bytes, on a pseudo-terminal 4096 bytes or a quiet gap of 50 ms, whichever comes first | `stream`, `bytes`, `session`, `step` |
| `dev.qory.run.resized` | the pseudo-terminal was resized, at the sequence where the new size takes effect; never on pipes | `cols`, `rows`, `session` |
| `dev.qory.run.egress` | one per connection through the proxy, allowed or denied; on a terminated host one per request, and on a host a tool serves one per tool invocation; the same for the stack proxy, with `channel: stack`, and for the push proxy, with `channel: push`; one per request of the route to the run API, with `channel: run_api` (§The run API); one per request a session's forwarder serves for the route to `host.qory.invalid`, with `channel: qory_host`, which the session writes, of its refusals with `400`, `429` and `503` at most one each a second (§The route to the caller) | `host`, `port`, `method`, `decision`, `outcome`, `mode`, `rule`, `request_id` per request and per `CONNECT`, and per request `status`, `request_method`, `path`, `path_rule`, `credential`, `tool`; `channel` on the stack proxy's, the push proxy's and the run API's |
| `dev.qory.run.target_write` | a request the proxy reads counts as a write to a place in another system, a git push over HTTP: one when the write begins, and one when it ends, before `dev.qory.run.exited` (§The events, Writes to a target) | `system`, `path`, `state`, and `request_id`, that of the request's `dev.qory.run.egress` |
| `dev.qory.run.egress_ended` | a connection or a request whose `dev.qory.run.egress` is `connected` ended: one each, after it and before `dev.qory.run.exited` (§The events, Ends of connections) | `request_id`, that of its `dev.qory.run.egress`, `sent_bytes`, `received_bytes`, `duration_ms`, `state` |
| `dev.qory.run.heartbeat` | every `interval_seconds` from the accepted registration until the final event, or from `dev.qory.run.started` when the run has no server; `elapsed_seconds` counts since the open's discovery of its gateway's link | `elapsed_seconds`, `interval_seconds` |
| `dev.qory.session.exited` | a session ended: its runtime exited or was stopped, its join was refused, or the run ended while it ran, when the gateway's or the resend's `dev.qory.session.exited` comes right before the run's `dev.qory.run.exited`; one per join, the last event of the session's | `session`, `state`, `exit_code`, `signal`, `reason`, `duration_ms`, `peak_memory_bytes`, `cpu_time_ms` |
| `dev.qory.session.transcript` | one per chunk of the transcript of a runtime's session, for a runtime whose descriptor has `resume`, between the session's `dev.qory.session.started` and `dev.qory.session.exited` (A session's transcript, below) | `session`, `session_id`, `path`, `offset`, `bytes` |
| `dev.qory.session.resume` | whether the session restored the conversation of the paused run its run continues; at most one per session, after its `dev.qory.session.started`, right before the launch starts, so a session whose join fails has none, and before the session's setup commands; in a run with `resume`, a later session than the one that tried has none (§The run API, The transcript of a paused run) | `session`, `state`: `restored`, `not_restored` or `not_asked`; with `not_restored`, `fix` and `cause` |
| `dev.qory.run.exited` | the run ended: the close wrote the caller's outcome, or the run ended without a close; the result and the last event, as `dev.qory.run.refused` is the last of a refused run | `state`, `exit_code`, `signal`, `reason`, `outputs`, `fault`, `duration_ms` |
| `dev.qory.run.refused` | the run was refused before it started; in place of `dev.qory.run.started`, the first event after `dev.qory.run.registered` where there is one, heartbeats aside, and the last. The session writes it: when a gateway refused the run request, with the code in its answer on the link, which opens no run at the gateway, in the session's record; when a gateway's `410` closed the run before the runtime started, with the `410`'s code, `session_lost`, `batch_refused`, `stopped` or `run_closed`, and `status` `410`, only in the session's record; when the session fails after the gateway's run answer and before it writes `dev.qory.run.started`, posted on the link too, and the gateway delivers it. The gateway writes it when it refuses the run request after the server accepted the run's registration or attach, and posts it, with the code and names of its answer, `internal` for a failure without a code | `code`; for a gateway's `410` its code and `status`, `410`; for a gateway's refusal its code and, when it lists any, `names`; for a refusal of the server's its code and `status`. A code without `status` is one of the schema's list; a code of the server's, with its `status`, is kept as the server sent it, one the list does not hold yet included, and a receiver shows a code it does not know as it is |

The runtime's, produced by a descriptor from what the runtime reports:

| Type | When | Data |
|---|---|---|
| `dev.qory.runtime.started` | the runtime opened its session | `session_id`, `source`, `model`, `cwd` |
| `dev.qory.runtime.prompt_submitted` | a prompt reached the runtime | `session_id`, `prompt` |
| `dev.qory.runtime.tool_started` | the runtime is about to run a tool | `session_id`, `tool`, `tool_use_id`, `input` |
| `dev.qory.runtime.tool_finished` | a tool ran and returned | the same, `response`, `duration_ms` |
| `dev.qory.runtime.tool_failed` | a tool ran and failed | the same, `error`, `interrupted`, `duration_ms` |
| `dev.qory.runtime.tool_result` | the runtime gave the model a tool's result, read from the runtime's standard output | `session_id`, `tool_use_id`, `content`, `is_error`, `agent_id`, `truncated` |
| `dev.qory.runtime.tool_denied` | the runtime denied a tool call, read from the runtime's standard output, or a hook refused it and reported it | `session_id`, `tool`, `tool_use_id`, `message`, `agent_id`, `agent_type` |
| `dev.qory.runtime.turn_finished` | the runtime finished responding | `session_id`, `message`, `background_tasks` |
| `dev.qory.runtime.turn_failed` | a turn ended on an API error | `session_id`, `error`, `details`, `message` |
| `dev.qory.runtime.subagent_started` | a subagent was spawned | `session_id`, `agent_id`, `agent_type`, `parent_agent_id` |
| `dev.qory.runtime.subagent_finished` | a subagent finished | the same, `message`, `background_tasks` |
| `dev.qory.runtime.text` | the runtime printed a text or thinking block, of the main conversation or of a subagent, on its standard output, or wrote a subagent's text in its session file | `session_id`, `text`, `kind`, `role`, `agent_id`, `agent_type`, `message_id`, `truncated` |
| `dev.qory.runtime.notification` | the runtime notified its user: waiting for a permission, idle | `session_id`, `kind`, `message`, `title` |
| `dev.qory.runtime.ended` | the runtime closed its session | `session_id`, `reason` |
| `dev.qory.runtime.result` | a non-interactive session printed its result, or a launch of a runtime with `result: exit`, such as Codex, ended | `session_id`, `outcome`, `is_error`, `turns`, `duration_ms`, `cost_usd`, `result`, `usage` |

**Work in the background.** A runtime that starts a command or a subagent in the
background reports it where it reports everything else: the start is a tool call,
recorded as `dev.qory.runtime.tool_started` with the runtime's `input`,
`run_in_background` in Claude Code's, and as `dev.qory.runtime.tool_finished` with
whatever the tool returned; a subagent's start and end are the subagent events, with its
`agent_id` and `agent_type`. After that the runtime reports a list, not an event: what
is still running, each entry with the runtime's `id`, `type`, `status` and
`description`, and a shell's `command` or a subagent's `agent_type`. The descriptor
copies it as `background_tasks` onto `turn_finished` and `subagent_finished`, so a
receiver that wants a task's end takes the first list the task is missing from. Claude
Code reports no exit status and no duration for a background task, so the record has
neither; a descriptor copies what a runtime reports and computes nothing, and anything
more the runtime shows of a task is in its output stream, recorded as
`dev.qory.run.log`. What becomes of work in the background when a run ends is the
runtime's as well: it may end such work itself shortly after its last answer, wait for
it up to its ceiling, and read that ceiling from a variable. Forager adds no rule here.
Behind a wall only the variables a run lists go in, so such a variable is listed like
any other; and the run's stop signal and grace are what the runtime has to close such
work when the session stops it.

Every runtime event contains `session`, the number of the session whose runtime wrote
the record, as every `dev.qory.run.log` and `dev.qory.run.resized` of a session does.
`session` is optional in each of their schemas: a record that Forager wrote before
`session` was added has none and validates.

Every runtime event may contain `agent_id` when it happened inside a subagent, and every
one but `dev.qory.runtime.tool_result` `agent_type` too; absent means the main
conversation. `dev.qory.runtime.result` contains neither. The schema of each type, under
`events/`, defines which fields are required and what each contains. The session drops
an event that its type's schema refuses, such as a `dev.qory.runtime.tool_denied` with
no `tool`, from a tool call with no name: the gateway would refuse the batch and end the
run. The event is in neither the run's record nor the gateway's batch. For an event read
from standard output, `dev.qory.run.log` still has the line. Values are copied from the
runtime unchanged, but for the cuts below: `input`, `response` and `content` have the
tool's shape, `error` and a denial's `message` are display text, and the enumerations in
`source`, `reason`, `kind`, `outcome` are the runtime's words. Four members are the
session's to set, and the descriptor schema refuses a rule that maps one: `session`,
`line`, `truncated` and `summary` (below).

**A result's tokens.** `dev.qory.runtime.result` contains `usage`, the tokens of the
runtime's launch so far, subagents included: `input`, the input tokens neither read
from nor written to the cache; `output`, the output tokens, thinking included;
`cache_read`, the input tokens read from the cache; and `cache_write`, the input tokens
written to the cache, of every cache lifetime. The four counts do not overlap, and each
is optional: an absent count is unknown, never 0. A launch can write several result
lines, so a session can have several `dev.qory.runtime.result` events, each with the
launch's total up to it: Claude Code 2.1.325 writes one more when a subagent in the
background hands back and one when its notification arrives. For Claude Code, `usage`
is the line's `modelUsage` summed over the models (`inputTokens`, `outputTokens`,
`cacheReadInputTokens`, `cacheCreationInputTokens`), and `cost_usd` is the launch's
total too. The line's `usage` counts neither the subagents nor the lines before, and
`turns` counts the turns since the line before. A line with no `modelUsage` gives no
`usage`.

**Codex's result.** A runtime whose descriptor has `result: exit` prints no result
line, so the session writes one `dev.qory.runtime.result` at the end of each launch,
right before `dev.qory.session.exited`, with `session_id`, the launch's session id from
its `dev.qory.runtime.started`, and no `line`, `turns`, `duration_ms`, `cost_usd` or
`result`. A launch with no `dev.qory.runtime.started` gets none, and a run closed from
outside gets none. The runtime's module in Forager reads `usage`; with no module that
reads it, the result has no `usage`. Codex 0.167.2 is such a runtime, and the rest of
this section is about Codex: its session id is the launch's thread id.

| The launch | `outcome` | `is_error` |
|---|---|---|
| ended `succeeded` | `success` | false |
| paused, with `model_key_limit` or `model_key_switch` | `error_during_execution` | false |
| any other end: `failed`, or `cancelled` by a timeout or an interrupt | `error_during_execution` | true |

The session reads `usage` from the rollouts below `resume.prefix`, which Codex writes
one per thread, `rollout-<time>-<thread id>.jsonl`, once Codex exited. Each
`token_count` line has the thread's total so far in `info.total_token_usage`. A launch's
usage is each rollout's last total less its total before the launch, for the rollout of
the launch's thread and those of its child agents. Right before the launch starts, after
a restore, the session records the device, inode and length of every rollout below
`resume.prefix`, and reads none of them. At the end, a file's baseline is the last total
in its first bytes up to that length, if it has the same device and inode and is not
shorter; a new file, a file replaced and a file shorter have the baseline 0, since Codex
0.167.2 only appends to a rollout. Without a wall, the restored rollout's baseline is
the restored length, since the session's script copies that file to its place only once
the launch starts. The thread's rollout is the one file that `resume.path` matches for
the thread id. Of every other file that changed since the baseline, the session reads at
most the first 64 KiB, for the `id`, the `parent_thread_id` and the `source` of its
`session_meta`. Codex 0.167.2 writes them before the base instructions, so a first line
longer than 64 KiB counts. When the session cannot read them that way, for a symbolic
link, a FIFO or another file that is no regular file, a failed open or read, a first
line of another shape, or an id longer than 128 bytes, the file is a child agent's when
its name is the one `resume.path` matches with the id of a thread that a spawn started.
The ids of spawned threads are in these lines of the thread's rollout and of each child
agent's that changed, as Codex 0.167.2 and 0.169.0 write them:

- an `event_msg` of type `item_completed` whose `item` is a `CollabAgentToolCall` of the
  tool `spawn_agent`, with the ids in `receiver_thread_ids`: with the feature
  `multi_agent` in the paginated history mode, which `codex exec` uses;
- an `event_msg` of type `item_completed` whose `item` is a `SubAgentActivity` of `kind`
  `started`, with the id in `agent_thread_id`: with the feature `multi_agent_v2` in the
  paginated mode;
- an `event_msg` of type `sub_agent_activity` of `kind` `started`, with the id in
  `agent_thread_id`: with `multi_agent_v2` in the legacy history mode;
- a `response_item` of type `function_call_output` whose `call_id` is that of a
  `function_call` named `spawn_agent`, or an `event_msg` of type `item_completed` whose
  `item` is a `FunctionCallOutput` named `spawn_agent`, with the id as `agent_id` in the
  JSON text of its `output`: with `multi_agent`.

For such a file the result has no `usage`; any other such file counts for nothing. The
session takes no id from a child agent's rollout that did not change: when an agent's
parent is such a child agent, a file of that agent that the session cannot read counts
for nothing. A file that did not change adds nothing, and the session reads its first 64
KiB only to link a file that changed to the thread: when no file it read has the id of
that file's parent, it reads each file that did not change and that `resume.path`
matches with that id, and links the file whose `session_meta` has that id. The child
agents are the files whose `parent_thread_id` is the thread or one of its child agents,
up to 16 levels down. The usage is the sum, over the thread and its child agents, of the
last total less the baseline. `usage.input` is `input_tokens` less `cached_input_tokens`
and `cache_write_input_tokens`, which Codex counts inside it; `cache_read` is
`cached_input_tokens`; `cache_write` is `cache_write_input_tokens`; and `output` is
`output_tokens`, reasoning included. Codex's `reasoning_output_tokens` and
`total_tokens` have no member. Each difference is mapped before the sum, and a count
below 0 is 0, with one `dev.qory.run.log` line. `turn.completed` on standard output has
the thread's total since its first launch, which a resumed launch would count twice, so
the session does not use it. The session reads in full the thread's rollout and each
child agent's that changed since the baseline, as it reads the transcript: no symbolic
link, FIFO or file with a second hard link behind a wall, each file at most 64 MiB, and
at most 256 files and 256 MiB together. After such a file that it does not read, more
files or bytes, a file whose first line has no `id` and `source` in its first 64 KiB, a
count above 2^53, a count below -2^53, a count that is not an integer, a sum of a count
above 2^53, a launch with no rollout, and a launch for which the session reads no
transcript, a child agent's file that another file replaced or whose `session_meta`
changed between the read of its first bytes and its read in full, and a baseline whose
`fstatat` of a file failed with an error other than `ENOENT`, the result has no `usage`,
and the session writes one `dev.qory.run.log` line: the fix on its first line, the cause
on the second. A file removed between the listing of its folder and its `fstatat` at the
baseline has no baseline and adds no line. No line contains a name that a `*` of
`resume.path` matched. A launch whose rollouts have no total since the baseline has no
`usage`.

**A subagent's parent.** `dev.qory.runtime.subagent_started` contains `parent_agent_id`
when another subagent started this one and the runtime reported it. Claude Code 2.1.292
and later reports it only in its JSON output, so only a session on pipes with
`--output-format stream-json --verbose` has it. Each message of a subagent there has the
subagent's `agent_id` and `parent_tool_use_id`, the id of the tool call that started the
subagent. Claude Code 2.1.273 prints `parent_tool_use_id` there and no `agent_id`, so its
subagents have no `parent_agent_id`. The session's
`dev.qory.runtime.tool_started` with that `tool_use_id` has the agent that made the
call. Once the session has read a JSON object line from the runtime's standard output,
and until it reads such a message, it keeps the subagent's `subagent_started` and the
hook events after it back, for at most 5 seconds, and then writes them in their order.
An interactive session, and a session whose output is text, writes each event as it
comes. When no such message arrives within 5 seconds, `parent_agent_id` is absent.
Absent `parent_agent_id` means the main agent started the subagent, or the runtime did
not report the parent.

**Text.** `dev.qory.runtime.text` is one text block or thinking block that the runtime
printed on its standard output, of the main conversation or of a subagent, or that it
wrote in a subagent's session file: `text`, the block's text unchanged; `kind`, `text` for
a reply and `thinking` for the model's reasoning; `role`, who wrote the message, in the
runtime's words; `message_id`, the runtime's id of the message, the same for each block of
one message; and `agent_id` and `agent_type`, absent for the main conversation. Only a
session on pipes has it. Claude Code prints the blocks with `--output-format stream-json
--verbose`, and a subagent's blocks with `--forward-subagent-text` as well, 2.1.292 and
later. Its descriptor maps each text and thinking block of an assistant message, and each
text block of a subagent's user message, the prompt that drives the subagent. It maps no
user message of the main conversation, so a skill's expanded prompt is no text event.
Claude Code 2.1.316 prints a thinking block with empty text, and its event has `text`
`""`. An interactive session has no text events. The text is also in the session's
`dev.qory.run.log`. Codex prints the main agent's blocks alone. A subagent's texts come
from its session file, behind a wall alone and without its reasoning, so they are not in
`dev.qory.run.log`.

**A tool's result.** `dev.qory.runtime.tool_result` is what the runtime gave the model
as the result of a tool call: `tool_use_id`, the call's id, as in its
`dev.qory.runtime.tool_started`; `content`, the runtime's value unchanged, a string or
an array of blocks such as `{"type": "text", "text": "README.md"}`; `is_error` when the
runtime reports it; and `agent_id` for a subagent's call. `content` is the text the
model read, where `response` of `dev.qory.runtime.tool_finished` is the tool's
structured value, of a shape for each tool. A reader joins the two by `tool_use_id`.
Only a session on pipes has it: Claude Code's descriptor maps each `tool_result` block
with `content` of a user message.

**A denied tool.** `dev.qory.runtime.tool_denied` is a tool call that the runtime
denied, by a hook, a rule, a mode or a check of the call: `tool`, `tool_use_id`,
`message`, the text the runtime gave the model as the call's result or the reason the
hook reports, and `agent_id` and `agent_type`. The tool did not run, so no
`dev.qory.runtime.tool_finished` or `dev.qory.runtime.tool_failed` follows; a reader
takes the denial as the call's end. On Claude Code 2.1.337, a call that a Read deny rule
denies has no `dev.qory.runtime.tool_started`. It comes from the standard output of a
session on pipes, or from a hook that refuses a call and reports it (§The local socket,
A refused call). Claude Code's descriptor makes one for each element of a user line's
`tool_result_meta` whose `permission_decision.decision` is `reject`: a call that a
PreToolUse hook, a deny rule, the permission mode or the allowed tools denied. The event
comes right after the call's `dev.qory.runtime.tool_result`, and its `line` is that
`tool_result` line. With a Claude Code version that prints no `tool_result_meta`, the
session writes no `dev.qory.runtime.tool_denied`.

**The line of an event.** Every runtime event that the session maps from a record of
the output source contains `line`: the number of the line of the session's standard
output that the record was read from, from 1, counting every line, a JSON object or
not. An event from a hook has none. The session sets `line`, whatever the runtime's
`Map` returns. A reader finds the line in the session's `dev.qory.run.log` events with
`stream` `stdout` and no `step`: joined in order, their bytes have line `n` after the
line break number `n - 1`. A setup command inside the wall writes `stdout` lines of the
session too, with its `step`, and `line` does not count them. The masking of the output (§The record files) writes no line break into
`dev.qory.run.log`, and keeps every line break of a line that is a JSON object, since a
JSON string has its line breaks escaped. It replaces a masked value whole, so in a line
that is no JSON object, a value with a line break in it becomes one line: a run's
secret with a line break, or a hidden harness's text of several lines. The lines of
`dev.qory.run.log` after such a value are then fewer than `line` counts. Claude Code on
pipes prints JSON objects alone.

**Cut text.** The session cuts `text` of `dev.qory.runtime.text` and a string `content`
of `dev.qory.runtime.tool_result` to their first 65536 bytes (64 KiB) of UTF-8, at the
end of the last whole character, and sets `truncated: true`. For an array `content`, it
keeps the JSON encoding of `content`, as the event contains it, at 65536 bytes or less:
it keeps the array's elements in order while the encoding fits; it cuts the first
element that does not fit, a string or the `text` of a block, at a character boundary to
the longest that fits, and leaves out the elements after it; an element of another shape
that does not fit is left out with the elements after it. The session cuts every other
string of a runtime event's data, at any depth of its objects and arrays, at 65536 bytes
in the same way: a denial's `message`, a failure's `error` and the strings of `response`
and `input`, for example. `result` of `dev.qory.runtime.result` stays whole: Qory Apiary
reads an Explore run's JSON document of up to 128 KiB from it. Only `text` and `content`
get `truncated`. An event the session did not cut has no `truncated`. The session masks
every string of a runtime event, `text`, `content` and `summary` included, before it
cuts one. `dev.qory.run.log` keeps every byte.

**A tool's summary.** `dev.qory.runtime.tool_started`, `dev.qory.runtime.tool_finished`
and `dev.qory.runtime.tool_failed` contain `summary` when the descriptor's
`tools.summary` lists the event's `tool`: one member of `input`, the one at the path the
table gives for the tool, copied as `tools.summary` selects it and not computed. The
1 KiB limit applies to each summary value, not to the tools.summary table: the session
cuts each summary at 1 KiB (1024 bytes) of UTF-8, at a character boundary. No member
marks a cut summary. A tool the table does not list, and an `input` with no string at
the path, give no `summary`. `dev.qory.runtime.tool_denied` has none: a reader takes
the summary from the call's `dev.qory.runtime.tool_started`.

**Rollout.** A gateway checks every event of a batch against the schemas it was built
with, and ends the run `failed` with `batch_refused` for a type it does not have or a
member a type's schema does not list. Update the gateway first, then the sessions: a
session with this contract writes `dev.qory.runtime.text`,
`dev.qory.runtime.tool_result` and `dev.qory.runtime.tool_denied`, and `line`,
`truncated` and `summary`, `dev.qory.session.transcript`, and `model_key_limit` in a
`dev.qory.session.exited` and a `dev.qory.run.exited`. A gateway with this contract
writes `stop` in a batch's answer (§The gateway's link, A stop in a batch's answer), and
a session before it ignores the member. With Claude Code, a session writes `summary`
from the first call of a tool that `tools.summary` lists, on pipes or on a
pseudo-terminal, and `line`, `dev.qory.runtime.text`, `dev.qory.runtime.tool_result` and
`dev.qory.runtime.tool_denied` from the first line of standard output that a rule maps,
on pipes. `truncated` comes with the first text or result the session cuts.

**Steps.** A step is one named unit of the run's host work, such as a fetch of a
repository or a compose of the harness, as a step of a CI job is: it has a start, an
end, an outcome and its log lines. A reader such as Qory Apiary's run page can then
show each step, the step that failed, and the log lines of each step. A step is a
`dev.qory.run.step_started`, with `step`, its number in the run from 1, `name`, a
readable name such as `fetch github.com/example-org/app`, and `kind`, then a
`dev.qory.run.step_exited` with the same `step`, `state`, `exit_code` and
`duration_ms`. `state` is `succeeded`, `failed` or `cancelled`, the values of
`dev.qory.run.exited`'s `state` but `paused`. `exit_code` is the exit status of the step's process,
and `-1` when no process exit status exists, the rule of `dev.qory.run.exited`'s
`exit_code`. `duration_ms` is the time from the step's start to its end. Each member of
the two events is required, apart from `started_at` on `dev.qory.run.step_started` and
`reason` on `dev.qory.run.step_exited`. `started_at` is the step's start, an RFC 3339
time in UTC with milliseconds, when the step started before its
`dev.qory.run.step_started` was written (`(*session.Run).StartStepAt`). `duration_ms`
then counts from `started_at`. The event's `time` is when it was written. A step with
`started_at` starts at or after the end of the step before it, and at or after the time
of `dev.qory.run.started`, apart from the run's first step, which may start before the
run opened. `(*session.Run).StartStepAt` and `(*session.Step).ExitAt` write nothing for
a zero time, a time after the machine's clock, an end before the step's start, or a
start or an end before the end of a step that ended, such as a join's step inside a
`copy` step. `reason` is on an `after`, a `container` or an `app` step alone: `timeout`,
cancelled at `SessionSpec.AfterTimeout`, `AfterSpec.Timeout`, the step's time limit or
`AppSpec.Timeout`;
`out_of_memory`, failed when the kernel killed a process of the step's container for lack
of memory while the step ran; or, on a `container` step alone, `out_of_disk`, cancelled
when the step added more than 10 GiB or a disk it can fill had under 1 GiB free.

| `kind` | The step |
|---|---|
| `fetch` | a fetch of a source, such as a repository |
| `compose` | a compose of the harness |
| `image` | a fetch of the run's image |
| `setup` | a setup command, on the machine or inside the wall |
| `join` | the join of a session |
| `build_join` | the build join: the session that builds the run's image, before the switch (§The gateway's link, The build join) |
| `wall` | the start of a wall, the start or the removal of a setup container, or the removal of the app container |
| `build` | a build of an image |
| `push` | host work that sends the run's commits |
| `machine` | the start of the machine the run runs on |
| `copy` | host work that copies the session's work out of the wall |
| `merge` | host work that brings the change up to date with its base: for a repository, a merge of the base into the change's branch |
| `commit` | host work, outside every session, that records what a session left in the workspace and checks it: for a repository, a commit of the files the session left uncommitted; qory checks that commit |
| `after` | the command that `SessionSpec.After` runs inside the wall once the runtime exits, or that `Run.RunAfter` runs there outside every session (§The wall, After) |
| `container` | a command of the caller's in a step container, `Run.RunStep`: a new container of the run's image on the wall's inside network, with the unprivileged mark (§The gateway's link, The unprivileged mark), which gets no credential but one with `steps: "read"` on a `GET` or `HEAD` (§Credentials, Steps and package sources); it runs under the engine's default runtime, and a run whose image sets a container runtime that `wall/step-runtimes.json` does not list, such as `runsc`, runs none |
| `app` | the start of the app container, `Run.StartApp`, from its creation until its port opens (§The wall, The app container): `succeeded` with `-1` when the port opens, `failed` with the exit status when the app's command exits first, `failed` with `-1` when an image to pull does not pull, `cancelled` with reason `timeout` at `AppSpec.Timeout` |
| `host` | other host work of the caller's, outside every session, that no other kind covers; the step's name describes the work |

The steps come after `dev.qory.run.started`, numbered from 1 in the order they start,
one at a time, apart from one case: a session with no runtime, `bare: true` in its
`dev.qory.session.started`, may join during a `copy` step. The steps of that join,
numbered on from the `copy` step, start and end inside the `copy` step, as the session
does, and the caller exits the `copy` step after the session. A session with a runtime
does not join during a `copy` step, and no session joins during a step of another
kind. A session with no runtime may also join after the last session, outside every
step. Behind a wall it runs in a fresh container from the run's image, which has none
of the files an earlier session wrote in its HOME. The host lines of a step are `dev.qory.run.log` events with the step's
number as `step`, between its `dev.qory.run.step_started` and its
`dev.qory.run.step_exited`. A host line outside every step has no `step`. `step` is
optional on `dev.qory.run.log`, so a record with no steps validates. `setup` is the
kind of a setup command wherever it runs. Forager writes a `setup` step for each
command of `(*session.Run).Setup` and of `SessionSpec.Setup`, and an `after` step,
named `after`, for a session with `SessionSpec.After`: it lies inside the session, after
the runtime's exit, and ends before the session's `dev.qory.session.exited`, which
keeps the runtime's `state` and `exit_code`. Its lines are `dev.qory.run.log` events with
`session` and `step`. No runtime event follows the after step's
`dev.qory.run.step_started`: the session has read the runtime's output to its end and
closed its events before it starts After's container. `(*session.Run).RunAfter` writes an
`after` step too, outside every session: before the first join, between joins, or after
the last join and before the close. The lines of that step have `step` and no `session`.

The caller writes the steps of its host work, `fetch`, `compose`, `build`, `push`,
`machine`, `copy`, `merge`, `commit` and `host`, before the first join, between joins,
or after the last join and before the close (`(*session.Run).StartStep`), the image's,
`image` (`(*session.Run).FetchImage`, §Images), the setup's, `wall` and `setup`
(`(*session.Run).Setup`, §The wall, Setup), and the removal of the setup container,
`wall` (`(*session.Run).RemoveSetup`, §The wall, Setup), and the app container's, `app`
(`(*session.Run).StartApp`) and `wall` (`(*session.Run).RemoveApp`), between sessions
(§The wall, The app container). The `wall` steps of the setup
lie outside every session, before the first join, and those of a further setup between
joins (§The wall, Further setups). The `wall` step of the removal lies
outside every session, before the first join, between joins, or after the last join and
before the close. The caller writes the lines of a `machine` step from a file the
machine wrote, and can give the step's start and end with `(*session.Run).StartStepAt`
and `(*session.Step).ExitAt`. A `merge` step that stops on a conflict and leaves it for
a session to resolve ends with `exit_code` `0`; a `merge` step that fails ends the run's
host work as other host steps do. A `commit` step is host work, outside every session,
that records what a session left in the workspace and checks it. For a repository, it
commits the files the session left uncommitted, and qory checks that commit. A `commit`
step with nothing to record ends with `exit_code` `0`. A commit that cannot be made
fails as other host steps do. A check that refuses the work also fails the step, and the
run ends, and its `dev.qory.run.exited` has the check's `reason`. A fault that the
harness reported in the session also fails the `commit` step, before anything is
recorded. After a session that resolves a base conflict, the `commit` step's commit can
close the merge (two parents) or leave it open. It is a `commit` step either way. After
each session the order is `commit`, then `merge`, then `push`. When the step fails with
a merge left open, it also undoes that merge. No `merge` or `push` step follows a failed
`commit` step. A run that builds its image writes one `build_join` step around its build
join, before any other join: from before the build join's request until the build
session has exited. Its name is `build join`, its lines are the build session's output,
as `dev.qory.run.log` events with `step` and no `session`, and its `exit_code` is the
build session's exit status, `-1` for none. It ends `succeeded` on `0`, `cancelled` when
the run was closed, the time limit or the caller stopped the build session, and `failed`
otherwise, also for a join the gateway or the session's checks refused, with the
failure's line first. The build join writes no other step and no session event. Its
`dev.qory.run.step_exited` ends the build join at the gateway (§The gateway's link, The
build join). Each other join writes its steps:

1. **The join step**, `join`, with the name `join session <n>`, the number the gateway
   gives the next join. It spans the join request and the session's checks, and ends right
   before the session's `dev.qory.session.started`, `succeeded` with `exit_code` `-1`. A
   join the gateway refuses, or that fails the session's checks, ends it `failed` with
   `-1`; then the session writes the join's `dev.qory.session.exited`, with the
   refusal's code when the failure has one. A session does not lie inside a join step.
2. **The image step**, `image`, with the image's reference without its user information
   (§The gateway's link, the run request's `images`) as its name, behind a wall
   when the policy's image is a reference and no step fetched it before the join. It
   comes after `dev.qory.session.started` and the session's
   `dev.qory.run.policy_applied`. The session writes that
   `dev.qory.run.policy_applied` right after `dev.qory.session.started` and before the
   wall, also for a session whose wall then fails to start. The image step spans the
   check of the image's manifest at its registry, its fetch and the check of its user
   (§Images). A join after an image step that
   succeeded finds the image by its digest and writes none.
3. **The wall step**, `wall`, with the name `start the wall`, behind every wall. It spans the
   rest of the session's start: the session's hook socket, the second check of the
   session's places and the launch's wrapping, which for `docker` writes the `docker run`
   of the agent's container, up to the launch's start. The agent's container starts with
   the launch, after the wall step: a `docker run` that fails ends the session with
   docker's exit status as the runtime's. The wall's networks, the run's forwarder and the
   relay start as the run opens, and go when it closes (§The wall).
4. **The setup steps**, `setup`, one for each command of `SessionSpec.Setup`, with the
   command's name, such as `install`, behind a wall, after the wall step, one after
   another, before the runtime starts (§The wall, Setup inside the wall). Each spans
   the command's run; its lines are the command's output, with the session's `session`,
   and its `exit_code` is the command's exit status. It ends `succeeded` on 0,
   `cancelled` when the session stopped the launch first, and `failed` otherwise. A
   step whose exit record never arrives, such as one whose runner is killed at the end
   of the stop grace, ends with the session: `cancelled` with `-1` when the session
   stopped the launch, and `failed` with `-1` otherwise. After a step that does not end
   `succeeded`, no later setup step starts.

The runtime runs in no step. The command of a session with no runtime that joins during
a `copy` step runs while that step is open. A failure in the image or the wall step ends
that step `failed` with `-1`. A failure with no refusal code has its text as a
`dev.qory.run.log` on `stderr` with both the session's `session` and the step's `step`,
before the step's `dev.qory.run.step_exited`. Then comes the session's
`dev.qory.session.exited`. So a session's `dev.qory.run.log` has `step` only during its
image, wall, setup or after step.

Every step ends before `dev.qory.run.exited`: the close ends a host step still open
`cancelled` with `-1`, right before `dev.qory.run.exited`. A run the gateway ends during
a step is the exception. The gateway writes the open session's
`dev.qory.session.exited` and the run's `dev.qory.run.exited` and nothing for the step,
and the resend of a record that ends with `gateway_lost` does the same. So the run's
stream has no `dev.qory.run.step_exited` for that step. The session writes that
step's `dev.qory.run.step_exited` in `session.jsonl` alone, with the step's outcome.

The run's masker replaces the run's secrets in a step's `name`: each forwarder's
password, each value of `OpenSpec.Masker`, each server's variable value of 8 characters
or more, apart from `QORY_RUN_SYSTEM`'s and `QORY_RUN_REPOSITORIES`', and text in the
shape of a known key: the default key shapes of `key-shapes.json` and those of
`OpenSpec.MaskShapes`. A `name` that contains `qak_`, `qrk_`, `qecr_`,
`qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` in any case is `(a value that
contains an access key secret)` in its place, `(a value that contains a run key)` when
it contains `qrk_` and no `qak_`, `(a value that contains a run code)` when it contains
`qecr_` and neither of the others, or `(a value that contains an enrolment code)` when
it contains `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` and none of the
others, as `dir` of `dev.qory.session.started` is. The caller's
`name` must contain no URL userinfo, token or other credential: the masker replaces only
these secrets, and the phrase replaces only a `name` that contains `qak_`, `qrk_`,
`qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_`, so any other secret in
a `name` is written as given.

```json
{"step": 1, "name": "fetch github.com/example-org/app", "kind": "fetch"}
{"step": 1, "state": "succeeded", "exit_code": 0, "duration_ms": 1840}
```

**What opened the run.** `dev.qory.run.started` contains `opened_by`, `run`: Forager's
open of a run at its gateway opened the run, before any session (§Sequence, The run and
its sessions). What each session starts, `runtime`, `command`, `args`, `dir`,
`interactive` and the members the table lists with them, is in its
`dev.qory.session.started`.

**A run with a run key.** A run with a run key, one behind a separate gateway, sends
its events to Qory Apiary, which shows them to every reader of the run. Its events
leave out or replace these values of the machine:

- `dev.qory.run.started` has no `host`.
- `dir` of `dev.qory.session.started` is `/workspace`.
- In `command` and in each argument, at any place in it, such as inside a `-p`
  prompt, the run directory is `<run>`, the harness home (`SessionSpec.HarnessHome`)
  `<home>`, and the inputs directory (`SessionSpec.InputsDir`) `<inputs>`, each at its
  path on the machine and at its path inside the enclosure. A path is replaced
  wherever it is not part of a longer name: where it starts the value, follows
  `file://`, or follows a character other than `/` or a character of a name (a
  letter, a digit, `.`, `_`, `~` or `-`); and where it ends the value or is followed
  by `/` or a character other than one of a name. One or more of `.`, `?` and `!`
  after it count as such a character unless a character of a name comes next. `/srv/home` is replaced in `/srv/home/a`, `--dir=/srv/home`,
  `@/srv/home/a`, `[/srv/home](/srv/home)`, `**/srv/home**`, `file:///srv/home/a`,
  `See /srv/home.`, `/srv/home...` and `${BASE}/srv/home`, and not in
  `/srv/home-old`, `/srv/home.bak`, `/srv/home?x=1`, `/a/srv/home` or
  `https://git.example/srv/home`. The value is replaced in one pass: at each place,
  of two of them where one contains the other, the longer is replaced, and the text
  written in its place is not replaced again. Any other path is as the runtime
  prepared it. `Join` refuses `/` as the harness home or the inputs directory.
- `dev.qory.session.started` has no `harness`.
- `cwd` of `dev.qory.runtime.started` and `prompt` of
  `dev.qory.runtime.prompt_submitted` have the same placeholders, and `/workspace` in
  place of the working directory.
- A `dev.qory.run.log` stderr line that Forager writes for a failure after
  `dev.qory.session.started` has the same placeholders: the session's line, such as
  for a failed start of the wall, and the setup runner's line when it cannot start
  or wait for a setup command inside the wall. A setup command's output keeps its
  paths.

Every other member of a runtime event, such as a tool's input and output, and the
runtime's output in `dev.qory.run.log` keep their paths as the agent wrote them.

The session reports the host name, the directories on the machine, the command and the
arguments as the session starts them, and the harness sources in one line per session,
to `OpenSpec.Report`, on stderr after `qory run: ` by default, with each value that
contains `qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_`
as its phrase and each forwarder's password as `qory-proxy-password`. For a Claude Code
session whose `dev.qory.session.started` has
`"args": ["--settings", "<run>/sessions/1/settings.json", "--add-dir", "<inputs>",
"-p", "Read <inputs>/issue.md and <home>/CLAUDE.md."]`, the line is:

```text
session 1 starts on this machine: host build-node-4, dir "/srv/work/app", home "/home/runner/.cache/qory/homes/app-1a2b", inputs "/srv/pool/runs/r1/in", command "/usr/local/bin/claude", args ["--settings" "/srv/qory/runs/r1/sessions/1/settings.json" "--add-dir" "/srv/pool/runs/r1/in" "-p" "Read /srv/pool/runs/r1/in/issue.md and /home/runner/.cache/qory/homes/app-1a2b/CLAUDE.md."], harness "https://git.example/example-org/harness#main" at 9f1e2d3a4b5c6d7e8f90a1b2c3d4e5f60718293a
```

A run without a run key has the values of the machine in its events, and no such line.

**Where the run and its setup ran.** `dev.qory.run.started` contains `machine` and
`setup` when the caller passes them. `machine` is the adapter that made the machine the
run was opened on, such as `aws-ec2`, or `none` when no adapter made it: 1 to 64 of
`a-z`, `0-9` and `-`, the first a letter. `setup` is where the run's setup commands
run, or would run if it had any: `outside`, in a container apart from the agent's, or
`inside`, in the agent's container before the runtime starts. A run that has nowhere to
run setup commands has no `setup`.
Forager checks both values before the run request
and refuses any other, and the gateway passes both as the session sent them. Neither
member selects or changes a policy.

```json
{"opened_by": "run", "forager_version": "0.7.0", "host": "build-node-4", "wall": "docker", "machine": "aws-ec2", "setup": "outside"}
```

**The harness of a session.** `dev.qory.session.started` contains `harness` when the
caller passes it: the harness sources the session's compose used, one object per source,
each with `source`, the source as it is configured, and `commit`, the full commit id
compose used, 40 or 64 hexadecimal characters, in lower case. A `source` that contains
`qak_`, `qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` in any
case is `(a value that contains an access key secret)` in its place, `(a value that
contains a run key)` when it contains `qrk_` and no `qak_`, `(a value that contains a
run code)` when it contains `qecr_` and neither of the others, or `(a value that
contains an enrolment code)` when it contains `qecn_`, `qecp_`, `qecg_`, `qeci_`,
`qecd_` or `qecm_` and none of the others, as are `dir`, `command`, an argument,
`runtime_version` and a name of `setup_commands`. Forager changes nothing else in them.
The list is never empty; a caller that passes no source leaves `harness` out, and a run
with a run key has none (§The events, A run with a run key).

```json
"harness": [{"source": "https://git.example/example-org/harness#main",
             "commit": "9f1e2d3a4b5c6d7e8f90a1b2c3d4e5f60718293a"}]
```

**A session with no runtime.** `dev.qory.session.started` contains `bare`, `true`, when
the caller starts the session with no runtime: `session.SessionSpec.Runtime` is nil, and
`runtime` is the command's base name. Otherwise `bare` is absent, and it is never
`false`. A session whose runtime the caller sets has no `bare`, even a bare runtime
such as the one a name with no descriptor resolves to. The command may still be an
agent, because Forager does not inspect it.

**How a session ends.** Every `dev.qory.session.exited` contains `session`, `state`,
`exit_code` and `duration_ms`, from the session's `dev.qory.session.started`. The
runtime's exit decides the state: `succeeded` on exit status 0, with no `reason` and no
`signal`; `failed` on any other exit status or a signal, with no `reason`; `cancelled`
with `reason` `timeout`, the run's time limit, or `interrupted`, a stop from where the
run was started; `paused` with `reason` `model_key_limit` or `model_key_switch`, and
`failed` with `reason` `model_key_unauthorized`, a stop after the gateway's answer to a
batch had `stop` with that reason (§The gateway's link, A stop in a batch's answer);
each whatever the exit status or signal. A refused join is `failed` with
`exit_code` `-1`, `duration_ms` `0` and the refusal's code as `reason`, one of the codes
the session sets, `refusal.Decides`, such as `placeholder_conflict` or
`mount_mode_conflict`. A failure at the join after `dev.qory.session.started` and before
the runtime starts, such as an image fetch or a wall's start that fails, is `failed`
with `exit_code` `-1` and no `reason`, or the refusal's code as `reason` when the wall
or the check of the image refused with one, such as `image_user_root`, an image whose
user is root, `image_missing`, an image its registry does not have, or
`image_access_denied`, `image_rate_limited` and `image_registry_unreachable`, the check
or the engine's pull of an image that its registry refused, rate-limited or did not reach (§Images, An image
pulled through the gateway). A failure
with no `reason` has the error's text as a `dev.qory.run.log` of the session, with
`stream: stderr` and its `session`, before its `dev.qory.session.exited`, so the
record contains why the session did not start. A failure in the image or the wall step
has the step's `step` on that line too, and the step's `dev.qory.run.step_exited`
comes between the line and the `dev.qory.session.exited` (Steps, above). When the gateway ends the run while a join is
open, the gateway writes that session's `dev.qory.session.exited` first, with the
`state`, the `reason` and the `exit_code` `-1` of its `dev.qory.run.exited`, then the
`dev.qory.run.exited` (§The gateway's link, The end of a run at the gateway). The resend
of a record that ends with `gateway_lost` writes one for an open session the same way,
`failed` with `exit_code` `-1`, and so does the session in its record of the gateway's
`410`. Such a `dev.qory.session.exited` has `exit_code` `-1` and no `signal`, as a
refused join has, and its `reason` is the run's, an open code as the `reason` of a
`dev.qory.run.exited` is: with no exit status of the runtime, the rules of the runtime's
exit do not apply. So every `dev.qory.session.started` of a run's stream has its
`dev.qory.session.exited` before the run's `dev.qory.run.exited`. The schema states the
rules of the runtime's exit; `link-batch.schema.json` states the reasons a session
writes; the gateway checks the rest.

**The measure of the enclosure.** Behind a wall, the `dev.qory.session.exited` of a
runtime that exited has the enclosure's peak memory and CPU time, as measured inside the
enclosure; not for limits or billing. They help an instance admin size machine types:

| Member | Value |
|---|---|
| `peak_memory_bytes` | an integer from 0 to 2^53-1: `memory.peak` of the enclosure's cgroup v2, in bytes |
| `cpu_time_ms` | an integer from 0 to 2^53-1: `usage_usec` of `cpu.stat` of the enclosure's cgroup v2, divided by 1000 and rounded down |

The helper's `exec` (§The wall, Names unset inside) reads them inside the enclosure once
the runtime exits, and sends them to the session's socket as one record of the source
`measure` (`record.schema.json`). It reads them only when `/sys/fs/cgroup/memory.max`
exists, which leaves out cgroup v1, a host's root cgroup and a host's cgroup seen
without a cgroup namespace. Each is absent, apart from the other, when it could not be
read, never 0 in its place, and absent when it is over 2^53-1, so every JSON reader
reads it exactly. The values cover the agent's container: the session's setup commands,
which run inside it before the runtime (§The wall, Setup inside the wall), the runtime and every process it
starts; with nested Docker they cover the daemon and the containers the agent starts
too. Only the setup container and the host steps are outside. Which record counts: the session reads
`measure` records only from the socket it opens for the runtime's launch, which the
setup container and the host steps do not reach, and when that socket received more
than one before the session drained it, the last one received counts. Any process of
the launch can send one, so the values are as trustworthy as the enclosure. A run
without a wall, a refused join, a failure before the runtime starts and a session that
was open when the run ended have neither: an event with `exit_code` `-1` and no
`signal` that has either fails the schema.

**A session's transcript.** For a runtime whose descriptor has `resume` (§The
descriptor), the session sends the file in which the runtime writes its session, the
transcript, as `dev.qory.session.transcript` events. A continuation of a paused run
reads it to resume the runtime's session on another machine (§The run API, The
transcript of a paused run). The session takes the file's path from the hook input
member that `resume.path_from` is set to, Claude Code's `transcript_path`. Until a hook
input contains it, or for a descriptor with no `resume.path_from`, such as Codex's, the
session uses `resume.path`, with `{session_id}` replaced by
`session_id` of `dev.qory.runtime.started` and `{cwd_slug}` by the runtime's working
directory with every character other than an ASCII letter or digit replaced by `-`:
`/workspace` becomes `-workspace`. A `resume.prefix` that starts with `~/` lies under the
runtime's home, and an absolute one, such as `/var/lib/qory-codex-home/sessions/`, is
that path whatever the home; `path` in `dev.qory.session.transcript` starts the same
way. A `resume.prefix` that starts with `${<home_var>}/` lies below the value of the
descriptor's `resume.home_var` in the launch's environment, the one the runtime gets,
such as `CODEX_HOME`, which a composer sets as a fixed value of the launch:
`${CODEX_HOME}/sessions/` with `CODEX_HOME=/var/lib/qory-codex-home` is
`/var/lib/qory-codex-home/sessions/`. From there on the session reads it as that
absolute prefix, with a wall or without one, and `path` in
`dev.qory.session.transcript` is the absolute path the runtime writes. When the value is
not set, is empty, is no absolute path in its shortest form, has a `.` or `..` name, is
no UTF-8, or has a space, a character that is not printable, `*`, `$`, `{`, `}`, a
comma or a double quote, the session starts the runtime without
the descriptor's `resume.args`, sends no transcript and writes one line, `Set CODEX_HOME
to an absolute path in UTF-8 in the launch's environment, with no . or .. name, no // or
/ at its end, and no space, non-printable character, *, $, {, }, comma or double quote.
A continuation of this run starts the runtime without a resume: CODEX_HOME is not set,
so resume.prefix ${CODEX_HOME}/sessions/ has no value`, or `CODEX_HOME is empty`, or
`CODEX_HOME is "<value>"` with at most the value's first 256 bytes; with a restored
transcript, a line before it reports that the restore failed. The session reads no path outside `resume.prefix` or
with a `..` segment, and no file over 67108864 bytes (64 MiB), with a wall or without
one. Without a wall it reaches `resume.prefix`, under the runtime's home or at its
absolute path, through any symbolic link, such as a `~/.claude/projects` that is a
link, and reads no path with a symbolic link among the names below `resume.prefix`. The session that restored a paused
run's transcript reads `resume.path` instead, under the paused run's slug (§The run API,
The transcript of a paused run).

A `resume.path` with a `*`, such as Codex's
`${CODEX_HOME}/sessions/*/*/*/rollout-*-{session_id}.jsonl`, is a pattern. At each read
until one file matches, the session searches below `resume.prefix` for the file whose
names match the pattern's, with `{session_id}` replaced: a `*` matches any characters
other than `/` inside one name, and never a whole `.` or `..`. The search follows no
symbolic link below `resume.prefix`, skips a directory it cannot read, and tries again at
the next read when no file matches. Behind a wall it lists at most 10000 entries, since
the agent makes them; without a wall it lists every entry. The session sends nothing and
writes one line when:

- more than one file matches: `Keep one transcript of the runtime's session at <pattern>.
  A continuation of this run starts the runtime without a resume: more than one file
  matches it, so the session reads none of them`;
- a walled search lists more than 10000 entries: `Keep at most 10000 entries in the
  directories below <prefix> that the transcript's pattern reaches`;
- the path of the file that matches contains one of the run's secrets, a character that
  is not printable, such as a newline, or is no UTF-8, since the path goes out in
  `dev.qory.session.transcript`; the line does not contain the path;
- that path is over 1022 bytes after `~/` or `/`;
- no file matches when the runtime exits, behind a wall: `Check that the runtime writes
  its transcript at <pattern>. A continuation of this run starts the runtime without a
  resume: no file matches, so the session sent no transcript`.

Each line the session writes about a transcript is one `dev.qory.run.log` line of the
session, with `stream: stderr`, of the form `<fix>. A continuation of this run starts
the runtime without a resume: <cause>`: the fix comes first. After such a line the
session sends no more of the transcript.

Behind a wall, the session reads the transcript in the session's transcript directory,
`transcripts/<n>/` in the run directory, which it makes, mode `0700`, before the
runtime starts. A runtime gets the directory when its descriptor has `resume`, its
`resume.prefix` is not the home itself, and its `resume.path` has no empty, `.` or `..`
name below `resume.prefix`. The wall binds the directory writable at `resume.prefix` below the
home of the agent's user inside, or at an absolute `resume.prefix` itself. For `docker`
that home is `HOME` of the launch's environment, else `HOME` of the image's, else the
home in the image's `/etc/passwd` of the user the container starts as, else `/`. That user is the wall's user, or root with
nested Docker: the engine sets root's `HOME`, and the helper keeps it when it starts the
agent as the wall's user. A home where that place is, contains or lies inside a mount's
place inside fails the session. Before the wall binds the directory it checks that the
agent can write it, and binds nothing when:

- the bind's place is or lies inside `/qory`, where the wall mounts its helper, hooks
  and bundle, with the fix `Set HOME to a directory where the transcript's place lies
  outside /qory`, or for an absolute `resume.prefix` `Set resume.prefix, or the value of
  its resume.home_var, to a path outside /qory`;
- the wall's user is a name, or a uid other than the session's, since the directory is
  mode `0700` and the session's uid's;
- a directory from `/` down to the bind's place is a symbolic link or no directory in
  the image, since the engine follows a link inside the image and the bind could land
  inside another mount;
- a directory above the bind's place does not let the agent's uid and gid search it in
  the image, such as `/root`, mode `0700`, for nested Docker under an image that sets no
  `HOME`.

The session then starts the runtime without the descriptor's `resume.args`, sends no
transcript and writes one line, such as `Set HOME in the image to a directory that uid
1000 can reach, or let it search "/root". A continuation of this run starts the runtime
without a resume: "/root" has mode 0700 and owner 0:0 in the image, so the agent,
1000:1000, cannot reach the transcript directory below it`. The `args` of the session's
`dev.qory.session.started`, written before the check, list them all the same; with a
restored transcript a second line reports that the restore failed (§The run API, The
transcript of a paused run). The wall makes each directory between the home and the
bind's place that the image does not have, such as `~/.claude`, mode `0700` and owned by
the agent's uid and gid, before the agent's container starts, except for an absolute
prefix, whose missing parents the engine makes owned by root. The session reads one path
in the directory, the part of `resume.path` below `resume.prefix`, such as
`<slug>/<session id>.jsonl` for Claude Code, with `<slug>` from the working directory
inside, or the one file a pattern matches, and ignores `resume.path_from`. It takes the session id from the first hook input
with the member `resume.session_id_from`, `session_id` by default, or
`dev.qory.runtime.started` with `session_id`, and reads only under an id of 1 to 128
ASCII letters, digits, `-` or `_` that starts with a letter or digit,
`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`, such as `5d0c6a51-3b2e-4f7a-9c1d-8e6f4a2b0c37` or
`Thread_7Kx`: no `/`, `.`, `*`, NUL or newline. It opens the file
with no symbolic link among its names and without waiting for a writer, and reads it
only when it is a regular file with one link and at most 67108864 bytes (64 MiB). A
session id of another shape, or any other file, sends nothing of it and writes one
line: `Use a runtime whose session ids are 1 to 128 letters, digits, - or _, starting
with a letter or digit. A continuation of this run starts the runtime without a resume:
the runtime's session id "<id>" has another shape, so the session reads no transcript`,
with at most the id's first 64 bytes, quoted, or `<fix>. A continuation of this run
starts the runtime without a resume: the session reads no transcript at <path>:
<cause>`. On a case-insensitive folder, such as macOS APFS by default, two ids that
differ only in letter case map to one file. So the session also reads nothing under an id
that equals, in all but case, another session id that a walled session of the run took,
or the id of a file below `resume.prefix` that `resume.path` matches, and writes one
line: `Use session ids that differ by more than letter case. Id "<id>" matches transcript
"<path>" in all but case.`, with at most the path's first 256 bytes. It checks on every
host, by listing the directories whose name has `{session_id}`, at most 10000 entries;
a search that lists more, or fails, reads nothing too, with one line. A file that does not exist yet is read
once it exists; one that still does not exist when the runtime exits writes `Check that
the runtime writes its transcript at <path>. A continuation of this run starts the
runtime without a resume: the file does not exist, so the session sent no transcript`.

An absolute `resume.prefix`, a resolved `${<home_var>}/` one among them, inside the
place inside of a writable mount, its `Target` or else its path (§The wall), gets no
transcript directory and no bind: the session
reads the transcript, and writes a restored one, at the matching path in the innermost
such mount on the machine, under the same rules as in the transcript directory. A
restored transcript is created for the session's uid, so a runtime that runs as another
uid cannot append to it. When the innermost mount whose place contains it is read-only,
the session starts the runtime without the descriptor's `resume.args`, sends no
transcript and writes one line, such as `Show resume.prefix in a writable mount, or use
a descriptor whose resume.prefix lies outside read-only mounts. A continuation of this
run starts the runtime without a resume: resume.prefix
/var/lib/qory-codex-home/sessions/ lies inside the mount /srv/runs/r1/codex-home, shown
at /var/lib/qory-codex-home, read-only, so the runtime cannot write its transcript
there`; with a restored
transcript, a line before it reports that the restore failed. A mount whose place
inside lies inside an absolute `resume.prefix` fails the session.

The session reads the bytes the runtime appends, once a second, and sends whole lines;
the part of a line after the last newline waits for the rest of the line. It reads the
file once more to its end before it writes `dev.qory.session.exited`. A line over
8388608 bytes (8 MiB), with its newline or without it, writes `Keep each line of the
transcript at most 8388608 bytes (8 MiB). A continuation of this run starts the runtime
without a resume: a line of the transcript <path> is longer, so the session sends no
more of it`, after the lines before it. It masks each line whole, as a
`dev.qory.run.log` chunk is masked, a hidden harness's `[harness text: <path>]` included
(§The record files), then cuts the masked lines into chunks of at most 32768 bytes
(32 KiB). `offset` is the position of a chunk's first byte in the masked file. The
transcript is the run's chunks of one path in sequence order, and a gap in `offset`
means the file cannot be restored. Each run's chunks start at offset 0 and cover the
whole file: a continuation sends the lines it restored again, then the lines the runtime
appends, so a continuation of a continuation reads the chunks of one run, never of a
chain. When the file becomes shorter than the bytes already read, the session sends no
more of it and writes `Let the runtime only append to its transcript. A continuation of
this run starts the runtime without a resume: the transcript <path> became shorter than
the <n> bytes read`.

**Writes to a target.** `dev.qory.run.target_write` records a write the run sent to a
place in another system, its target, and whether the write took effect. The gateway
writes it for a request the proxy reads: one to a host `dev.qory.run.policy_applied`
lists as `terminated` (§Limits), or a plain request. One kind of request counts as a
write, a git push over HTTP: a `POST` whose path ends in `/git-receive-pack`. A push
through a tunnel the proxy does not terminate has no event, since the proxy does not
read it. Each write has two events with the same `request_id`, the
`request_id` of the request's `dev.qory.run.egress`:

1. `started`, when the proxy sends the request to the system, before the request's
   `dev.qory.run.egress`.
2. Its end, once:
   - `changed`: the system reported the write done, in part or whole. For a git push,
     the report status in the answer has `unpack ok` and `ok` for at least one ref. A
     push with some refs `ok` and some `ng` is `changed`.
   - `refused`: the system reported the write not done. For a git push, the answer's
     status is `4xx`, or the report status has an unpack error, or `ng` for every ref.
   - `cut`: the write ended with no report the gateway could read. The transport
     failed, the answer's status is `5xx` or another status that is not `200` and not
     `4xx`, the answer ended before its report, the answer is a fatal error (side-band
     3, or an `ERR` line), the answer is not a report (§The events, Reading a git push's
     answer), or the run ended during the write. The system may have applied the
     write.

`system` is the request's host, as in `dev.qory.run.egress`, without the port. `path` is
the request's path, decoded, or as sent when it has an encoded slash, backslash, dot or
percent sign, a backslash, an empty segment or a dot segment, without
`/git-receive-pack` at its end, without its leading
and trailing slash and without a `.git` at its end. For a push to
`https://git.example/example-org/app.git`, `system` is `git.example` and `path` is
`example-org/app`: the `forge` and `repository` labels qory gives a run whose origin
remote is that URL. A `system` or a `path` that contains `qak_`, `qrk_`, `qecr_`,
`qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_` in any case is a phrase in its
place, as in `dev.qory.run.egress`. No event contains a ref, a commit or the system's
message.

When the run ends at the gateway, the gateway closes the run's proxy, then writes `cut`
for each write still open, then `dev.qory.run.exited`, so every `started` has its end
before `dev.qory.run.exited`. When the session closes the run, the gateway writes `cut`
for each write still open before the events of the batch that has the session's
`dev.qory.run.exited` or `dev.qory.run.refused`. A write that ends after that point has no
further event. When the gateway stops during a write, the write may have no end in the
record (§The server, After Forager stops unexpectedly): a receiver reads a `started`
with no end in a run that ended as `cut`.

**Reading a git push's answer.** The gateway reads a copy of the answer's bytes as the
proxy passes them on to the session, and changes, delays and holds back none of them.
The answer is a sequence of pkt-lines (four hex digits of length, then the data). With
side-band or side-band-64k, which the first pkt-line's first byte shows, band 1 contains
the report status, itself in pkt-lines, band 2 progress, which is skipped, and band
3 a fatal error. The report is `unpack ok` or `unpack <error>`, then `ok <ref>` or
`ng <ref> <reason>` per ref, with `option` lines anywhere after the unpack line under report-status-v2,
then a flush. An answer with a `Content-Encoding` other than `identity`, a pkt-line
with a length of 1 to 3 or over 65520, a length that is not hex, a report line of
another form, a report with no ref, or a report not complete within the first 4 MiB of
the answer (4194304 bytes) ends the write `cut`. The gateway keeps at
most one pkt-line's first bytes and its counters per write, whatever the answer's size.

**Ends of connections.** `dev.qory.run.egress_ended` records the end of a connection or
a request whose `dev.qory.run.egress` has `outcome: connected`: the bytes each way and
how long it lasted. The gateway writes one for each such record it writes, of the run's
proxy, the stack proxy, the push proxy and the route to the run API, with the record's
`request_id`. A refused connection, a failed dial and the session's records of the route
to `host.qory.invalid` get none.

- `sent_bytes`: the bytes the session sent toward the host. Through a tunnel, every byte
  after the `CONNECT`; in a request, its body.
- `received_bytes`: the bytes that came back to the session. Through a tunnel, every
  byte relayed back; in a request, the answer's body as the session got it, with each
  credential's value replaced.
- `duration_ms`: milliseconds from the proxy's read of the `CONNECT` or the request to
  the end.
- `state`: `closed` when the connection closed or the answer to the session ended.
  `cut` when the transport or a copy failed, or the gateway closed the connection: at
  the run's end, at a reload, at the gateway's stop, or, on the stack proxy, at the
  run's first join. The counts are those until then.

No count contains headers. A tunnel's counts contain its TLS bytes; a request on a host
the proxy terminates counts its body alone.

When the run ends at the gateway, the gateway closes the run's proxy, then writes `cut`
with the bytes so far for each connection still open, then `dev.qory.run.exited`. When
the session closes the run, the gateway does the same before the events of the batch
that has the session's `dev.qory.run.exited` or `dev.qory.run.refused`; a connection
recorded after that point gets its `cut` right after its record. A gateway that stops
and keeps its runs (§The gateway's link, A restart) writes `cut` the same way for each
run. A lost gateway writes no end: read a connected `dev.qory.run.egress` with no end as
unknown, never as zero.

**How a run ends.** Every `dev.qory.run.exited` contains `state`, how the run ended:
`succeeded`, the run ended well; `failed`, it ended badly; `cancelled`, it was stopped
before it said how it went; `paused`, it stopped at the model key limit, or to continue
on another model key, and a continuation of the run can resume it. The close writes the state the caller gives, any
of the four, `paused` only with `model_key_limit` or `model_key_switch`. A run its starter ends with an outcome has that outcome. `exit_code` is the run's
exit code: the last session's `exit_code`, `124` when the run's time limit was reached,
and `-1` when no session ran. `duration_ms` counts from `dev.qory.run.started`, so it
includes the host work.

`reason` is why the run ended, when the close's outcome has one, when the run ended
without a close, or the reason the run's starter gave. It is an open code: a lower-case
letter, then lower-case letters, digits and `_`, up to 64 characters,
`^[a-z][a-z0-9_]{0,63}$`. The pattern is anchored at both ends; a receiver in another
language anchors to the absolute end, such as `\z` (`\Z` in Python's `re`). Forager's
codes are reserved: `timeout`, `interrupted`, `no_session`, `model_key_limit`,
`model_key_switch`, `model_key_unauthorized`, `stopped`, `session_lost`, `gateway_lost`, `batch_refused` and `run_closed`; and so are
seven old names, which Forager never writes, kept so that records written before still
validate: `quiet`, `credential_expired`, `credential_check_unreachable`,
`credential_check_invalid`, `run_ended_at_issuer`, `issuer_unreachable` and
`issuer_answer_invalid`. A `dev.qory.run.exited` with the old `quiet` contains
`quiet_seconds`, and no other does. Any other code is the starter's, carried as given,
and a receiver shows a code outside its list as it is. A starter's reason that equals a
reserved code is dropped, its outcome kept: the run has no reason, but for a `cancelled`
run, whose reason is then `stopped`, as when its starter gave none (§The gateway's link,
The end member). The close writes `timeout`, `interrupted`, `no_session`,
`model_key_limit`, `model_key_switch` and `model_key_unauthorized`, the resend of a record writes `gateway_lost` (§The server), and the
gateway writes the others, on a session's run on its link. The close writes
`model_key_limit` when its caller passes it: qory closes a run whose last session ended
with `model_key_limit` after the run's host work, such as its `push` step, `paused` with
the last session's `exit_code`. Qory Apiary reads `paused` as a pause of the run,
never as a person's cancel: the run's work is kept, and a continuation of the run can
resume its runtime session (§The run API, The transcript of a paused run). qory closes a
run whose last session ended with `model_key_switch` the same way, `paused`, and
Qory Apiary continues the run on a usable key, or once the renewal of a key returns a
value; it closes a run whose last session ended with `model_key_unauthorized` `failed`,
and the run has no continuation (§Credentials, Keys out after a 401).
`(*session.Run).Close` returns an error for `model_key_limit` or `model_key_switch` with
a state other than `paused`, for `model_key_unauthorized` with a state other than
`failed`, for `paused` with no reason or another reason, for any of the three in a run
with no join, or when the last session's `dev.qory.session.exited` has another reason, and the gateway returns
`400` `invalid_request` to a batch with such a `dev.qory.run.exited`. The close writes
`image_missing`, `image_user_root`, `image_access_denied`, `image_rate_limited` or
`image_registry_unreachable`, refusal codes of `refusal.Decides`, when its caller gives
one: after `(*session.Run).FetchImage` returned that refusal, `failed` with `exit_code`
`-1`, in a run with no join, so Qory Apiary can tell a missing image, an image whose
user is root, an image the run's credentials may not pull, a rate limit and an
unreachable registry from another failure. qory closes a run with no join whose workflow
is not in the harness with `workflow_not_in_harness`, `failed` with `exit_code` `-1`. A
read run is a run whose workspace qory binds read-only for the agent,
`SessionSpec.WorkspaceReadOnly`. qory closes a read run with no join that has no wall
with `read_needs_wall`, a read run whose setup is set to run inside the agent's
container with `read_needs_setup_outside`, and a read run whose setup container could
not be removed with `read_needs_setup_removed`, each `failed` with `exit_code` `-1`. qory
closes a run with no join whose access is not read and that has no wall with
`write_needs_wall`, `failed` with `exit_code` `-1`. The close writes a starter's reason
when its caller gives one, and the gateway accepts it only `failed`, before or after the
gateway numbered a join of the run. When qory knows the cause, it closes a failed run
with one of its end codes, listed in `$defs/end_codes` of integrations'
`contracts/run/v1/outcome.schema.json`, whether or not a session joined it, as it sets
the code in the starter's outcome (§The server, The outcome). The gateway returns `400`
`invalid_request` to a batch with a `dev.qory.run.exited` with a starter's reason and
another state, and ends the run `failed` with `batch_refused`. `(*session.Run).Close`
returns an error for each of the ten codes with another state or exit code, or after
a join, and the gateway returns `400` `invalid_request` to a batch with such a
`dev.qory.run.exited` and ends the run `failed` with `batch_refused`. The state of each
of Forager's endings:

| Ending | `state` | `reason` |
|---|---|---|
| the run's starter ended the run with an outcome | that outcome | the starter's reason, or none |
| the run's starter ended the run with no outcome | `cancelled` | `stopped` |
| the run's time limit was reached, during the host work or a session, whose runtime the session stopped; `exit_code` is `124` | `cancelled` | `timeout` |
| the run was stopped from where it was started (a Ctrl-C) before its close; `exit_code` is the last session's, `-1` when no session ran | `cancelled` | `interrupted` |
| the run's last session ended with `model_key_limit`, because the run's proxy passed a model provider's limit refusal to it, or the gateway's `429` when every model key of the session's group is at its provider's limit or at its Use up to percentage, and the run's caller closed the run after its host work; `exit_code` is the last session's | `paused` | `model_key_limit` |
| the run's last session ended with `model_key_switch`, because the model provider returned `401` for a key of the session's group and a key of the group is usable or has its renewal pending, and the run's caller closed the run after its host work; `exit_code` is the last session's | `paused` | `model_key_switch` |
| the run's last session ended with `model_key_unauthorized`, because every key of the session's group is out and a `401` of the model provider took at least one out, and the run's caller closed the run after its host work; `exit_code` is the last session's | `failed` | `model_key_unauthorized` |
| the run was closed `failed` with no join and no reason, after its host work failed, such as a fetch or a compose; `exit_code` is `-1` | `failed` | `no_session` |
| the run was closed with no join, after the fetch of the run's image found that its registry, or the registry's mirror, does not have it; `exit_code` is `-1` | `failed` | `image_missing` |
| the run was closed with no join, after the fetch of the run's image found that its user is root; `exit_code` is `-1` | `failed` | `image_user_root` |
| the run was closed with no join, after the check or the engine's pull of the run's image got 401 or 403 from its registry, its token realm or the run's proxy; `exit_code` is `-1` | `failed` | `image_access_denied` |
| the run was closed with no join, after the check or the engine's pull of the run's image got 429 from its registry, its token realm or the run's proxy; `exit_code` is `-1` | `failed` | `image_rate_limited` |
| the run was closed with no join, after the check or the engine's pull of the run's image did not reach its registry or token realm; `exit_code` is `-1` | `failed` | `image_registry_unreachable` |
| the run was closed with no join, by qory, because the run's workflow is not in the harness; `exit_code` is `-1` | `failed` | `workflow_not_in_harness` |
| the run was closed with no join, by qory, because the run is a read run and has no wall; `exit_code` is `-1` | `failed` | `read_needs_wall` |
| the run was closed with no join, by qory, because the run is a read run and its setup is set to run inside the agent's container; `exit_code` is `-1` | `failed` | `read_needs_setup_outside` |
| the run was closed with no join, by qory, because the run is a read run and its setup container could not be removed; `exit_code` is `-1` | `failed` | `read_needs_setup_removed` |
| the run's access is not read, so the agent may change the checkout, and the machine has no wall, so the agent would run as the machine's user; qory closed the run before any session joined; `exit_code` is `-1` | `failed` | `write_needs_wall` |
| the gateway heard nothing from the session for 3 × its heartbeat interval | `failed` | `session_lost` |
| the gateway was lost before the run's exit was recorded, because Forager died; written when the record is sent again, `duration_ms` to the last event recorded | `failed` | `gateway_lost` |
| the gateway refused a batch from the run's session (§The gateway's link) | `failed` | `batch_refused` |

Only a `dev.qory.run.exited` with the starter's reason `outputs_invalid` may contain
`outputs`: the names of the run's outputs that failed qory's check, each missing or not
matching its type, 1 to 32, each once, each an artifact type's name,
`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`, up to 64 characters. The close writes them from
`(*session.Run).CloseWithOutputs`, and the gateway from the starter's outcome.

A `dev.qory.run.exited` may contain `fault`: the harness module that wrote the fault on
which qory closed the run, the same `fault` as in integrations'
`contracts/run/v1/outcome.schema.json`. It has two members, both required:

- `module`: the module's name, such as `core`, 1 to 64 characters. Qory Apiary writes
  it only to its logs and diagnostics.
- `from`: where the module comes from. `qory`: the module comes from
  github.com/qoryai/harness, or for `core` and the modules of a base stack, the base
  stack does; also a module name that qory's compose does not list. `workspace`: any
  other module. Qory Apiary uses it to tell a defect in Qory from a defect in the
  workspace.

The close writes `fault` from `(*session.Run).CloseWithFault`, and refuses a fault the
schema refuses. The gateway never writes it.

`stopped` is written only when the starter gave no outcome. On a session's run the
session records, only in the session's record, how the gateway's `410` says the run
ended: its `state` and `reason`; a `410` without a `state`, `run_closed` among them, the
gateway's `410` to a run that had already ended there, is recorded as `failed` with its
code as the reason (§The gateway's link, The end of a run at the gateway). `run_closed`
is in no record but the session's. A session's run always contains `exit_code`: the
run's exit code, and `-1` with `gateway_lost` and in every `dev.qory.run.exited` the
gateway writes for it, since no exit status was recorded. In the session's record of the
gateway's `410` it is the last session's: `-1` when a session was open at the `410`,
since that session's `dev.qory.session.exited` has the `410`'s state and reason and
`exit_code` `-1`, and the exit code of the last session that ended before otherwise.
Records written before may hold a `dev.qory.run.exited` with no `exit_code`, of a run
with no process.

`dev.qory.run.policy_applied` records where the policy comes from: `source` is `none`,
`config` or `fetched`; `url` is the server's run endpoint, `run.url`, that answered the
run configuration, and
`run_configuration` the server's digest of it as its header contained it, with
`fetched`, and with `config` or `none` when the run configuration has no
`security_policy`; `digest` is Forager's hex sha256 of the policy document's canonical
JSON, with `config` and `fetched`; `allow` and `deny` are the policy's two lists as
written, `deny` the hosts denied by name in either mode, `allow_first`, present when
it has an entry, the hosts allowed by name before `deny` in either mode, and when the node's policy
narrows a server's, the lists the narrowing computes (§The policy). Behind a separate
gateway, for a policy a session's `narrowing` narrows (§The gateway's link), `source` is
the source of the policy it narrows, `config` or `fetched`, with that policy's `url` and
`run_configuration`, and `digest` is the narrowed policy's; a narrowing of no policy has
`source` `config`, the narrowing coming from the session's configuration. `node_policy`,
present when the run has both a fetched policy and a policy the command passes, contains
its `digest`, `sha256=` and the lower-case hex SHA-256 of the RFC 8785 serialisation of
that `policy.schema.json` document, and its `paths`, when it has any, so the record
shows the path rules of the server's policy and of the node's; `ceiling_paths` lists
those of each ceiling a caller put the run's policy file under with
`gateway.Policy.Under`, by host, one object per ceiling that has any, fixed for the run.
`variables` lists the run's variables by name, never a value: each with the source whose
value the run applies and the values that lost, with their sources and why (§Variables,
the record of the variables).
`dev.qory.run.egress` records what becomes of the connection in `outcome`: `connected`,
the dial succeeded; `dial_failed`, allowed and the dial failed; `refused`, the policy,
the wall's guard or one of the run's limits denied it, or a reload closed it; no address the guard refuses is
dialled. An event that is one request, a plain one or one inside a terminated
connection, contains the proxy's `request_id` for it, and `status`, the status the host
or the tool returned, when one did. The record of a `CONNECT` contains one too.

The log is an event like the others. `bytes` is base64 of the chunk as the runtime
wrote it, terminal escapes included. A chunk of a session contains the session's number
as `session`; a chunk of the run's host work, before the first join, between joins,
or after the last join and before the close, contains no `session`, and the caller
writes it with `stream: stderr`. A chunk of
a step's host lines contains the step's number as `step` (Steps, above). On pipes
the runtime's standard output and standard error are chunked apart, `stream` is `stdout`
or `stderr`, and a chunk is cut at a line break or at 4096 bytes, whichever comes first,
at a byte and not at a character: a multibyte character may straddle two chunks, and the
concatenation, not a chunk, is text. On a pseudo-terminal `stream` is `terminal` and a
line break cuts nothing: a full-screen program redraws on every keypress, and cut at
line breaks its record is thousands of chunks of a few bytes. A terminal chunk is cut at
4096 bytes or once the runtime has written nothing for 50 ms after its last write,
whichever comes first, so one redraw is one chunk, and never inside a multibyte
character, so a chunk of UTF-8 output is text by itself. A stream that never pauses is
cut at 4096 bytes; what is buffered when the runtime exits is the last chunk.

A replay lays the redraws of a full-screen program over each other, which takes the
terminal's size, so the size is in the record. On a pseudo-terminal
`dev.qory.session.started` contains `terminal`, the columns and rows the runtime starts
on: Forager's terminal's when it has one, 80 by 24 otherwise. Every change after that is
one `dev.qory.run.resized` with the new size, at the sequence where it takes effect:
what the gap has buffered is cut before it, so the chunks before it were written to a
terminal of the old size and the chunks after it to one of the new. On pipes there is no
`terminal` and no resize.

## The record files

The run directory, `<id>/` in the runs directory (§Sequence step 2); in the checkout, the
compose keeps it out of git:

- `events.jsonl`: every event of the run, one per line, in sequence order,
  `dev.qory.run.registered` included when the server accepted the run's registration.
  The record of truth; the server's is a copy, without `dev.qory.run.registered`, which
  is never posted.
- `output.log`: the raw bytes of the run's output, the host work's and each session's,
  the concatenation of the `dev.qory.run.log` chunks in sequence order. Both files tail.
  `qory-proxy-password` replaces the password of each forwarder of the run, the
  session's in a run with no wall and the host proxy's in every run, and the base64 of
  `qory:qory-proxy-password` replaces the base64 of `qory:<password>`, in
  every `dev.qory.run.log` chunk and in every event the descriptor maps from an output
  or hook record.
- `sessions/<n>/`: a directory per session that started, `<n>` the session's number
  from the join answer; a join that writes no `dev.qory.session.started` has none.
  Behind a wall the enclosure binds the directory of the session that runs, read-only,
  and nothing else of the run directory but the session's transcript directory. It
  contains:
  - `output.log`: the bytes of the session's `dev.qory.run.log` chunks, those with its
    number as `session`, masked as the
    run's `output.log` is, so the session's terminal can be replayed from it alone.
  - `preparation.sh`: the script the runtime starts through, for a session with setup
    commands inside the wall (§The wall).
  - `settings.json`: the runtime's settings with Forager's hooks added, when hooks are
    installed.
  - `approve-key.sh` and the copies of the `--mcp-config`, `--agents` and
    system-prompt files: what Claude Code's preparation writes, when it writes them
    (§Sequence step 6, §The descriptor).
- `transcripts/<n>/`: behind a wall, the transcript directory of session `<n>` whose
  runtime has `resume`, mode `0700`, which the enclosure binds writable at
  `resume.prefix` inside. The agent writes it; the session reads the transcript there
  and writes a paused run's there (§The events, A session's transcript).
- `ca-bundle.pem`: the trusted bundle with the run's certificate, for every run with a
  certificate authority, walled or not, when the machine has a CA bundle; certificates
  only, never a key (§Credentials, Termination).
- `session-env.json`: without a wall, the environment of the last session's runtime,
  mode `0600`, which the close removes (§The wall, The session's environment file).
- `undelivered/`: the batches the server has not accepted, when there are any.
- `answered`: behind a separate gateway, an empty file the gateway writes before it
  answers a run request; a gateway that starts again keeps a record that holds it, and
  the run request that comes again is `409` `run_attached`.

Behind a separate gateway the gateway writes these files too, each mode `0600`, so the
gateway that starts again on the same directory can reopen the run (§The gateway's link,
A restart). The local link writes none of them.

- `request.json`: the members of the run request that set the run's wall, narrowing
  and images, written as the run opens: `version`, `wall`, and the session's
  `narrowing` and `images` when the request has them, `images.start` and
  `images.prefixes` included, each
  image reference without its user information (§The gateway's link, the run request's
  `images`). A reopened run so starts in the image its open started in.
- `ca.pem` and `ca.key`: the certificate and the private key of the run's certificate
  authority, for a run with one, written as the run opens. A reopen reads them only
  when the certificate's common name is `qory run <run id>` and the gateway's user owns
  `ca.key`.
- `given.jsonl`: the members of each `dev.qory.run.policy_applied` the gateway decided,
  one JSON object per line, as the event's data has them: shown names and values, never
  a credential's value.
- `joins.jsonl`: each join the gateway numbered, one JSON object per line, written
  before the join's answer: `session`, `accepted`, `passes`, `model`, `no_key` and,
  when the join asked for one, `model_provider_credential_name`. The build join's line
  has `build: true` and no `session`.
- `image-switch.json`: present once the run switched its image, written before the
  switch's answer: `{"version": 1, "ref": "registry.example/build/app@sha256:…",
  "build_over": true}`. A reopen starts the run in that image, without its build-only
  credential. A reopen that cannot read it fails for good.
- `model-key-limit`: present while the run's proxy has passed a model provider's limit
  refusal or a `401` to the session (§The gateway's link, A stop in a batch's answer):
  one JSON object, `{"version": 1, "groups": [{"group": "con_49cey7zrc2eb9qgn",
  "reason": "model_key_limit"}]}`, with each key group that passed since its last join
  or end of a session, by its `group` value, and the stop's reason once an answer to a
  batch had it. A reopen gives the stop to each group listed. A reopen reads any other
  content as no stop, removes the file and writes one `dev.qory.run.log` line.
- `held.jsonl`: the gateway's `dev.qory.run.egress`, `dev.qory.run.egress_ended` and
  `dev.qory.run.target_write` events that waited for
  `dev.qory.run.started` when the gateway stopped, one per line. The reopen reads it
  back and removes it.

The gateway removes every one of these files together: at the run's end, when the run's
open fails, when a reopen fails for good, and by the sweep below. `qory run resend`
removes them too once it writes the run's `dev.qory.run.exited`. `events.jsonl`,
`delivered.log`, `undelivered/` and the gateway's lock file, `gateway.lock`, stay with
the record until the record is removed. A record without `request.json` is not reopened,
and its requests get a `410` `run_closed`.

**The sweep.** A separate gateway removes the files of a reopen of each record whose run
it neither holds, opens nor reopens and whose `events.jsonl` has not changed for 15
minutes, at its start and every 10 minutes. A run opens from the arrival of its run
request until its run answer. It reads the records under its directory, or, with
`RunDir`, those in the directory `RunDir` makes each record in as
`<directory>/<run id>`. A live run's session sends a heartbeat at least every 300
seconds, so a live run's record changes within those 15 minutes. The sweep and a reopen
of the same run never run at once, and neither do the sweep and an open: the sweep skips
a run that is opening or reopening, and a request, a run request among them, that comes
while the sweep removes a record's files gets a `503` with no body. After the sweep, a
request of the run gets the `410` `run_closed` of a run that does not reopen, and a run
request of its run id gets the `409` `run_attached` of any record there.

**A hidden harness.** In a run whose harness is hidden, `[harness text: <path>]`
replaces the text of each file in a session's harness home, after the forwarders'
passwords are replaced, in every `dev.qory.run.log` chunk of the session, its setup
steps' included, and in every event the descriptor maps from an output or hook record.
`<path>` is the file's path relative to the home, such as `skills/implement/SKILL.md`,
without control characters and bidirectional marks, and with `"` and `\` escaped as in
a JSON string. Text is a file's once it matches at least 3 consecutive lines of the
file, with the whitespace at the start and the end of each line and the blank lines
left out, or at least 200 consecutive characters of it; text inside a JSON string
matches with its escapes decoded. The session reads the home's regular files as it
starts, and a change to the files after that changes nothing. A run with a hidden
harness fails at the join when its harness home contains a link. A file that contains
a zero byte is not masked, and the session reports it. A home, a directory or a file
that cannot be read, or a home over the limits of files and size, fails the join. qory
sets `OpenSpec.HarnessHidden` from `harness_hidden` in the run's documents; a run
where it is false has no replacement.

These are never matched: text wrapped to the terminal's width, a line with a
terminal's escape codes in it, text in another Unicode normalisation form, base64,
JSON inside a JSON string, text split across JSON strings, and the deltas of a stream
of messages. These are not masked: the `command` and `args` of
`dev.qory.session.started`; the failure line of a join that fails before the home is
read; the setup steps of a run whose setup runs `outside`; the lines of the host's
steps, which have no session number; the copy of the runtime's output that the session
writes to the caller's `Stdout` and `Stderr`; and the error the caller gets when a
join fails.

The gateway writes `events.jsonl`, with its `delivered.log` and `undelivered/` (§The
server, After Forager stops unexpectedly); the session writes `session.jsonl`, its
record, numbered by its sequence (§The gateway's link), and `output.log`. On one machine
they share a run directory when the gateway writes its record in the session's runs
directory. Behind a separate gateway each machine has a separate run directory. The
gateway's machine holds `events.jsonl`, `delivered.log` and `undelivered/` toward the
server. The session's machine holds `session.jsonl`, `output.log` and `sessions/`, its
mark, and its delivery state toward the gateway:

- `separate-gateway`: an empty file, the mark of a session's record behind a separate
  gateway, which the session writes as it creates `session.jsonl` and no other writer of
  a run directory writes. A run directory holds a session's record behind a separate
  gateway exactly when it holds this name as a regular file, whatever else it holds and
  wherever the directory is.

- `delivered.log`: what the gateway accepted of `session.jsonl`, a line per batch as the
  gateway's answer comes, the delivery id and the session's sequence of each event in
  it, and the one word `stopped` when an answer of the gateway's ended the run. The
  session creates it once the gateway opened the run.
- `undelivered/`: the session's batches the gateway has not accepted, when there are
  any.

The run key of a run behind a separate gateway is in no file of either directory: a
resend of the session's record takes it from its caller (§The gateway's link, Resending a
session's record).

`fixtures/run/<id>/` are such directories, recorded. Qory Apiary's CI replays them.

## The server

`server.schema.json`. The document the command passes to Forager, from the machine's
configuration: for `qory`, the `gateway.server` section of
`~/.config/qory/forager.yaml`, with the access key secret from the file descriptor
`--access-key-secret-fd <n>` names, else `QORY_ACCESS_KEY_SECRET`, else the file
`access-key-secret`. Forager is a client of the server defined here, its session a
client of its gateway's link (§The gateway's link), and of nothing else: it fetches the
server's configuration, registers each run at the run endpoint it defines and takes
from the answer the run's run configuration, the server's policy for the run, which the
node's narrows, and the run's variables, and posts its events to the URL it defines. A
server is Qory Apiary, or a plain receiver that implements this section: discovery,
the run endpoint and the events endpoint. The run endpoint is one small endpoint even
for a server with no policy, which answers every registration `{"version": 1}`.
Configuring one makes the run fail closed on the discovery fetch and on the
registration.

```yaml
version: 1
url: https://qory.example             # https, or http to a loopback address; scheme and host[:port] only
access_key_id: ak_f1xt0re000000000    # ak_ and 16 lower-case Crockford base32 characters
apiary_public_key:                    # the pin: the server's Ed25519 keys, one or more
  - {alg: ed25519, public_key: rcFAEfgtHFbZVqpPnXPYhYNhpgYEhSXg0Ixjjcdd2Mc}
```

`url` is the server's origin and nothing after it: no path, no query, no fragment.
Forager finds every endpoint through the configuration document under it.

**Via.** A keyed machine or a starter behind a gateway reaches the server through that
gateway's relay. Its server document then holds `via`, `server.schema.json`:

```yaml
via:
  url: https://gateway.example:8443     # https; scheme and host[:port] only
  ca_file: /etc/qory/gateway-ca.pem     # optional: the authorities, in place of the system's roots
  certificate_sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=   # optional: the pin
```

With `via` set, Forager sends every request to the server, the enrolment, discovery, the
registration and the outcome, to `via.url`'s origin with the target, the path and the
query, unchanged, discovery's absolute `run.url` rebased on it too. The gateway forwards
each to the server's origin and passes the answer back byte for byte, so the request's
signature and the answer's are the server's, as without `via`. `url` stays the server's,
so records and texts name the real server. A `via` connection is TLS 1.3 alone, and its
chain is always checked, for `via.url`'s host name, against the system's roots, or, when
`ca_file` is set, against the authorities of that file, which replace them;
`certificate_sha256`, optional, is the SHA-256 of the gateway certificate's DER
SubjectPublicKeyInfo in standard base64 with padding, 44 characters ending in `=`, and
with it only a certificate with that public key is accepted, its chain still checked.
The trust is never relaxed there, since a relayed registration's answer carries the run
key. The gateway a request is relayed through sees that run key, so `via` names a
gateway trusted at least as much as the run's gateway. `server.Via` holds the setting,
its `Transport` the trust, and `accesskey.EnrolmentRequest.PostVia` sends an enrolment
through it.

**The access key.** The access key authenticates Forager to the server. It is one
Ed25519 key, whose secret is one line: `qak_` and the 32-byte seed in base64url without
padding, 47 characters, from the system's random source; the prefix lets secret scanners
recognise it. The secret signs every request and is never sent, and the server stores
only the public key. The server assigns the access key its id, `ak_` and 16 lower-case
Crockford base32 characters, when the key enrols (Enrolment, below). The secret lives
outside this document and outside any repository, in the machine's configuration
directory, its environment or a file descriptor; it is never in a checkout and never in
an event. Forager leaves `QORY_ACCESS_KEY_SECRET`, `QORY_ACCESS_KEY_ID` and
`QORY_APIARY_PUBLIC_KEY` out of the environment of every program it starts: the
session, the tools, the credential adapters and the wall's `docker` commands, the one
that starts the agent's container included. The fixtures sign with the published fixture access key of
`fixtures/known-answers/keys.json`, under the id `ak_f1xt0re000000000`. `qory` refuses
its secret, and the fixture signing keys as a pin; a server refuses its public key at
enrolment, and the fixture signing keys as the server's key. A second fixture access
key, the seed being bytes 193 to 224, whose public key is
`dSnEVtk40rj-kPpsz5FtNGdwpkvLt7UyO2h6zeIM0Aw`, has its secret published in the
`accesskey` package's tests and in this repository's history, and every side refuses it
as it refuses the fixture access key. A fingerprint, of an access key's public key or
of the server's, is `base64url(SHA-256(raw public key)[:16])`, 22 characters. The
`accesskey` package decodes every base64url value it reads strictly: an access key
secret's seed, a public key, a fingerprint in an enrolment code, a signature and a
proof. A value with padding, a character of the standard alphabet (`+` or `/`), a line
break, non-zero bits after its last full byte, or the wrong length is refused.

**Nodes and instances.** An access key belongs to a node, `nd_`, a permanent machine
that runs one instance at a time, or to a node pool, `np_`, whose instances share the
access key, up to a limit the pool may set; each id is followed by 16 lower-case
Crockford base32 characters. A node or node pool belongs to one workspace, `ws_`
followed by 16 lower-case Crockford base32 characters, `^ws_[0-9a-hjkmnp-tv-z]{16}$`:
Qory Apiary's public id of the workspace, which is not the directory a run works in.
An instance is one running copy of `qory` with the access
key. Its instance id, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, is a signed line of every
request, for display, audit, per-instance events and the instance limit; authorisation
rests on the access key alone, and whoever holds the access key can claim any instance
id. `qory` generates `i_` and 16 bytes from the system's random source in lower-case
Crockford base32, 26 characters, and keeps the id in the file `instance-id`. It writes
two lines, each ended by a line feed: the id, and the lower-case hex HMAC-SHA256, keyed with `qory
instance-id v1`, of the machine's identity, `/etc/machine-id` on Linux, `IOPlatformUUID`
on macOS, else the host name, as machine-id(5) recommends, without the white space
around it. It reads the two lines with or without the final line feed. A file that is
not exactly two lines, whose first line is outside the pattern or contains an access
key secret, or whose second line is not this machine's hash, yields a new id, so a file
copied to another machine yields a new id there. The instance's
display name, the host name by default, is sent unsigned and serves display alone. A
registration from a new instance id beyond its node's limit is a signed `409`
`instance_limit`, and that run does not start; an instance counts while one of its runs
is live. For the server, a run is live from its accepted registration until its final
event, `dev.qory.run.exited`, or until it has no recent heartbeat: none within 3 × the
`interval_seconds` its registration announced. A heartbeat is as recent as its `time`,
corrected by the run's clock offset (the smallest arrival time less `time` over the
run's heartbeats), plus a tolerance of 300 seconds, and never more recent than its
arrival. So a backlog delivered late keeps no run live, and a clock that runs ahead
holds nothing live. A run behind a gateway counts from its attach (The attach, below):
its liveness follows the attach's `interval_seconds`, and before the attach the run is
lost at its run key's `attach_by`. The gateway's link judges a session by arrival alone (§The
gateway's link, Heartbeats and liveness): there, "the session lives" is not the
server's "live".

**The pin.** `apiary_public_key` lists the server's Ed25519 public keys, a list so the
server's key can rotate. Every answer of the server, to discovery, to the registration,
to a reload and to every delivery, is verified under the pin before its body or its
headers are read, and Forager takes keys from its pin alone. `qory` takes the pin
from `QORY_APIARY_PUBLIC_KEY`, the same list written as JSON, when the section has none,
and refuses to start when both are set; it takes `access_key_id` from
`QORY_ACCESS_KEY_ID` the same way. A run with a server and no pin is no run,
`apiary_public_key_missing`, decided before the first request.

**On every request** to the server:

| Header | Value |
|---|---|
| `User-Agent` | `qory-forager/<version>` |
| `X-Qory-Access-Key-Id` | the access key id |
| `X-Qory-Instance-Id` | the instance id |
| `X-Qory-Instance-Name` | the instance's display name, unsigned, for display alone |
| `X-Qory-Contract-Version` | the revision of this contract Forager implements, `1` |
| `X-Qory-Signature-Ed25519` | the Ed25519 signature of the request string under the access key secret, 64 bytes in base64url without padding |

**The request string** is lines joined by `\n`, with no newline after the last. It
starts with three lines: `qory-request-ed25519-v1`, the access key id and the instance
id, exactly as the headers contain them, an absent instance id as an empty line. Then:

- for a GET, the method in upper case; the request target exactly as sent, the path and
  then `?` and the query only when the query is non-empty, nothing decoded, reordered
  or normalised on either side; and the timestamp as sent in `X-Qory-Timestamp`, Unix
  seconds, UTC, a decimal integer. The server accepts the request when `|server now -
  timestamp| <= 300` seconds, in either direction.
- for a POST, `POST`; the request target exactly as sent; then the raw request body. A
  POST's signature covers its path and its body, so a body signed for one endpoint fails
  at every other. No timestamp line is signed on a POST: a replayed batch is a duplicate
  the receiver already discards by event id, and a registration, an attach and an
  outcome carry their `time` in the signed body, which the server holds to the same
  window as a GET's timestamp.

The signature covers the access key id, the instance id, and the method, the target and
the timestamp of a GET, or the method, the target and the body of a POST.
`User-Agent`, `Content-Type`, `X-Qory-Contract-Version`, `X-Qory-Instance-Name`,
`X-Qory-Delivery` and `X-Qory-Run-Configuration` are unsigned: the server takes every
authorisation decision from the signed lines and the body. Four known answers, under
the fixture access key secret and the instance id `i_gYKDhIWGh4iJiouMjY6PkA`, line by
line in `fixtures/known-answers/signatures.json`:

- the 115-byte message
  `qory-request-ed25519-v1\nak_f1xt0re000000000\ni_gYKDhIWGh4iJiouMjY6PkA\nGET\n/.well-known/qory-configuration\n1700000000`:
  `H9XeK0R-KWGvQNITRP01Fh9_62ATGKd7rTgehaIPjcYYM374LrKzswcmQRYO0m-2UHx6NJJxWT3rk0HL4sD_CQ`;
- the same with the target `/.well-known/qory-configuration?x=1`, 119 bytes:
  `XNhwjf5F3CaZENTcEE2J8U1eCk4dh0y0IdZdSMf6rJqdTZMN8lNq1a98GGIPiiVn3Mh0EPGEDFzRI12zMDMRBQ`;
- the registration of `fixtures/signed/register-valid.json`: `POST`, the target
  `/v1/runs` and, as the last line, the 274-byte body of
  `fixtures/known-answers/registration.json`, 357 bytes:
  `6IKFHBaK2bZgvqTdylVxM_G2Nueq2crrZ4PjVSE7LQ3MdkJt06YgxcIWBE9mEEwnThWwvMGKC130M1JhPJIqCQ`;
- a run API POST of session 3, as the gateway signs it (§The run API, What Qory Apiary
  gets): `POST`, the target
  `/v1/runs/0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f/verdict?session=3` and, as the last
  line, the body `{"verdict":"pass"}`, 156 bytes:
  `naCmULbsMBrCM14nS6gvbxF0UWGag9-3WCb6hO6EOL4kjaqXIG_bNOnk6_44UydyQMAJ10woN14QBLdilgYiCg`.

**A signed POST** is a batch, a run's registration, its attach, its outcome or a secrets
request. A batch, after [GitHub's model](https://docs.github.com/en/webhooks/webhook-events-and-payloads#delivery-headers):
one `POST` per batch to the events URL, with the headers above and:

| Header | Value |
|---|---|
| `Content-Type` | `application/cloudevents-batch+json` |
| `X-Qory-Delivery` | a UUID per batch. A retry of the same batch contains the same id, and an id is never used for other events: a batch cut again, after a restart or a resend, has a new id |
| `X-Qory-Run-Configuration` | the server's digest of the run configuration the run uses, `sha256=<hex>`, as the registration's answer or the last reload carried it; absent otherwise |

A run's registration is one `POST` to `run.url`, with the headers above and
`Content-Type: application/json`, and neither `X-Qory-Delivery` nor `X-Qory-Timestamp`;
its body is a `run-registration.schema.json` document (The run endpoint, below).

**A signed GET**, for the configuration document and the reload of a run's
configuration by its id, contains `X-Qory-Timestamp` beside the headers above.

**Signed answers.** Every answer to a request that verified contains
`X-Qory-Signature-Ed25519`, the Ed25519 signature under the server's signing key, 64
bytes in base64url, of six lines joined by `\n`, with no newline after the last:

1. `qory-answer-ed25519-v1`, or for an answer to an enrolment
   `qory-enrol-answer-ed25519-v1`;
2. the status, three decimal digits;
3. the request's `X-Qory-Signature-Ed25519` exactly as sent, or for an enrolment the
   request's `proof`;
4. the lower-case hex SHA-256 of the body as the server produced it, before any content
   coding, which for an empty body is the SHA-256 of the empty string;
5. the answer's `X-Qory-Configuration`, or empty when the answer has none;
6. the answer's `X-Qory-Run-Configuration`, or empty when the answer has none.

The server signs every answer to a verified request, `202`, `404` and `503` included,
and every signed answer contains `Cache-Control: no-store, no-transform`. Every `401`
goes out unsigned, wherever it falls, and so does a `400`, `413` or `415` sent before
verification, and at enrolment every answer before the code is accepted, the key passes
the checks and the proof verifies under it. Line 3 binds the answer to its request, and
through the request's signature to the access key and the instance that sent it. An
enrolment answer has a separate domain line because its line 3 is a proof, which anyone
holding a live code chooses: its signature never verifies as the answer to a signed
request, nor the reverse. At run start Forager treats an answer without a valid
signature under the pin as no run, `answer_unsigned`; during the run a delivery's answer
without one is no answer, retried as any other with its headers unread, and a reload's
fetch without one fails the reload. Forager reads a body's code only from a signed
answer, and a refusal body over 64 KiB counts as unsigned. Three known answers under the
fixture signing key: to the GET of discovery above, `200` with the 290-byte body of
`fixtures/known-answers/discovery.json` and `X-Qory-Configuration: sha256=` and the hex
SHA-256 of that body, six lines of 251 bytes,
`bnG9MvDyG-EDbwP8bLCok0827-GbNkqD-8DPzVX4gCPOSndLhgknc7S6BIdZhGYlafju5Bmfo4R37UGQnHOECQ`,
and `404` with an empty body and no digest, 180 bytes,
`wtXEpqIYCRAH0I9P0wd1DxJxkury0OE566ADTu3bH2GWUP4-TAkNl3a5oKGP6ZVWsP8oPL-yJHuaOaxbNPU_Dg`;
and to the registration above, `200` with the 97-byte body of
`fixtures/known-answers/registration-answer.json`, no `X-Qory-Configuration` and
`X-Qory-Run-Configuration: sha256=` and the hex SHA-256 of that body, six lines of 251
bytes, `dH803Liu9KVYDlxZ12OQDx8JyZh4JRXRoKJY8yzNgO9wLRQSYm6zZbOvSjL2o9TT5wOubS7MF0Z6JZrjsmLxDg`.

**Coded refusals.** After verification, a `400`, `409`, `410`, `429` or `503` is
`application/json`, signed, with the body `{"error": "<code>", "names": ["…"]}`. The
order of refusals on discovery, the run endpoint and the events endpoint: `413`; `415`,
for a registration any type but `application/json` and for a batch any type but
`application/cloudevents-batch+json`; `400` `bad_request` for a header sent twice, of
`X-Qory-Access-Key-Id`, `X-Qory-Instance-Id`, `X-Qory-Signature-Ed25519` and
`X-Qory-Timestamp`, unsigned; `401`; `429`; `400` `bad_request` for an instance id
absent or outside its pattern, signed; `400` `unsupported_contract_version`; `400`
`invalid_request` for a body the contract refuses, a registration with
`interval_seconds` above 300 or a label value over 256 bytes, and a batch whose events
are not all of one run, included; `401` for a GET's timestamp, or a registration's
`time`, outside ±300 seconds; then each endpoint's checks. The events endpoint's checks,
in order: a signed `409` `run_id_used` comes before any other check of the run, for a
batch of a run id the server gave a dispatch, under a key that does not reach the run;
only a refusal of the key alone, which does not depend on the run, may come before it.
Until the run is handed to the node pool's job no key reaches it, since the server holds
no run for it while the dispatch is waiting, claimed, or ended before the handover. Once
the run is handed over, a key reaches it when it is the key of a node or node pool of
the run's workspace, of the gateway that attached the run, or of a gateway that serves
the run's workspace; such a key gets the checks that follow. Then, for a run the server
holds, a batch from a key outside the one node its batches are accepted from, a signed
`409` `wrong_gateway` or `wrong_node` (After the attach, below); for a run behind a
gateway, then the run's organisation and workspace, as a key of them would be: `401`
while either is out of use; then, for a run behind a gateway, a signed `410`
`workspace_not_served`, with no digest headers, when the gateway that attached it may no
longer serve the run's workspace, decided as at the attach; then `410` for an event of a
run the server wants nothing more of, a delivery already accepted included; then
deduplication, so a batch whose delivery id or event ids the server already accepted
gets the same `2xx` again.
The run endpoint's checks, for a registration, in order: a signed `409` `run_id_used`
comes first, before the stored answer and the limit, for a run id the server gave a
dispatch (a run the server starts itself and hands to a node pool's job), under any key;
then the same bytes under any active key of the node or node pool that registered the
run get the stored answer again, the same run key included, so a key replaced while the
run waits keeps working; `410`, signed, with any code or none: the server takes no run
here; `409` `gateway_key`, signed, for a gateway's key, which registers no run; `409`
`node_is_direct` or `node_uses_gateway`, signed, for a body whose shape does not match
the node's resolved choice (Through a gateway, below); `409` `no_default_gateway`, the
node's choice is the default and no default resolves for its workspace; `409`
`gateway_not_serving`, the named gateway may no longer serve the node's workspace; `409`
`gateway_without_key`, the resolved gateway has no active access key, so no run could
attach at it; `409` `instance_limit` for a new instance id beyond its node's limit; then
`409` `run_id_used` for a registration whose run id the server already accepted from
another node, even with the same bytes, or with other bytes: other labels or another
body; then a `409` code the server defines. A dispatched run keeps no stored
registration bytes, so the replay can never hand out its run key. The four codes of the
resolution come before the limit, so a run that can go nowhere never takes a slot. For a
reload, the server answers only for a run its node registered, under any of the node's
active keys, or, for a run behind a gateway, for the gateway node that attached it, and
anything else is `404`, so a run id cannot be probed.

**Failure.** Every authentication failure is `401` with the body
`{"error":"unauthorized"}` and nothing more, unsigned: a missing or empty
`X-Qory-Access-Key-Id` or `X-Qory-Signature-Ed25519`, an access key id of the wrong
shape, an access key the server does not recognise or has revoked, a timestamp that is
not an integer, a stale timestamp, a registration's `time` outside the window, a
signature that does not verify. The body never
indicates which, and Forager reports every `401` as `unauthorized`. The server
verifies the Ed25519 signature, cofactorless as RFC 8032 defines it, looks the access
key up only after its id's shape is checked, logs nothing about the signature header,
and records the instance id and name as display data. A redirect is not followed: a 3xx
is a status like any other.

**Enrolment.** A new access key gets its id by enrolment, `enrolment.schema.json`: a
`POST` to `<url>/.well-known/qory-enrolment`, beside discovery's path, with an enrolment
code from the server: a prefix, 26 Crockford base32 characters, then `.` and the
fingerprint of the server's key, and during a rotation of that key a second `.` and the
next key's fingerprint. The prefix names the kind of key the code enrols: `qecn_` a
node's, `qecp_` a node pool's, `qecg_` a gateway's, `qeci_` an integration's (node_kind
`adapter`), `qecd_` a diagnostics key's (node_kind `diagnostics`) and `qecm_` a member
key's (node_kind `member`). `qecr_` is a run code: it enrols no access key and redeems a
run's run key (**A run code**, in [The server](#the-server)). A code whose prefix names
another kind than its node's is unknown to the server, which answers it `401` as any
unknown code; a code with any other prefix is malformed, and the server refuses it as an
invalid request, `400`. The body contains the code in its normalised form, the prefix in
lower case and the 26 characters in upper case with `I` and `L` read as `1`, `O` as `0`
and hyphens removed; a name for the access key; the raw public key; a timestamp; and
`proof`, the Ed25519 signature under the new key of five lines joined by `\n`:
`qory-enrol-ed25519-v1`, the code, the public key as in the body, the name, and the
timestamp in decimal. The request a machine sends contains no `X-Qory-Access-Key-Id` and
no request signature: the code and the proof authenticate it. A gateway's relay adds the
gateway's access key id, instance id and request signature (**The relay of the server's
endpoints**, in [The gateway's link](#the-gateways-link)). The server answers an
enrolment in this order, unsigned until the code is accepted, the key passes the checks
and the proof verifies under it: `413`; `415`; `400` `bad_request` for a header sent
twice; `429` `rate_limited` per source address; `400` `unsupported_contract_version`;
`400` `invalid_request`, a malformed code among them; `401` for a code it did not issue
or that is used, expired or cancelled, for a code whose prefix names another kind than
its node's, for a code whose fingerprints are not its keys', for a run code, `qecr_`,
that does not come through the relay of the gateway the code is bound to, signed under a
live access key of that gateway, and for a timestamp outside ±300 seconds; `409`
`key_invalid` for a key the checks refuse or a `proof` that does not verify under it,
the key checked first. Then, signed: `429` `rate_limited` per code; `409` `key_invalid`
for a key already enrolled, a revoked one included; `409` `key_limit`; and `201`. The
limit per source address counts each request that passes the `413`, `415` and `400`
`bad_request` checks, before the server checks the version or parses the body. Each such
request spends one request of the limit, whatever status it gets. A request past the
limit gets the unsigned `429`, even with a code that would get a `401`. The server sets
both limits. Qory Apiary's defaults are 1 request a second, in bursts of at most 10, per
source address, and 1 a second, in bursts of at most 5, per code. Behind a gateway's
relay, the source address is the gateway's, so every machine behind one gateway shares
one limit. Each `429` of the server, unsigned or signed, has `Retry-After`: the whole
seconds until one more request fits the limit, at least 1, and 1 under Qory Apiary's
defaults. The relay's `429` comes first and has no `Retry-After`. The server signs an
answer only to a proof that verifies under a key the checks pass, so a proof no key
made, such as one under a key of small order, which plain Ed25519 verification accepts
for any message, gets no signed answer. The `201` answer contains the access key id,
`node_id` with `node_kind`, `node` for an `nd_` id, `pool` for an `np_` id, `gateway`
for an `ng_` id, `adapter` for an `na_` id, `diagnostics` for a `dg_` id and `member`
for an `mb_` id, `stored_secrets`, true for an access key allowed stored secrets, and
the server's keys, signed as Signed answers describes under
`qory-enrol-answer-ed25519-v1` with the request's `proof` as line 3; the machine
verifies it under the listed key whose fingerprint the code carries first, checks that
`node_kind` is the kind the code's prefix names, and pins only the keys whose
fingerprints the code carries. A `201` means the access key is active: the code's use
activates it. A `401` means the code was used, has expired or was cancelled; a signed
`409` `key_invalid` refuses the key, and `key_limit` a node that already holds two keys;
a signed `429` `rate_limited` means too many attempts with the code. Each signed refusal
lists `apiary_public_key`, the same list in the same order as a `201` at that moment,
and the machine verifies it exactly as the `201`; a refusal sent unsigned lists no key,
and the machine acts on none by its status, an unsigned `409` or `429` being
`answer_unsigned`. In place of a code, an owner or administrator may make a key for an
existing node or node pool in the server's console, which receives only its public key;
the key is active at once, and the machine takes its id, secret and pin as
`QORY_ACCESS_KEY_ID`, `QORY_ACCESS_KEY_SECRET` and `QORY_APIARY_PUBLIC_KEY`. The server
checks every public key it is given: a canonical encoding, a point on the curve, not of
small order, of prime order, and y ≠ 1; `fixtures/known-answers/small-order.json` lists
keys it refuses. The known answers are `fixtures/enrolment/` and the enrolment lines of
`signatures.json`.

**A run code.** A provisioner that creates a machine for one run, on AWS EC2 say, puts
a run code, `qecr_`, in the machine's start data in place of the run key: EC2 keeps user
data readable for the machine's life, so the run key must not be there. At boot, qory
makes a key pair in memory and posts the code with a proof under that key, through the
gateway's relay, to `/.well-known/qory-enrolment`. The request is an enrolment request
as above, and the redemption makes no access key. A run code is valid for 15 minutes and
is used once. The `201` is `$defs/run_answer`, signed as the `201` to an access key's
code is, the signature covering the whole body. It contains the run's id, its run key,
the server's keys and `documents`, the run's documents, and every member is required:

```json
{"version": 1, "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d", "run_key": "qrk_…",
 "apiary_public_key": [
   {"alg": "ed25519", "public_key": "rcFAEfgtHFbZVqpPnXPYhYNhpgYEhSXg0Ixjjcdd2Mc"}],
 "documents": {…}}
```

`documents` is a JSON object, whose schema is `documents.schema.json` of
`qoryai/integrations`, `https://qory.dev/contracts/run/v1/documents.schema.json`.
Forager checks that `documents` is an object, reads none of its members, and passes it
to the caller byte for byte as the answer contains it.

The answer is at most 1 MiB: Forager reads at most 1 MiB of the body of an answer to a
run code, the most the gateway's relay passes back, and counts a longer body as
unsigned, `answer_unsigned`.

A retry by the same public key within the 15 minutes, while the run's dispatch lives,
gets the same members, the same `run_id`, `run_key`, `apiary_public_key` and
`documents`, signed over the retry's proof. Its proof needs a newer `timestamp` than the
last redemption the server accepted: a retry with the same or an older `timestamp` is
`401`. So make each retry a new request with a new `timestamp` and `proof`, at least 1
second after the one before.
A redemption by another public key after the first is `401`, as is a code that is used,
has expired or was cancelled, and a run code, `qecr_`, that does not come through the
relay of the gateway the code is bound to, signed under a live access key of that
gateway; the signed `409` and `429` are those of an access key's code. The run key's
`issued` is the time of the code's first redemption, not the time the code was made, and
its `attach_by` is 600 seconds after `issued`. The machine
checks the answer in this order: it verifies the signature under the listed key whose
fingerprint is the code's first; it reads the body against `run_answer`; it keeps the
listed keys whose fingerprints are in the code; it verifies `run_key` as the gateway
does, under the kept key whose fingerprint is the run key's `signer`; and it checks that
the run key's `run_id` is `run_id`. A verified `201` of the other kind, an access key's
answer to a run code or a run's answer to an access key's code, uses the code, and the
machine installs nothing of it. The machine keeps the run key in memory and passes it to
the session as `RemoteGateway.RunKey`, and writes it to no file and no environment
variable. In Go, `EnrolmentRequest.PostRunVia` of package `accesskey` sends the request
through the gateway, and `VerifyRunAnswer` reads the answer. Each returns an
`accesskey.RunAnswer`, whose `Documents` is the answer's `documents` as a
`json.RawMessage`. Where fmt calls `Format`, slog `LogValue` and
encoding/json `MarshalJSON`, fmt writes a `RunAnswer` as `run <run id>`, and slog and
encoding/json write its `run_id` alone. Pass fmt a `RunAnswer`, a pointer to one, or
its `RunID` alone. Never pass a value that contains a `RunAnswer`, and never pass a
`RunAnswer` or a pointer to one under `%w`; under `%p`, pass only a pointer. In any
other case fmt may call no method of `RunAnswer` and print every field, the run key and
the documents included. slog's text handler prints such a value through fmt too.
`PostVia`, `Post` and `VerifyAnswer` refuse a run code before they send or read
anything, and the two run methods refuse an access key's code the same way. The known
answers are `run_enrolment` in `fixtures/known-answers/through-gateway.json`, with
`enrolment-run-request.json` and `enrolment-run-answer.json`.

**The configuration document.** `configuration.schema.json`. A signed
`GET <url>/.well-known/qory-configuration`, the path after OpenID Connect discovery, per
access key. The answer is a signed `200`, `application/json`, with the header
`X-Qory-Configuration: sha256=<hex>`, the server's digest of the document: opaque to
Forager, which compares it byte for byte and never recomputes it.

```json
{"version": 1,
 "node_id": "nd_f1xt0re000000000",
 "workspaces": ["ws_f1xt0re000000000"],
 "events": {"url": "https://qory.example/v1/events", "types": ["*"]},
 "run": {"url": "https://qory.example/v1/runs"},
 "apiary_public_key": [{"alg": "ed25519", "public_key": "rcFAEfgtHFbZVqpPnXPYhYNhpgYEhSXg0Ixjjcdd2Mc"}]}
```

`version`, `node_id`, `events`, `run` and `apiary_public_key` are required, and
`workspaces` for a node's or a node pool's key. `node_id` is the id of the access key's
node, node pool or gateway, `^n[dpg]_[0-9a-hjkmnp-tv-z]{16}$`, listed for display:
`qory` prints it. Discovery has no member that names the key's kind: the `ng_` prefix
alone says the key is a gateway's. `workspaces` holds ids of the form
`^ws_[0-9a-hjkmnp-tv-z]{16}$`: for a node's or a node pool's key exactly one, the
workspace the node or node pool belongs to. A gateway's key has no `workspaces`
(`fixtures/configuration/gateway.json`), and a document of a gateway's key with
`workspaces` is refused: a gateway is connected to the nodes and node pools whose choice
resolves to it (Through a gateway, below), and takes each run's workspace from the run's
run key. A direct node's gateway records its one entry as `workspace`, and `node_id`, in
a run's `dev.qory.run.registered`. `apiary_public_key` lists the server's current key,
and during a rotation the next one, for information: Forager verifies under its pin
alone. `secrets` is optional, `{url}` with `events.url`'s grammar: present for an access
key allowed stored secrets. Forager reads it only for a run whose run configuration has
`credentials`, with or without a wall (§Credentials, From the server). Its URL is the
secrets request's endpoint (§The server, Secrets).
Discovery lists no key endpoint: keys change through enrolment alone. A `401` is no run,
`unauthorized`. `events.url` is `https`, or `http` to a loopback address; `events.types`
is a non-empty list of full type names, or `*` for every type. `run.url` is the run
endpoint, `https`, or `http` to a loopback address, with no query, no fragment and no
trailing slash, since a reload appends a slash and the run's id to it: a run registers
there, and a reload fetches a run's configuration again there (The run endpoint, below).
A document without `run` is refused, as any document the schema refuses. A top-level member
Forager does not recognise is ignored, which is how a new revision adds a section.

**The run endpoint.** `run-registration.schema.json` and
`run-configuration.schema.json`. Before a run starts, the gateway registers it with a
signed `POST <run.url>`, `Content-Type: application/json`, whose body is a
`run-registration.schema.json` document:

```json
{"version": 1,
 "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d",
 "labels": {"forge": "github.com", "issue": "77", "repository": "acme/shop"},
 "about": {"title": "Fix the failing build"},
 "forager_version": "0.7.0",
 "contract_version": 1,
 "interval_seconds": 30,
 "events": ["*"],
 "time": "2026-10-10T12:00:00Z"}
```

- `run_id`, required: the run's id, a UUID in the canonical lower-case form.
- `labels`: the run's labels, as `dev.qory.run.started` contains them; absent means none.
  At most 16, each key 1 to 64 of `a-z`, `0-9`, underscore, dot and dash, and each value
  at most 256 bytes of UTF-8. Each maxLength counts characters and is an upper bound of
  the byte limit: a body with a value over 256 bytes is a signed `400`
  `invalid_request`, though the schema passes it. They travel in the body, never in a
  URL. The server decides which labels identify what the run works on and returns the
  policy for that; Forager reads nothing into them.
- `about`: what the run is about (§What a run is about); absent means none. It is for
  display: it never selects or changes a security policy.
- `forager_version`, `contract_version`, `interval_seconds` and `events`, required: the
  Forager module version, the revision of this contract Forager implements, the
  heartbeat interval the run uses, from 1 to 300 seconds, and the event types the server
  receives, as its configuration lists them.
- `time`, required: when the gateway built the body, RFC 3339 in UTC with whole seconds.
  The server refuses a `time` more than 300 seconds from its clock, either way, with an
  unsigned `401`, as it refuses a GET's timestamp; the signature covers it with the body.

A member the schema does not define is refused, `invalid_request`. The gateway builds
the body once and sends the same bytes on every try, `time` included, so a server that
accepted them under the same access key answers the same again. The answer is a signed `200`, `application/json`,
whose body is a `run-configuration.schema.json` document, with the headers
`X-Qory-Run-Configuration: sha256=<hex>` and `ETag: "sha256=<hex>"`, the same string,
quoted the second time. The answer always carries `X-Qory-Run-Configuration`,
`{"version": 1}` included, so a policy the server sets later shows as another digest,
and Forager reloads (below). `{"version": 1}` is the answer of no policy: a server with
no policy answers every registration with it.

Forager reads a registration's answer as a document, up to one mebibyte, never as a
refusal's body, and a body's code only from a signed answer:

| Status | Meaning |
|---|---|
| 200, signed | the run is registered: the body is its run configuration |
| 409, signed, such as `instance_limit`, `run_id_used`, `node_uses_gateway` or `gateway_key`, or a code the server defines | no run, with its code |
| 410, with any code or none, signed or not | no run: the server takes no run here, and the registration is not accepted |
| anything else, an answer that does not verify, or no answer within ten seconds | asked again or final as §The gateway's link, Tries as a run opens, says; in the end no run, with the code of a signed answer when it carries one |

**The reload.** When an answer's `X-Qory-Run-Configuration` differs from the one in
force, Forager fetches the run's configuration again with a signed
`GET <run.url>/<run_id>`, `run.url` followed by a slash and the run's id, with
`X-Qory-Timestamp` as every GET. The answer is a signed `200`, `application/json`, a
`run-configuration.schema.json` document with the same headers as the registration's
answer. The server answers it only for a run its node registered, or for the gateway
node that attached it, under any of that node's active keys, and anything else is
`404`. For a run behind a gateway that may no longer serve the run's workspace, decided
as at the attach, the answer is a signed `410` `workspace_not_served`, with no digest
headers, never a run configuration. A reload that fails, a `404` among them, leaves the
policy in force; a signed `410` to it stops the deliveries, as to a batch (Delivery,
below).

```json
{"version": 1,
 "security_policy": {"version": 1, "egress": {"mode": "enforce", "allow": ["api.example"]}},
 "variables": {"NODE_ENV": {"value": "test"}, "APP_REGION": {"value": "eu-west-1"}}}
```

`version` is required; `security_policy`, `variables` and `image` are optional.
`security_policy` is a `policy.schema.json` document, and it is the server's policy; the policy the
command passes, when there is one, narrows it (§The policy, a node narrows). Without
`security_policy` the policy the command passes is the run's, else observe everything,
and `dev.qory.run.policy_applied` reports `url` and `run_configuration` beside `source`
`config` or `none`; a reload that brings a `security_policy` puts it in force, narrowed
by the command's, and one that drops it puts the command's back. `variables` are the
server's variables for the run, a name and an object with its string `value` each
(§Variables). `image` is the image the run starts in, a reference pinned by digest,
`NAME@sha256:` and 64 lower-case hexadecimal digits, which the machine runs only under
one of its `images.allow` prefixes. Absent, the run's policy selects the image, as
before (§Images). A member Forager does not recognise is ignored. The digest,
`X-Qory-Run-Configuration`, is `sha256=` and the lower-case hex SHA-256 of the exact bytes
of the document as the server sends it. For an attached run, it is the digest of the
document a reload of the run answers, without `labels` and `about`, and not of the attach
answer's body (§The server, The attach). A secrets request contains this digest for the
run configuration whose `credentials` it fetches (§The server, Secrets).
Forager keeps the digest and sends it back on every POST. Forager reads
the document with a decoder that refuses a member name that appears twice and invalid
UTF-8, then its `image`, then against the schema and the limits, and its error states
where in the document and which rule refused it, never a value but the image: an
`image` that is not a reference pinned by digest is refused before the schema reads it,
`run configuration <url>: the image <image> is not a reference pinned by digest`. A
registration answered with
anything but a signed `200`, or with a document Forager refuses, is no run,
`run_configuration_invalid` for the latter. On the gateway's link a run opens with a
`POST` of the session's run request instead, and its answer is the gateway's (§The
gateway's link).

**Secrets.** `secrets-request.schema.json`, `secrets-answer.schema.json` and
`sealed-plaintext.schema.json`. The secrets request fetches the values of a run
configuration's `credentials` (§Credentials): when the run starts, and again for the
values that expire (§Credentials, Renewal); and the values of its `session_secrets`
(§Credentials, Session secrets), when the run starts only. It is a signed `POST <secrets.url>`,
`Content-Type: application/json`, under the access key, signed as every POST is, with the
body as the request string's last line:

```json
{"version": 1,
 "run_id": "01928f4e-7c3a-7d2e-9b1a-3f5e6d7c8b9a",
 "run_configuration": "sha256=<64 hex digits>",
 "credentials": ["model", "forge"],
 "timestamp": 1700000000}
```

`run_configuration` is the digest of the run configuration the credentials come from,
`credentials` the names of the entries whose values the server seals, in the document's
order, each once: every entry when the run starts, at a reopen every entry except
the model keys out of use or pending after a `401`, and the entries that are due at a
renewal, each model key in a
request that names it alone and the other entries together, `unauthorized`, optional, the model keys among `credentials` whose renewal
follows a model provider's `401`, 1 to 6 names in the order of `credentials`
(§Credentials, Keys out after a 401), and
`timestamp` the sender's clock in Unix seconds. `session_secrets`, optional, is the
names of the run configuration's `session_secrets`, in the document's order, each once,
1 to 128: every name when the run starts, and never at a renewal or a reopen. A request
has `credentials`, `session_secrets` or both; a run with session secrets and no
credential sends `session_secrets` alone. The server ignores a name of
`unauthorized` that is not one of the run's credentials, and treats the request as if
the name were absent: a credential can leave the run configuration between the
gateway's fetch of the run configuration and the secrets request. More than 6 names, a name twice or a value that
is no credential's name is `400` `invalid_request`. The gateway waits 30 seconds for the
answer to a secrets request (`server.SecretsTimeout`), and 10 seconds for every other
request to the server. As a run opens, it sends the request again after a failure that
may pass, each time with a new `timestamp` (§The gateway's link, Tries as a run opens).
A member the schema does not define is refused, and so is a member name twice in one
object; the body is at most 32 KiB. After
the shared order of refusals (§The server, Coded refusals), in which a body the schema refuses
is `400` `invalid_request` and a `timestamp` more than 300 seconds from the server's
clock, either way, is `401`, the server refuses, in order: an access key not allowed
stored secrets, with a signed `409` `secrets_not_allowed`; a digest that is not the
digest of a run configuration it answered the run with, with a signed `410`
`run_configuration_superseded`; and a `credentials` list that is not some of that run
configuration's names, in its order, or a `session_secrets` list that is not some of
its session secrets, in its order, with a signed `409` code it defines. Then it seals
the value it stores for each credential and each session secret the request lists, to
the public key of the access key
the request verified under, its X25519 u-coordinate (`accesskey.PublicKey.X25519`), with
a fresh ephemeral key, and sets `exp` to its clock plus 600 seconds. The answer is a
signed `200`, `application/json`, at most 5 MiB, whose body is the envelope:

```json
{"version": 1,
 "sealed": {"suite": "x25519-sha256-aes256gcm",
            "access_key_id": "ak_f1xt0re000000000",
            "run_id": "01928f4e-7c3a-7d2e-9b1a-3f5e6d7c8b9a",
            "run_configuration": "sha256=<64 hex digits>",
            "exp": 1700000600,
            "enc": "<32 bytes, base64url>",
            "ct": "<ciphertext and tag, base64url>",
            "sig": "<64 bytes, base64url>"}}
```

`suite` is RFC 9180's base mode with DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256
`0x0001` and AES-256-GCM `0x0002`. `enc` is the ephemeral X25519 public key, `ct` the
ciphertext followed by the 16-byte tag, and `sig` an Ed25519 signature under the server's
key, each base64url without padding, decoded strictly. `exp` is a JSON integer with no
sign, fraction or exponent. With lp(x) the length of x as a u16 big-endian followed by x,
and lp32(x) the same with a u32:

| Input | Bytes |
|---|---|
| `info` | `qory secrets v1` ‖ `0x00` ‖ `0x0020` ‖ `0x0001` ‖ `0x0002` ‖ lp(access key id) |
| `aad` | lp(run id) ‖ lp(access key id) ‖ lp(digest) ‖ lp(`exp` in canonical decimal) |
| what `sig` signs | lp32(`qory envelope v1`) ‖ lp32(`suite`) ‖ lp32(`access_key_id`) ‖ lp32(`run_id`) ‖ lp32(`run_configuration`) ‖ lp32(`exp` in canonical decimal) ‖ lp32(`enc`, raw) ‖ lp32(`ct`, raw) |

The envelope opens to the sealed plaintext:

```json
{"version": 1,
 "run_configuration": "sha256=<64 hex digits>",
 "credentials": ["forge", "model"],
 "values": [{"credential": "forge", "value": "<the value>",
             "expires_at": "2026-10-24T13:00:00Z",
             "apply": [{"hosts": ["git.example"], "scheme": "basic",
                        "username": "x-access-token", "paths": ["/example-org/app.git/*"]}]},
            {"credential": "model", "value": "<the value>"}]}
```

`credentials` is the request's list, sorted, and `values` has one value for each,
sorted by credential: UTF-8 text of 1 to 16384 bytes with no NUL, and, for a value set in
a header, no control character other than tab and no leading or trailing space or tab.
For a request with `session_secrets`, the plaintext has `session_secrets`, that list
sorted, and `session_values`, one `{"session_secret": "SIGNING_KEY", "value": "<the
value>"}` for each, sorted by name: UTF-8 text of 1 to 16384 bytes with no NUL, line
breaks allowed. Each pair is present when the request has its list, and absent when it
does not; at least one pair is present. A session value has no `expires_at` and no
`apply`.
A value may have `expires_at`, an RFC 3339 time, and `apply`, 1 to 16 items of the run
configuration's `$defs/apply`; §Credentials, Renewal, defines what the gateway does with
them.
Whoever opens the envelope checks, in order: the answer against its schema, with a suite
other than this one refused before the signature; `sig` under the pinned
`apiary_public_key`; `access_key_id`, `run_id` and `run_configuration` against the id of
its access key, the request's run id and the digest of the run configuration whose
`credentials` it applies, as §The server, The run endpoint, defines that digest; `exp`
against its clock, refusing an `exp` more than 300 seconds past or more than 900 seconds
ahead; the open, with `info` and `aad` built from those values, never the envelope's;
and the plaintext: against its schema, with a value of more than 16384 bytes refused
there too, then a credential with two values, its digest and its credentials against the
request, their order, a value for a credential the request did not ask for, and a value
missing, and the same for its session secrets.
The rule for a value set in a header is checked where the value is set.
`fixtures/sealed/` contains a sealed answer to the fixture access key, signed under the
fixture signing key, with its vectors and an envelope refused at each step
(§Fixtures). This revision defines the request, its answer and the plaintext. Package
`sealed` implements both sides: `sealed.Open` makes the checks of whoever opens the
envelope, in that order, all but the rule for a value set in a header, and returns the
values as bytes it can clear; `sealed.OpenSession` does the same for a request with
session secrets, whose values `Values.Session` returns; `sealed.Seal` seals and signs an
answer. The gateway sends the secrets request and calls `sealed.OpenSession` for a run
whose run configuration has `credentials` or `session_secrets` (§Credentials, From the
server, Session secrets); for an attached run it takes the run
configuration and its digest from a reload, whose bytes the digest is of.

**Through a gateway.** Each node or node pool records one of three choices: `direct`,
`default`, or a named gateway, `ng_` followed by 16 lower-case Crockford base32
characters. The server resolves the choice at every registration, from the access key's
record and never from the body: `direct` means the run has no gateway, and the
registration answers as above; a named gateway is that gateway, if it may still serve
the node's workspace, checked again here; `default` resolves most specific first, the
workspace's default, else its organisation's, else its operator's. A change of choice
or of default applies to new registrations only: a run already registered attaches at
the gateway its run key names. The holder's role decides the body's shape, with no
member to say so: a direct node's gateway sends the direct shape above, and a starter,
or a keyed machine's `qory` behind a gateway, sends the gateway shape of
`run-registration.schema.json`:

```json
{"version": 1,
 "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d",
 "labels": {"repository": "acme/shop"},
 "about": {"title": "Fix the failing build"},
 "attach_seconds": 600,
 "time": "2026-10-11T12:00:00Z"}
```

- `version`, `run_id` and `time`, required, as in the direct shape.
- `labels` and `about`, optional: the server gives them back in the attach's answer, and
  they select no policy.
- `attach_seconds`, optional: the attach window the run asks for. Absent means the
  server's default, 600 seconds; one above its ceiling, 3600 seconds, is clamped to the
  ceiling, and the run key's `attach_by` states the window granted; below 1, or not an
  integer, is `invalid_request`.
- `forager_version`, `contract_version`, `interval_seconds` and `events` are absent: they
  move to the attach. A body with some of them and not all, or with them and
  `attach_seconds`, is `invalid_request`.

A body whose shape does not match what the access key's choice resolves to is a signed
`409` from the server: `node_is_direct` for the gateway shape from a key whose choice is
`direct`, and `node_uses_gateway` for the direct shape from a key whose choice resolves
to a gateway, a machine whose node was moved behind a gateway while it still starts its
gateway itself, say. The pool's instance slot is taken at `instance_limit` and frees
when the run ends, or at `attach_by` if the run never attached. The answer for a run
resolved to a gateway is a signed `200`, `application/json`,
`run-registration-answer.schema.json`:

```json
{"version": 1, "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d", "run_key": "qrk_…"}
```

It carries no run configuration, so the starter never receives the run's policy, and it
has no `X-Qory-Run-Configuration` and no `ETag`: line 6 of its signature is empty, and
line 5 carries `X-Qory-Configuration` as on every answer. Forager's client builds the
body with `server.GatewayRegistration`, whose `Body` sets `time` from the clock when it
is left empty, and posts it with `Client.RegisterThroughGateway`, which takes the answer
only when its `run_id` is the registration's and its `run_key` reads as one of that run;
a refusal reads `register <run.url>: <code> (status 409)`, and no error contains the run
key.

**The run key.** One string, `qrk_`, the payload in base64url without padding, `.`, and
the signature in base64url without padding, at most 2048 characters and no white
space. The payload is the exact JSON bytes Qory Apiary signed, `run-key.schema.json`, and
nobody re-serialises them. The signature is 64 bytes of Ed25519 under Qory Apiary's
server key, over the domain line, a line feed, then the payload bytes:

```
qory-run-key-ed25519-v1\n<payload bytes>
```

| Member | Type | Meaning |
|---|---|---|
| `version` | integer, `1` | the payload's version |
| `signer` | fingerprint | the server key that signed it, as an enrolment code names keys, so the server's key can rotate inside a live run |
| `run_id` | canonical lower-case UUID | the run |
| `workspace` | `^ws_…$` | the run's workspace, from the registering node's or node pool's record |
| `node_id` | `^n[dp]_…$` | the node or node pool that registered the run; any of its active keys may give the outcome |
| `gateway` | `^ng_…$` | the gateway the node's choice resolved to at this registration |
| `gateway_url` | `https://host[:port]`, the origin alone | where the edge reaches the gateway, the only address the run key is ever sent to |
| `gateway_public_key` | 1 or 2 of `{alg: "ed25519", public_key}` | the gateway's live keys, current then next |
| `instance_id` | the instance id's pattern | the registration's signed instance id; for a dispatched run, the run's `run_id`, so each dispatched run is a new instance |
| `issued` | RFC 3339 in UTC, whole seconds | when Qory Apiary made it |
| `attach_by` | RFC 3339 in UTC, whole seconds | the end of the attach window |

Every member is required, and a member the schema does not define is refused. For a run
key that a run code redeems, `issued` is the time of the code's first redemption, and
`attach_by` is 600 seconds after it (**A run code**, in [The server](#the-server)). A
gateway and Qory Apiary verify a run key in this order: split it on the last `.` after
`qrk_`; decode both parts strictly; find the pinned server key whose fingerprint equals
`signer`; verify the signature over the domain line, a line feed and the payload bytes
under it; then read the payload against the schema. A key that is not pinned, a
signature that fails or a payload that does not read is no run key. A runner pins no
server key, so it can only parse: the prefix, two parts of base64url and a payload that
passes the schema. From the parse it takes only `run_id`, `gateway_url` and
`gateway_public_key`; the parse grants nothing, and a runner never checks `issued` or
`attach_by`, since its clock decides nothing. The `runkey` package is both readings:
`Verify` under a pin, whose `Key` reports `Verified`, and `Parse`, whose `Key` never
does; `Key.Sign` makes one under a server key. Its errors name the part that is wrong,
`its signature does not verify` say, and never contain the run key.

**The attach.** The gateway the run key names takes the run on with a signed
`POST <run.url>/<run_id>/attach`, `Content-Type: application/json`, signed by the
gateway's access key under `qory-request-ed25519-v1`, whose body is a
`run-attach.schema.json` document, every member required:

```json
{"version": 1, "run_key": "qrk_…", "interval_seconds": 30, "events": ["*"],
 "forager_version": "v0.7.0-dev", "contract_version": 1, "time": "2026-10-11T12:00:05Z"}
```

The answer is a signed `200`, `run-attach-answer.schema.json`: the run's run
configuration document, as a direct registration's answer carries it, with
`X-Qory-Run-Configuration` and `ETag`, and two members more, `labels` and `about`, as the
starter's registration gave them, each absent when the registration had none; `about` is
information alone. A reload's answer stays a plain run configuration.
The attach's refusals come after the shared order above, `time` among it. The
organisation of the gateway's key is checked as every key's is, and the run's
organisation once the run key verifies, each with the same refusal. Then the attach's
checks, in order:

| # | Status | Code | When |
|---|---|---|---|
| a | `409` signed | `not_a_gateway` | the signing key is not a gateway's |
| b | `400` signed | `run_key_invalid` | the run key does not verify, or its `run_id` is not the path's |
| 1 | `200` signed | — | the same gateway node, under any of its active keys and with the same signed `X-Qory-Instance-Id`, attaching the same live run again gets the stored answer, kept by gateway node, instance id and run id, not by the bytes, while the gateway still serves the run's workspace; once it may no longer serve it, row 5 answers instead |
| 2 | `410` signed | any or none | the run has ended: its `dev.qory.run.exited` arrived, an outcome ended it, or it was lost after the attach |
| 3 | `409` signed | `run_key_expired` | past `attach_by`, never attached |
| 4 | `409` signed | `wrong_gateway` | the run key names another gateway node |
| 5 | `409` signed | `workspace_not_served` | the gateway does not serve the run's workspace, whether or not it attached the run before (row 1) |
| 6 | `409` signed | `run_attached` | another gateway node, or another instance of the same node, has attached the run |

Forager's client builds the body with `server.Attach`, whose `Body` sets `time` from the
clock when it is left empty, and posts it with `Client.Attach`, which returns the run
configuration with its digest, the labels and `about`; a refusal reads
`attach <run.url>/<run_id>: <code> (status <status>)`, and a signed `410` is no run.

**After the attach.** A run's reloads, batches and heartbeats are accepted from the
active keys of one node alone, so replacing a key keeps working: for a run behind a
gateway, the gateway node that attached it, under any of its active keys: its reloads
from the attaching instance alone, and its batches and heartbeats from it too while the
run is live; a batch from any other key, the node pool's among them, or while the run is
live from another instance of that node, is a signed `409` `wrong_gateway`; for a direct
run, the node or node pool that registered it, under any of its active keys, and a batch
from another node's key is a signed `409` `wrong_node`. For a run the server gave a
dispatch, a batch from a key that does not reach the run is a signed `409` `run_id_used`
instead (the events endpoint's checks, above). A reload from any other key is `404` in
both cases, and so is one from another instance of the gateway node. The
organisation of the gateway's key is checked at batches, heartbeats and reloads, as
every key's is; the run's organisation and workspace are checked at batches once the
sender is (the events endpoint's checks, above), with the refusal a key of them would
get. A run's workspace, node and instance come from its registration, never from the
gateway's instance id. Once the run
is not live, its `dev.qory.run.exited` accepted, its heartbeats gone quiet or the run no
longer held, a batch from any instance of the attaching gateway node, under any of its
active keys, gets the answer the attaching instance would: a resend after a restart or a
loss. Until then, an outcome alone doesn't change who may send: a batch from another
instance is still refused. After a loss, only the attaching instance's heartbeat makes
the run live again. A run that never attached is never opened. Heartbeats are
`dev.qory.run.heartbeat` events in batches, as on a direct run. Whether the gateway may
serve the run's workspace is decided again at each batch, heartbeat and reload, by the
attach's test, never by the node's current choice: a change of choice or of default
leaves an attached run where it is (Through a gateway, above), and a gateway that may no
longer serve the workspace is answered a signed `410` `workspace_not_served`.

**The outcome.** The run's starter says how the run ended with a signed
`POST <run.url>/<run_id>/outcome`, `Content-Type: application/json`, signed by any active
key of the node or node pool that registered the run, under `qory-request-ed25519-v1`,
sent directly or through a gateway's relay. Its body is a `run-outcome.schema.json`
document:

```json
{"version": 1, "state": "succeeded", "reason": "all_checks_passed", "time": "2026-10-11T12:30:00Z"}
```

- `state`, optional: `succeeded`, `failed` or `cancelled`, `dev.qory.run.exited`'s
  vocabulary, never `paused`. With no `state`, the outcome is `cancelled` with the reason `stopped`.
- `reason`, optional: a code, a lower-case letter, then lower-case letters, digits and
  `_`, up to 64. One that is one of Forager's reserved codes, or that is not a code, is
  dropped, and the outcome is kept. For a failed run, qory sets one of its end codes,
  such as `push_refused`, listed in `$defs/end_codes` of integrations'
  `contracts/run/v1/outcome.schema.json`. None of qory's end codes is a reserved code,
  and Forager passes each unchanged, as it passes any other code. The rule that those
  codes go only with `state` `failed` belongs to that contract and to Qory Apiary,
  not to Forager.
- `outputs`, optional, only with the reason `outputs_invalid`: the names of the outputs
  that failed qory's check, as `dev.qory.run.exited` has them (§The events, How a run
  ends).
- `time`, required, held to the same window as a registration's.

The starter's outcome sets the run's state whenever it arrives while the run's record is
kept, before or after `dev.qory.run.exited`; the exit code, the signal and Forager's
reason stay on record beside it. Each run gets one outcome: the same one repeated is
accepted, and a different one is refused. The refusals, after the shared order: the
organisation of the signing key, as every key's; the same bytes under any active key of
the registering node get the stored answer; so does the same state and reason under any
of those keys, compared after the reason rules, no `state` counting as `cancelled` with
`stopped`, whatever its `time` or bytes; a signed `404` `not_found` for a run its node did
not register, or whose record is gone; and a different state or reason is a signed `409`
`outcome_given`.
The answer is a signed `200` with `{"version": 1}`, `run-outcome-answer.schema.json`.
Forager's client posts it with `Client.PostOutcome` and a `server.Outcome`: an empty
`State` sends neither `state` nor `reason`, so the zero outcome is `cancelled` with
`stopped`; a `Reason` without a `State` is refused before anything is sent; a `Time` left
empty is the clock's now; a refusal reads `outcome <run.url>/<run_id>: <code> (status
<status>)`.

**The model keys.** The gateway reports the state of the run's key groups (§Credentials,
Several model keys) with a signed `POST <run.url>/<run_id>/model-keys`, `Content-Type:
application/json`, signed by its access key under `qory-request-ed25519-v1`. A run whose
run configuration has an API credential sends reports, also when its default model
provider credential is a local model provider credential, which no report lists. Only
the gateway that holds the run sends a report: the instance of the gateway node that
attached the run (After the attach, above). The server accepts it from that instance's
active keys alone, and answers `404` to a report from any other sender, the node or node
pool of a direct run among them. Its body is a `model-keys-report.schema.json` document
of at most 32 KiB, with at most 66 entries in `keys`: 6 keys times the 11 windows listed
below. The cap rises with each window the list gains, in the report and in the answer:

```json
{"version": 1, "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9e", "time": "2026-11-10T12:00:05Z",
 "session": 2,
 "keys": [{"credential": "model", "window": "five_hour", "status": "rejected",
   "resets_at": "2026-11-10T14:00:00Z", "utilization": 100,
   "cooldown_until": "2026-11-10T14:00:00Z", "source": "provider",
   "observed_at": "2026-11-10T12:00:04Z"}]}
```

`session` is the number of the session that was open when the gateway made the report,
as in `dev.qory.session.started`. A session is open from the gateway's `200` to its join
until the gateway numbers its `dev.qory.session.exited`, or until the run ends at the
gateway while its join is open, with or without its `dev.qory.session.started`. A
report made while no session is open, before the first join, between sessions or after
the last, has no `session`. A refused join opens no session.

Each entry of `keys` is one key and one limit window:

- `credential`: the key's name in the run configuration's `credentials`.
- `window`: the limit's window. The gateway reads the headers of every response of the
  endpoint's host to a request with the group's placeholder, and leaves out a value that
  is no finite number, such as `NaN` or `Inf`. In the subscription's
  `anthropic-ratelimit-unified-*` headers, the infix `5h` is `five_hour`, `7d` is
  `seven_day` and `overage` is `overage`, and the value of `-representative-claim` is
  the window as it is when it is `five_hour`, `seven_day`, `seven_day_opus`,
  `seven_day_sonnet` or `overage`. The API key's four header families,
  `anthropic-ratelimit-{requests,tokens,input-tokens,output-tokens}-{limit,remaining,reset}`,
  are `requests`, `tokens`, `input_tokens` and `output_tokens`, and an error whose
  `error_code` is `enforced_spend_limit_reached` is `spend_limit`. A ChatGPT
  subscription's two windows, `x-codex-primary-*` and `x-codex-secondary-*`, are
  `five_hour` when their `-window-minutes` is 300 and `seven_day` when it is 10080; the
  `-used-percent` is the utilization, and the reset is `-reset-at`, in epoch seconds,
  when it is after the response's arrival, or else the arrival plus
  `-reset-after-seconds`. A limit refusal rejects each such window at 100 percent or
  more. An OpenAI API key's two
  header families, `x-ratelimit-{limit,remaining,reset}-{requests,tokens}`, are
  `requests` and `tokens`, with a reset after a duration such as `6m0s`, and an error
  whose `code` is `insufficient_quota`, `credit_balance_exhausted`,
  `organization_spend_limit_exceeded`, `project_spend_limit_exceeded` or
  `organization_usage_limit_exceeded`, or whose `type` is `insufficient_quota` with no
  code, is `spend_limit`. The gateway reads the `x-codex-*` and `x-ratelimit-*` headers
  for a group of the format `openai-responses` alone. A limit refusal with no window
  is `key`. These 11 are the windows. The gateway writes a header with any other infix,
  a `-representative-claim` header with any other value, an `x-codex-*` window of any
  other length but 0 minutes, which is no window, and an `x-ratelimit-*` header of any
  other family, to its log of limit responses, and reports no window for it. Qory Apiary
  stores only the 11 windows, and ignores an entry of any other.
- `status`: `allowed`, `allowed_warning` or `rejected`, from the provider's response;
  `rejected` for every limit refusal.
- `resets_at`: the window's reset, from the provider's response, at most 31 days after
  the response arrived: a later reset counts as 31 days after it.
- `utilization`: the window's use in whole percent, rounded down: the response's
  fraction, held to 0 to 1, times 100, the percentage of `x-codex-*`, or
  100 × (1 − remaining / limit). Absent once the window's reset has passed.
- `cooldown_until`: with `rejected` alone, the time until which the gateway sets the key
  no more.
- `source`: where `cooldown_until`, or `resets_at` without it, comes from: `provider`,
  the provider's response; `schedule`, the key's `schedule_resets_at`; `pause_for`, the
  key's `pause_for_s`, or the default cooldown of a key without it.
- `observed_at`: the gateway's clock when the provider's response arrived.

The report may also have `unauthorized`, 1 to 6 entries, each credential at most once:
each key the gateway no longer sets after a model provider's `401` that no renewal
brought back, `credential`, its name, and `at`, the gateway's clock when the `401`
arrived, an RFC 3339 time as `observed_at`. Each report has every such key when the
gateway made it, so a key a renewal brought back is absent from the next report the
gateway makes; a report made at a session's start or end keeps the keys it was made with
across its tries. Absent when no key of any key group of the run is out after a `401`
(§Credentials, Keys out after a 401).
The server ignores an entry whose `credential` is not one of the run's credentials, and
treats the report as if that entry were absent. More than 6 entries, a credential twice
or an entry of the wrong type is a signed `400` `invalid_request`:

```json
{"version": 1, "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9e", "time": "2026-11-10T12:00:05Z",
 "keys": [], "unauthorized": [{"credential": "subscription", "at": "2026-11-10T12:00:04Z"}]}
```

The gateway sends a report when a window's `status`, `resets_at` or `cooldown_until`
changes, or its `utilization` changes by a whole percent. Each report has every window
the gateway has of the run's keys, so it replaces the report before. A run has at most
one report in flight and one a second; the changes in between go into the next report.
A burst of changes therefore makes one report, and once a report is accepted or dropped,
no report goes until a window changes again: a change that a sent report already
contains makes no second report.

Each session also makes two boundary reports, with every window the gateway has, also
when nothing changed: its start report at the join's `200`, and its end report when the
gateway numbers its `dev.qory.session.exited`, or when the run ends at the gateway while
its join is open. A join sent again that gets its `200` again makes no second start
report. A boundary report waits for the gap of a second after the report before, and
keeps the session, the windows and the keys in `unauthorized` it was made with across
its tries, with a new `time` for each try. So the end report of session 2 never has the
state or the number of session 3, and reports reach the server in the order the gateway
made them, each with a later `time` than the one before. A boundary report that waits
takes the place of the next try of a report of changes, and contains its changes. The
first report with a session's number is its start report, and the last is its end
report, with two exceptions. A gateway that restarts while a session is open makes no
start report for it when it reopens the run, and a start report made before the restart
that had not gone may be lost: the stopping gateway sends it once more, within 10
seconds, only while its process still runs. A boundary report that has not gone within
the 10 seconds after the run's end is lost.

When the run ends while a change waits for its report, a boundary report waits to go,
or a report waits for its next try, the gateway sends each waiting boundary report and
then the newest state once more, a second apart and within 10 seconds, and takes
nothing of the answers. It writes one line to its log with the count of those reports
that were not sent or not accepted. After a `404` or a signed `410` the gateway makes
no more reports of the run, boundary reports included.
An API key's windows are per minute, so its `utilization` can change by a whole percent
up to 100 times a minute.

The answer is a signed `200`, a `model-keys-answer.schema.json` document: for each key of
the run's key groups, the newest state per window from every gateway, under the run's
credential names.

```json
{"version": 1, "keys": [{"credential": "model", "window": "five_hour", "status": "rejected",
   "resets_at": "2026-11-10T14:00:00Z", "utilization": 100,
   "cooldown_until": "2026-11-10T14:00:00Z", "source": "provider",
   "observed_at": "2026-11-10T12:00:04Z"}]}
```

The gateway takes each entry of the 11 windows whose `observed_at` is later than the
state it has of that key and window, and at most 300 seconds after the gateway's clock,
the limit Qory Apiary sets on a report's `observed_at`. It leaves out any other entry.
A `resets_at` or `cooldown_until` later than 7 days after the gateway's clock counts as
7 days after it; a reset in a provider's response to this run keeps its 31-day cap. 7
days is a chosen cap: a real longer cooldown from another run ends in this run after 7
days, the run sends one request with the key, and the provider's refusal puts the key
in cooldown again.
A key whose entry has a `cooldown_until` in the future is in cooldown until then, as
after a limit refusal in this run, so a run sets no key that another run found at its
limit. A key with
`use_up_to_percent` is also in cooldown while an entry of a window in its
`use_up_to_windows` has a `utilization` at or above the percentage and a `resets_at` in
the future (§Credentials, Several model keys). The server keeps the newest state per key
and window, and ignores an entry older than the one it keeps. For a report with an
`observed_at` more than 300 seconds ahead of its clock, Qory Apiary returns a signed
`400` `invalid_request` with `names: ["observed_at"]`. The other answers:

| Answer | The gateway |
|---|---|
| a signed `400` `invalid_request`, a `401` or a signed `413` | drops the report and writes one line to its log; the gateway sends the next report at the next change |
| a signed `410` | the run has ended at the server: sends no more reports for the run |
| a `429`, an unsigned `413`, a `5xx` or none | sends the newest state again after 1, 2, 4 … 60 seconds, until the run ends |
| a `404`, signed or not | Qory Apiary has no such route, or no such run: sends no more reports for the run, keeps each cooldown within the run, and writes one `dev.qory.run.log` line, `Upgrade Qory Apiary to share model key cooldowns between runs: <run.url> returned 404 for model-keys` |

**Known answers of a run through a gateway.** `fixtures/known-answers/through-gateway.json`
holds, under the fixture keys of `keys.json`: the run key of
`run-key-payload.json`, its signed message line by line and its signature under the
fixture signing key; the registration through a gateway, `registration-gateway.json`,
signed under the fixture access key, and its `200`, `registration-gateway-answer.json`,
which carries that run key; the attach, `attach.json`, signed under the fixture gateway
key, `ak_f1xt0re00000000g`, and its `200`, `attach-answer.json`, whose
`X-Qory-Configuration` is the digest of `discovery-gateway.json`, the fixture gateway
key's discovery, and whose `X-Qory-Run-Configuration` is the digest of
`attach-run-configuration.json`, the run configuration without the labels and about, as
a reload of the run answers it; and the outcome,
`outcome.json`, signed under the fixture access key, and its `200`,
`outcome-answer.json`; each request's six lines and each answer's, with their
signatures. It holds too, for a fixed exporter value in place of the one a connection
derives, the 32 bytes counting up from 129: the binding, the three lines the gateway
signs under the fixture gateway key, the signature and the `QORY-BOUND` line; and one
answer of the gateway on its link, a `202` with no body to a batch,
`fixtures/link/link-batch.json`, posted to `/qory-link/events`, with the four lines
whose SHA-256 is its third line, its six lines under `qory-link-answer-ed25519-v1` and
its signature under the fixture gateway key. `go generate ./runkey` writes them, and the
module's tests fail while they differ, or while the session's side and the gateway's
make other bytes of them.

**Delivery.** The body of a POST is a `batch.schema.json` document: a JSON array of
events of one run, in sequence order, never empty. Forager cuts a batch at one
hundred events, at one mebibyte, or after one second since its first event, whichever
comes first. A receiver verifies the Ed25519
signature over the request string before parsing, then deduplicates on each event's
`id`, since delivery is at least once.

Forager reads a body's code only from a signed answer:

| Status | Meaning |
|---|---|
| 2xx, signed | accepted; Forager forgets the batch, and reads the body's `end` when it has one (below) |
| 410, signed, with any code or none | stop: the server requests nothing more for this run. Forager sends no further batch and the run continues on the file sink |
| anything else, an answer that does not verify, or no answer within ten seconds | retried with exponential backoff, one second doubling to one minute, until the run ends |

Every answer may contain `X-Qory-Configuration` and `X-Qory-Run-Configuration`, the
digests in force: of the configuration document, and of the run configuration for the
run. Forager compares each to the one it keeps. A different run-configuration digest
means fetch the run's configuration again by its id (The reload, above) and apply it; a
different configuration digest means fetch the configuration document again and use
its sections for the batches that follow: the events URL and the filter. A
header absent means nothing, and so does a digest of an answer that does not verify.
This is how Qory Apiary changes a run's policy while it runs, and the whole of it:
Forager reads a body's code only from a signed answer.

**The end member.** A signed `2xx` to a batch may carry a body, `application/json`,
`batch-answer.schema.json`, covered by line 4 of its signature, the body's hash:

```json
{"end": {"state": "succeeded", "reason": "all_checks_passed"}}
```

`state` is required, and `reason` is absent when the outcome has none. `outputs` is the
outcome's, only with the reason `outputs_invalid`. An empty body, or
one without `end`, means no end. Once the server has recorded the run's starter's outcome
(The outcome, above), it sends `end` on every `2xx` for the run until the run's
`dev.qory.run.exited` arrives; the answer to the batch that carries
`dev.qory.run.exited` holds no `end`. A signed `410` still stops the run's events, and
carries no `end`. Forager's client reads `end` only from a signed `2xx`, as
`Delivery.ServerEnd` (`server.ReadEnd`), and reads the body against
`batch-answer.schema.json` first: a body the schema refuses, an `end` whose `state` is
none of the three or whose `reason` is not a code among them, is no end. The server drops
a reason that is not a code at the outcome, so a valid `end` carries a code or none. A
`reason` that is one of Forager's reserved codes is dropped, and the state kept. The
gateway ends the run with the first `end` it reads (§The gateway's link, The end
member).

**Reload**, when a fetched run configuration replaces the one in force, three rules:

1. The new policy takes effect for new connections at once, and the record gets a
   second `dev.qory.run.policy_applied`, with the new digests, at the sequence where it
   takes effect.
2. A tunnel open to a host the new policy denies is closed by the proxy and recorded as
   a denied `dev.qory.run.egress` with `outcome: refused` and the rule that denied it.
3. A host the new policy terminates TLS for is terminated on its next connection. A
   tunnel open to it that the proxy passes TLS through is closed, and not recorded.

What is still undelivered when the run ends is spooled to the run directory's
`undelivered/` as batch files with their delivery ids, and Forager reports the count
on its standard error. The file sink has every event regardless. The server never
delays the session: posting is asynchronous behind a bounded queue, and a queue that
fills spools to the same directory rather than blocking the runtime.

**After Forager stops unexpectedly.** The run directory records what the server is
still owed, without the Forager process that wrote it. `events.jsonl` is written as events
happen. `delivered.log` beside it begins `registered <seq>`, the sequence of the run's
`dev.qory.run.registered`, once the server accepts the run's registration; then it gets a
line as each batch is accepted, the delivery id and the sequence of every event in it,
and the one word `stopped` for a signed 410.
`lock` is held by the session for as long as it lives, by the kernel, so it is free once
the session is gone however it went. Sending a run again is the job's last step, whatever
happens before it: refused while the lock is held; then what the run's wall leaves
behind is removed, by the run's label; a record that has `dev.qory.run.started` and no
`dev.qory.run.exited` gets one, numbered on from the highest sequence of the record or
of `delivered.log`, with `state: failed` and `reason: gateway_lost`, and `exit_code: -1`
on a session's run, the gateway having been lost before the run's exit was recorded.
When the record has a `dev.qory.session.started` with no `dev.qory.session.exited`, a
`dev.qory.session.exited` of that session comes first, with the same `state`, `reason`
and `exit_code: -1`, and `duration_ms` to the last event recorded. Then every event the
server's filter selects, `dev.qory.run.registered` never among them,
that no accepted batch contained is posted, in order, in batches cut the same way, until
the server accepts them or Forager stops retrying. A line of `events.jsonl` that holds
no whole event, a write Forager did not finish, on a full disk, is skipped, and every
event the gateway wrote after it is read and sent, one the next write put on the same
line included: the object that ends that line, when it is one whole event from where it
starts and numbered at least two after the event before it, never an object inside the
bytes before it. When those bytes, from the line's first, are themselves exactly one
whole event, numbered between the one before and the object, a write lost its newline
alone: both are kept, and the line is not counted as skipped. A whole event numbered at
or below the one before it is skipped too, and Forager reports on its standard error how
many lines it skipped. A last line without its newline is made a line before
`dev.qory.run.exited` follows it:
one that is a whole event, its newline alone lost, gets its newline, and any other is
cut off. Nothing else of the file is changed. The gateway writes
`dev.qory.run.registered` only once the server has accepted the run's registration, so
a record that holds it, or a `delivered.log`, is of a run that opened at the server.
Sent to a server, nothing is sent of a record that holds neither, and nothing is added
to it: it is of a run that never opened at that server, its registration refused or the
run having had no server, and Forager says so on its standard error, "the run never
opened at the server; nothing is sent", or "the run had no server; nothing is sent" for a
record that holds `dev.qory.run.started`. With no server to send to, every record is
completed as any other, without a word, and one that holds no event is left as it is.
The resend fetches the
configuration document first, as a run does, posts to the URL it defines, and verifies
every answer's signature under the pin. What is still not accepted is under
`undelivered/` again. A receiver sees some events twice when Forager dies between an
answer and its line, and discards them by `id` as any duplicate. Nothing of this
recovers a machine that dies: the record is lost with it, and a receiver detects that
from heartbeats that stop.

**The modes of a run:**

| Forager receives | Events go to | The policy comes from |
|---|---|---|
| nothing | files only | the machine's policy the command passes (`egress`), else observe everything |
| a server | the server's `events.url`, after a signed discovery fetch and the run's registration | the run configuration of the registration's answer: its policy, narrowed by the node's policy, else the node's policy |
| a server and `--local` | files only; the server is not contacted | the machine's policy |

A discovery fetch that fails, in transport, with a status other than `200`, with an
answer that does not verify or with a document the schema refuses, or a registration
not accepted: no run, and the error contains the URL, the status and the code when a
signed answer contains one.
The command's `--policy`, a run's policy file under the machine's local policy, keeps
its meaning without a server. With a fetched run configuration, the policy document of
the launch spec narrows the fetched policy (§The policy).

**The reference receiver** is the public package `receiver` of this module: a plain
receiver that serves discovery, the run endpoint, its registration, its reload by id,
its attach and its outcome, the events endpoint and the secrets endpoint, accepts the
public keys listed in its configuration, each with the node, node pool or gateway it
belongs to and whether it is allowed stored secrets, and skips enrolment, verifies each
request and answers in the order this section defines, signs every answer after
verification under the receiver's key, returns the digest headers, deduplicates and
appends to a file. Its discovery lists `version`, `node_id`, `workspaces`, `events`,
`run`, `apiary_public_key` and the `secrets` its configuration lists, which it leaves
out for a key not allowed stored secrets; for a key whose node or gateway its records
hold, `node_id` is that key's and `workspaces` a node's or node pool's one workspace,
and a gateway's key gets no `workspaces`. It resolves each registration's gateway from
the records of nodes and node pools, workspaces, organisations and gateways it is given,
as Through a gateway says, at the workspace and the organisation, and at no other
organisation; a key with no node is a separate node, which reports directly. It issues
each run through a gateway its run key, signed under the receiver's key, and holds no
organisation suspended. A hook of the server that embeds it is handed the run id, the
labels, `about` and the run's placement, its node, workspace and gateway, and returns
the run's run configuration, or refuses the run with a status and a code or with no
code; `about` is for display and never selects a policy. It asks the hook at the
registration, at the attach, at each reload and at each secrets request, and computes
the digest of the bytes it serves: the hook returns an empty digest or that one, and any
other digest is a signed `500`. Without a hook it answers every run `{"version": 1}`, no
policy. A second hook returns the values of a run's credentials for a secrets request it
accepted, each with its `expires_at` and `apply` when it has them, which it seals to the
access key the request verified under and then overwrites with zeros. It answers a secrets request, after `secrets_not_allowed`, as a
reload of the run is answered: a signed `404` to a key that may not reload the run,
`410` `workspace_not_served`, and `410` for a run it wants nothing more of. A digest
that is not the one in force, or not one it answered the run with, is a signed `410`
`run_configuration_superseded`, and a `credentials` list that is not some of that run
configuration's names, in its order, each once, is a signed `409` `credentials_differ`. A hook
decides whether an instance may start a run, the instance limit. It keeps each
registration it accepted by its run id, with what became of the run: its attach, its
heartbeats, its `dev.qory.run.exited` and its outcome. The module's tests run Forager's
client against it. `fixtures/signed/` is
what any receiver is tested against: one request per file, `method`, `target`,
`headers`, a header sent twice being a list of its values, `body` (a string, or `null`
for a GET), the status a receiver returns as `expect`, the code of a coded refusal as
`expect_code`, and a `note` that explains why. A `POST` is a batch or a registration.
Every signature in them is real, under the fixture access key secret as the fixture
access key and instance; a receiver under test holds the fixture access key under
`ak_f1xt0re000000000`, sets its clock to `1700000000`, around which the timestamps and
the registrations' `time` are, counts the fixture instance as the one live instance the
fixture access key's node allows, and replays the files in the order of their names, so
a registration that repeats another's run id, and the reload of a run, come after that
run's registration. A receiver written by anyone else follows this section, replays
those files, and may read that code.

## The gateway's link

When the session and the gateway are two processes, the session runs the agent and the
gateway holds the proxy, the policy, the credentials and the access key, and is the
node toward the server (§The server). The session is the gateway's client by the
protocol Forager speaks toward the server, on the same paths: discovery, the run
endpoint, the events endpoint and the `410` close. Two transports carry it, and
the protocol is the same on both, but for how each end knows the other, the paths, and
what a run request and its answer carry.

| | The local link | A separate gateway |
|---|---|---|
| Where | one machine; `qory` starts the session and the gateway | the gateway the run's run key names by its `gateway_url`, on a separate machine |
| Transport | a Unix socket, `sock`, in a private directory of the gateway's, `qory-link-*` in the system's temporary directory, mode `0700`, the socket mode `0600`; the directory is one of Forager's files (§The wall) | TLS 1.3 alone, on the gateway's one address, the host and port of `gateway_url` |
| The session knows the gateway | the socket's peer is the session's user, by its uid | the certificate chain, for the host name of `gateway_url`, against the system's roots or the authorities of the run's CA file, and the pin of the certificate's public key when one is set (below); and on every connection the binding, the gateway's proof that it holds a key the run key names, and every answer signed under one (below) |
| The gateway knows the session | the socket's peer is the gateway's user, by its uid; a batch names its run in `X-Qory-Run-Id` | the run key, sent only once the connection is bound: `Authorization: Bearer` on every request, and the relay's preamble of every proxy connection |
| The run's labels | the session's | the run's registration's; the run request carries none |
| Paths | `/.well-known/qory-configuration`, `/v1/run-configuration`, the join's `/v1/run-configuration/<run_id>/sessions`, the transcript request's `/v1/run-configuration/<run_id>/transcript`, the host calls' `/v1/run-configuration/<run_id>/next-session`, `/v1/run-configuration/<run_id>/pushed-commits` and `/v1/run-configuration/<run_id>/findings`, and `/v1/events` | under `/qory-link/`: `/qory-link/configuration`, `/qory-link/run-configuration`, the join's `/qory-link/run-configuration/<run_id>/sessions`, the transcript request's `/qory-link/run-configuration/<run_id>/transcript`, the host calls' `/qory-link/run-configuration/<run_id>/next-session`, `/qory-link/run-configuration/<run_id>/pushed-commits` and `/qory-link/run-configuration/<run_id>/findings`, and `/qory-link/events` |
| Answers | unsigned | signed under the gateway's access key, a key the run key names |
| The run answer's `labels`, `proxy_secret` and `stack_proxy_secret` | present | absent |
| The run answer's `push_proxy_secret` | present for a run with a push credential | absent |
| `narrowing` | refused | accepted |

`gateway.tls.certificate` and `gateway.tls.key` are names of `qory`'s configuration,
and `QORY_RUN_KEY` is the variable that hands a session's command the run's run key;
Forager receives their values from the command, and the session reads no variable
itself. No access key is involved on the local link. Behind a separate gateway the
gateway's access key, a gateway's, `ng_` (§The server, Discovery), signs toward the
server, and on the one address it signs the binding of every connection and every answer
of the link: its public key is among those the run key names.

**The local link.** Before it sends anything, the session checks that the socket's peer
is the session's user, by the peer's uid; the gateway serves only a peer of the
gateway's user, by the same check, and closes any other connection unanswered before it
reads anything of it. A connection carries HTTP/1.1 from its first byte: there is no
preamble and no secret of the link. The directory, mode `0700`, and the socket, mode
`0600`, keep every other user out. Every URL the link's discovery lists is
`http://localhost` and a path, and the session sends every request over the link.

The socket's peer uid is the whole of the local link's trust. A process of the same
user that reaches the socket is served as a session is: knowing a local run's id, it can
post a batch into that run, fetch the run's configuration again, send the run's host
calls, next-session, pushed-commits, GET findings and POST findings, to Qory Apiary (The
host calls, below), or end the run: with a batch that carries its `dev.qory.run.exited`,
or with any batch of that run that gets the link's `400` `invalid_request` once its body
has arrived whole, which ends the run `failed` with `batch_refused` (Events, below).

**In one process.** When the session and the gateway share one process, as `qory` runs
them on one machine, the session reaches the gateway's link in memory and never dials
the socket's path, where another process of the same user could listen in the
gateway's place and pass the uid check. Each connection in memory carries the same
bytes as one over the socket, HTTP/1.1 from its first byte; its peer is the process
itself. The socket serves a session in another process. `gateway.Start` with
`NoLinkSocket`, as `qory run` starts the gateway, serves no socket: the link in memory
alone, which no other process reaches.

**A separate gateway.** The session is given the run's run key, the one Qory Apiary
answered the run's registration with (§The server, The run key), and reads it as a
runner reads one, unverified: its `gateway_url` is the one address the session ever
sends the run key to, and its `gateway_public_key` the keys the gateway must prove it
holds. A run key the session cannot read is no run, and the run's error is
"QORY_RUN_KEY is not a run key: " and the part that is wrong, never the run key. The
run's id is the run key's `run_id`; a run id the command names that is another is no
run either: "the run id <run id> is not the one QORY_RUN_KEY names, <its run id>".

TLS 1.3 alone: the gateway and the session each refuse an earlier version. The gateway
serves the operator's certificate and key, `gateway.tls.certificate` and
`gateway.tls.key`. The session verifies the full chain for the host name of
`gateway_url` against the system's roots. With a CA file, a PEM file of authorities,
the session checks the chain against the authorities of that file alone, which replace
the system's roots. With a pin, the SHA-256 of the certificate's DER
SubjectPublicKeyInfo in standard base64 with padding, the session accepts only a
certificate with that public key, and still checks its chain. The program that starts
the session passes both; in Go they are `session.RemoteGateway.TLS`. A CA file the
session cannot read, or one with no PEM certificate, and a pin of another form stop the
run before any connection.

**The binding.** Every connection to the gateway's one address, the link's and the
proxy's, opens with the binding, before anything else. The session writes `QORY-BIND`
and a newline. Each side derives the connection's exporter value: the TLS exporter
(RFC 8446 §7.5) with the label `EXPERIMENTAL-qory-link-binding`, an empty context and 32
bytes. The gateway answers `QORY-BOUND`, a space, the fingerprint of one of its keys
(§The server, The access key), a space, its Ed25519 signature under that key in
base64url without padding, and a newline, the line at most 256 bytes. The signature
covers three lines joined by `\n`, with no newline after the last:

```
qory-link-binding-ed25519-v1
<the exporter value in lower-case hex>
<the fingerprint>
```

The session verifies it under the key of `gateway_public_key` that has that
fingerprint, and only then sends the run key: on the link, `Authorization: Bearer` and
the run key on every request, HTTP/1.1 on the same connection; on a proxy connection,
`QORY-RELAY`, a space, the run key and a newline, then the agent's traffic (Agent
traffic, below). A gateway whose answer is missing, of another form, of a fingerprint
the run key does not name, or with a signature that does not verify, is sent nothing
more, and the connection is closed; the run does not start, and its error is "the
gateway at <gateway_url> could not prove it holds a key the run key names".

**Signed answers behind a separate gateway.** The gateway signs every answer on a bound
connection, a refusal and a `410` included, under a key the run key names:
`X-Qory-Signature-Ed25519`, exactly once, the Ed25519 signature in base64url without
padding over the six lines of a signed answer toward the server (§The server, Signed
answers), with `qory-link-answer-ed25519-v1` as the domain line and, as the third line,
the lower-case hex SHA-256 of

```
<the exporter value in lower-case hex>
<the method>
<the request target as sent>
<the body of a POST, empty for a GET>
```

the lines joined by `\n`, which binds the answer to its connection and its request,
since a request of the link carries no signature. Of a body longer than 8 MiB and one
byte for a POST findings (The host calls, below), or 2 MiB and one byte for any other
request, the hash has the first bytes up to that length alone, so the answer fails the
session's check. An answer with no signature, with two,
or with one under a key the run key does not name is no answer: nothing of it is
applied, and the error is "the gateway at <gateway_url> answered under a key the run key
does not name".

Every path of a separate gateway's link begins with `/qory-link/`, so none is a path the
gateway relays to the server: its discovery is `GET /qory-link/configuration`, every URL
it lists has the origin of `gateway_url` and a path under `/qory-link/`, and its
`proxy.address` is the gateway's one address. The session refuses a discovery that
lists another, and sends no request to a URL off the link. After a try of the discovery
that gets no answer (the connection does not open, is cut or times out) or a `503` with
no code, the session sends it again for up to 120 seconds, with waits of 1, 2, 4 and 8
seconds, then 8 seconds each: the gateway may be restarting. Every other result ends the
tries, such as a certificate that does not verify, a TLS alert from the gateway, a
gateway key the run key does not name, or a `400`. A run request behind a
separate gateway carries no `labels` and no `about`, which are the run's registration's:
the session leaves them out, and its link refuses a request with either, "the run
request: a separate gateway takes no labels or about".

The one address is `gateway.Config.Listen`, served with ALPN `http/1.1`. It routes every
connection by its first bytes after the TLS handshake: a connection that opens with
`QORY-BIND` is an edge's, the session's or its forwarder's, and any other is the relay's
(The relay of the server's endpoints, below). The gateway answers the binding under its
access key, reads the edge's next line within the ten seconds of a preamble, each line
at most 8 KiB, and closes a connection that sends neither in time unanswered. Until a
connection's run key is admitted, on its first request of the link answered for its
live run (a run request, a reload or a batch answered `2xx`) or in its relay preamble
of a live run, it counts against three bounds: at most 4096 such connections at once, 64 of
one source, an IPv4 address or an IPv6 /64, and 256 of one IPv6 /48. One more closes the
oldest such connection whose run key has not verified, of its source when that is full,
else of its /48, else of all, and is taken; when none can be closed, it is closed as it
is accepted, unanswered. An admitted connection counts against none of them. A run
request whose run key passes counts against the bound of 4096 alone once its open
starts, after its body is read: its run may wait 140 seconds for Qory Apiary
(`server.OpenWait`), and the live runs of an address keep connecting while 64 runs
from that address, such as a NAT's, wait during a Qory Apiary restart. A run request
whose run key fails counts against all three until its connection closes. On a bound connection a
request of the link arrives whole, its body included, within 60 seconds (the body of a
host call whose run reopens within 60 seconds after the reopen), and its
request line and fields within 16 KiB, the 4 KiB net/http allows past that aside: a
longer head is net/http's `431`, unsigned. The run request is
`POST /qory-link/run-configuration`, a reload
`GET /qory-link/run-configuration/<run_id>`, a join
`POST /qory-link/run-configuration/<run_id>/sessions` and a batch
`POST /qory-link/events`; the
discovery lists them on the origin the request names in its `Host`, the address the
edge reached, with that same `host:port` as `proxy.address`, and the gateway answers a
run request with `labels` or `about` `400` `invalid_request`.

**The run key on the one address.** Every request of the link there carries one
`Authorization: Bearer <run key>`, the run key of its run (§The server, Through a
gateway), and the gateway decides it first, before it reads the request's body, in
this order, from `gateway`:

| # | Status | Code | When |
|---|---|---|---|
| 1 | `400` | `run_key_invalid` | no single `Authorization` of the Bearer scheme, or a value that is not a run key that verifies under the server's pin |
| 2 | `409` | `run_key_expired` | past its `attach_by` plus a skew of 300 seconds, by the gateway's clock, for a run the gateway holds nothing of: not open, not opening, not kept after its end and not recorded; within the skew the request goes on as before `attach_by`, and the server decides the attach |
| 3 | `409` | `wrong_gateway` | the run key's `gateway` is not the `node_id` the gateway's discovery lists |

A request refused for its run key is answered once: the gateway reads its body, which
the refusal's signature covers, up to 64 KiB within 10 seconds, answers with
`Connection: close` and closes the connection. A body declared or sent longer than
64 KiB, or one that does not come whole within those 10 seconds, closes the connection
unanswered. A request other than a `POST`, such as a `GET`, that declares a body is
answered with none of the body read, since the signature covers no such body, and the
connection closes right after the answer. No request without a run key the gateway takes
keeps a connection open, `OPTIONS *` among them. An answer other than a `2xx` to a
request whose run key passes, a `409` or a `410` among them, has `Connection: close`
too, and the gateway closes the connection after it. A `POST` answered other than `2xx`
whose body does not come whole within 10 seconds of the answer closes the connection
unanswered; the body of any other request is not read.

Rows 2 and 3 are in the order the server decides an attach's refusals in. The message of
`run_key_invalid` is "the gateway refused the run: run_key_invalid". Each `409` is the
gateway's refusal of the attach, decided before it asks the server, and its message is
the line the server's refusal of the attach gives:
`attach <run.url>/<run_id>: <code> (status 409)`, `run.url` the server's. A run key
that passes names the request's run: a run request for another `run_id`, or a reload of
another, is `run_key_invalid`. The gateway verifies the run key under its pin on every
request of the run and on every proxy connection, not only the first, so once the
gateway restarts with a server key out of its pin, a run whose run key that key signed
gets `400` `run_key_invalid` on its next request, and its proxy connections are closed
unanswered.

**Attach.** Behind a separate gateway the gateway opens a run by attaching it at the
server (§The server, Through a gateway), not by registering it: on the run request it
posts the attach, `server.Client.Attach`, signed under the gateway's access key, with
the run key as it came, its heartbeat interval, the event types of its discovery and its
version, with the tries of a registration (Tries as a run opens, below). The attach's
answer is the run's run configuration. A refusal of the attach reaches the session as
any refusal of the server's, its code, its status and `from: apiary`, its message
`attach <run.url>/<run_id>: <code> (status <status>)`. The gateway then writes the
record's first event, `dev.qory.run.registered`: `workspace`, `node_id` and
`instance_id` of the run key, which name the starter's registration; `forager_version`,
`events`, `contract_version` and `interval_seconds` of the attach; `qory_version`
when the gateway's caller passes one; and `labels` and `about` as the attach's answer
gives them back, each absent when it has none. It
delivers the run's events toward the server under the gateway's access key, and fetches
a reload of the run at the run endpoint, as a direct node's gateway does. An answer
whose `X-Qory-Configuration` differs from the one in force makes it read its discovery
again and put that document in force for every run, not only the one whose answer said
so. A gateway that stopped between the attach and marking the run's record `answered`
(The record files) leaves a record that holds the run's `dev.qory.run.registered` alone:
the run request that comes again removes it, and the gateway attaches the run again,
which the server answers the same; one that stopped after it keeps the record, and the
run request that comes again is `409` `run_attached`. An attach that fails, the server's
refusal or no answer, leaves nothing of the run at the gateway: the run request that
comes again, with the same run key, asks for the attach again.

**A restart.** A separate gateway's `Close` keeps its runs for the gateway that starts
again on the same directory. From the start of `Close`, the one address closes each new
connection before its TLS handshake, as when nothing listens, so a session's forwarder
holds the agent's connection and dials the gateway that starts next. A request of a run,
a request that waits for a reopen and a connection to a run's proxy or stack proxy on a
connection bound before `Close` started gets a `503` with no body or is closed. A run that is opening stops at any step before
its run answer, and its run request gets a `503` (Tries as a run opens); a reopen stops
the same way, a failure that may pass, and the run keeps its record. At the same time
every live run is suspended, all in parallel: the gateway lets go of the run's proxy,
tools and credentials, flushes the run's events toward the server as at a run's end,
writes no `dev.qory.session.exited` and no `dev.qory.run.exited`, and keeps the run's
record with the files of a reopen (The record files). A run whose open or reopen was
past those steps is suspended as soon as it opens. Once the opens and the reopens ended,
the one address closes. The bounds in code are 5 seconds from a tool's `SIGTERM` to its
`SIGKILL` and 5 more for it to exit, 1 second for the one address and for each proxy,
and 15 seconds for each run's flush, so a `Close` takes 27 seconds at most for a live
run's two proxies, tools and flush, while a stopped reopen's tools and flush, and then
the one address, take 26 seconds beside it. A test of that case, whose tools exit at
their `SIGKILL` at once, measures 20 seconds. A credential adapter whose child holds its
output open, and a server that returns nothing to a flush's last try, are not within
these bounds.

The gateway that starts again reopens a suspended run at the first request of it whose
run key verifies: a batch, a reload, a join, a transcript request, a host call, or a connection to
the run's proxy or stack proxy. One reopen of a run runs at a time. Every request of the
run waits for that reopen while its connection stays open; a request whose connection
closes first, such as one of a session whose client stopped waiting after 10 seconds,
gets no answer, and the reopen goes on. The reopen reads the record back, attaches the
run again under the run key of that request, with the tries of an open (Tries as a run
opens, below), sets the run up again from `request.json` and the run configuration in
the attach's answer, with the run's certificate authority from `ca.pem` and `ca.key`,
and goes on numbering the record after its last `sequence`. The reopen reads the
certificate authority before the attach, so a record whose CA files do not read back
ends the run with no attach. It sends again what the server has not accepted within the
attach's window of 120 seconds. A connection that waits on a reopen, once its run key
verifies, counts against the bound of 4096 connections and against neither the bound of
its source nor that of its IPv6 /48, and is never closed for a newer connection. The
reopen's answers to the requests that wait:

- the run is open: each request is served as for a live run;
- a failure that may pass: no answer from the server, a `5xx`, an answer that is not
  signed, a `429` `rate_limited`, events the server does not take within the attach's
  window, a fetch of the run's secrets that gets no answer, a `5xx` or a `429`
  `rate_limited`, or a `Close` that stops the reopen. Each request that waits gets a
  `503` with no body, and the session's next request starts the reopen again;
- a final failure: a `410` `run_closed`, and the run is over. The attach's failures that
  are final at once are a signed `410`, a signed refusal `run_attached`, `wrong_gateway`
  or `workspace_not_served`, and a run configuration that fails Forager's checks; a
  record the gateway cannot read, one with the run's final event, one the server
  stopped, and a `4xx` other than a `429` `rate_limited` that the server returns to a
  fetch of the run's secrets are final too. Any other signed `4xx` of the attach, a
  `401`, signed or not, among them, is tried again within the 120 seconds, and is final
  when the window ends on it. Only a reopen that `Close` stopped counts as a stop by
  `Close`: a final refusal of the attach that came first keeps its `410`.

A connection to the run's proxy that waited on a reopen that did not open the run is
closed unanswered. The run request of a reopened run stays `409` `run_attached`. A
record without `request.json`, of a gateway that did not keep its runs, is not
reopened: its reloads and batches get a `410` `run_closed`, its run request a `409`
`run_attached`, and `qory run resend` writes its `dev.qory.run.exited` with
`gateway_lost` (§The server).

To deploy a separate gateway so its runs go on across the restart:

- Keep the gateway's state directory on a volume that outlives the gateway's
  container. It contains the instance id the gateway signs with, `X-Qory-Instance-Id`,
  and the run records under `Dir`. For a gateway that starts with another instance id,
  the server returns a `4xx` to its attach, and the run ends; with a gateway that starts
  without the run records, every request of a run gets a `410` `run_closed`.
- Do not run `qory run resend` on a record of a gateway during a deploy: it writes the
  run's `dev.qory.run.exited` with `gateway_lost`, and the run ends.
- The first deploy onto a gateway that keeps its runs still ends the runs that are open:
  the gateway it replaces ends them as it stops.
- A rollback to a gateway that does not keep its runs ends each suspended run: every
  request of a run gets a `410` `run_closed`. The CA keys stay in the run records until a
  gateway that keeps its runs removes them, or until you delete the run records under
  `Dir`.

**No local sessions.** A separate gateway serves other machines alone: with `Listen`
it makes no local link, in memory or on a socket, and no proxy listener on loopback,
and a session on the gateway's machine that dials it gets "the gateway serves other
machines on its address, and runs no sessions". `Listen` needs `TLS`, and a server whose
access key is a gateway's: the gateway refuses to start with an access key whose
`node_id` is not `ng_`.

**The relay of the server's endpoints.** A connection to the one address that does not
open with the binding is the relay's: HTTP/1.1, for a keyed machine or a starter whose
server document holds `via` (§The server, Via). The relay forwards four endpoints alone
to the origin of the gateway's server document, with the target unchanged: the path it
matched, which holds no escaped byte, and a discovery's query as it came; in origin form
when it came in absolute form. They are the enrolment,
`POST /.well-known/qory-enrolment`; discovery, `GET /.well-known/qory-configuration`; a
registration, a `POST` to the path of the `run.url` of the gateway's discovery; and an
outcome, a `POST` to that path, a slash, a run's id and `/outcome`. It drops the fields
of one connection (RFC 9110 §7.6.1), those its `Connection` names among them, and the
fields that name a source, `X-Forwarded-For`, `Forwarded` and `X-Real-IP`, asks for no
compression, and passes the server's answer back byte for byte, its status and its
fields but those of one connection, so each answer's signature is the server's. On the
enrolment alone, the relay deletes every value of `X-Qory-Access-Key-Id`,
`X-Qory-Instance-Id`, `X-Qory-Instance-Name`, `X-Qory-Signature-Ed25519` and
`X-Qory-Timestamp` that the machine sent, sets `X-Qory-Access-Key-Id` and
`X-Qory-Instance-Id` to the gateway's, and signs the request as a `POST` under the
gateway's access key (**The request string**, in [The server](#the-server)), over the
target it sends and the body byte for byte as it came. Every other request's
signature, and every answer's, pass unchanged. It relays nothing else, the attach above
all, and answers none of them itself. Its limits, each answered by the relay itself
with no body, in this order:

| Status | When |
|---|---|
| `429` | more than 60 requests a minute from one source, in bursts of at most 20, or more than 240 a minute from one IPv6 /48, in bursts of at most 80. The relay follows at most 65,536 sources; a new one past that lets go of the one idle longest. Of one IPv6 /48 it follows at most 256 sources; a new one past that lets go of that /48's source idle longest. |
| `404` | a path other than the four |
| `405` | one of the four paths, its escapes decoded, with another method |
| `404` | one of the four paths with its method, but a path with an escaped byte (`%2F` and the like) or a query on a `POST` |
| `413` | a request's body over 16 KiB for the enrolment, 64 KiB for a registration or 4 KiB for an outcome |
| `503` | 64 requests with the server already |
| `500` | an enrolment whose signing under the gateway's access key fails; the gateway reports a line that starts with the fix |
| `502` | the server not reached, or its answer over 1 MiB |
| `504` | no answer from the server within 10 seconds |

A source is the connection's address, an IPv4 address or an IPv6 /64, never a field the
request carries. The relay lets go of a source's count once it has been idle for the 20
seconds its burst takes to come back whole. A connection of the relay reads a request
whole, its body included, within 30 seconds, and writes its answer within 30 seconds of
the request's head; a connection that misses either is closed. A request's line and
fields are within 16 KiB, the 4 KiB net/http allows past that aside: a longer head is
net/http's `431`, which counts toward no rate.

**On the wire.** A request on the link contains `User-Agent` and
`X-Qory-Contract-Version`, as toward the server, and a batch its `Content-Type` and
`X-Qory-Delivery`; there is no access key id, instance id, timestamp or signature.
Behind a separate gateway every request also carries the run key, `Authorization:
Bearer`. Answers on the local link are unsigned: the socket's peer authenticates them.
Behind a separate gateway every answer is signed under a key the run key names (Signed
answers behind a separate gateway, above). Signing under the access key stays toward
the server. A coded refusal is
a `link-refusal.schema.json` document, the body of one toward the server with `from`,
who refused, required, and `message`:
`{"error": "<code>", "names": ["…"], "message": "…", "from": "gateway"}`. `from` is
`gateway` for the gateway's refusal, and `apiary` for the server's, which the gateway
passes on with its code and status; `names` is absent when the refusal concerns none.
Every refusal on the link, the `403`, `409`, `400` and `410`, the server's passed on and
the `500` `internal`, carries `message`: the text the session gives the user as the
run's error, today's text word for word. For a refusal of the server's it names Qory
Apiary's URL, such as
`register https://apiary.example/v1/runs: instance_limit (status 409)`, the signed `409`
to the registration, whose URL is the server's `run.url`. `message` is optional in the schema, and a session that reads none uses the
code. The gateway refuses a run's start with a code of `refusal.Decides`, such as
`image_unknown`, `tool_unknown`, `run_configuration_invalid` or `credential_conflict`, or
with `wall_required`, each a `403` from `gateway`, and so a reload behind a separate
gateway; a join that conflicts with a placeholder is a `403` `placeholder_conflict` from
`gateway` too. A run that fails to open for a reason without a code is a `500` from
`gateway` with the code `internal`: `{"error": "internal", "message": "…", "from":
"gateway"}`. Once the server has accepted the run's registration or attach, the gateway
also posts a `dev.qory.run.refused` with the code of its refusal of the run's start,
`internal` included (The run request, below). `message` is up to 8192 characters and may span lines: tab and newline are
its only control characters, and every other C0 control character, DEL and every C1
control character, U+0080 to U+009F, is refused. It holds no secret and no image
reference. Every `410` on the link has this body (The end of a run at the gateway,
below). A redirect is not followed.

**Discovery.** `GET /.well-known/qory-configuration` on the local link, and
`GET /qory-link/configuration` behind a separate gateway, answered with a
`link-discovery.schema.json` document: `version`, `events`, `run` and `proxy`, each
required, `run` since a run on the link opens with its run request. `events` has `url`
and `types` as `configuration.schema.json` defines them, and `interval_seconds`,
required: the gateway's heartbeat interval, the member that carries it in the
registration toward the server. The session sends its heartbeats every `interval_seconds`. `proxy`
has `address`, `host:port`: the gateway's proxy, the one address the run's agent traffic
goes to (Agent traffic, below), on loopback on one machine, and the gateway's one
address behind a separate gateway. The discovery contains no
`node_id`, no `workspaces`, no `apiary_public_key` and no `secrets`: the node, the
workspace, the server's keys and the run's stored secrets are the gateway's, toward the
server. A member Forager does not recognise is ignored.

```json
{"version": 1,
 "events": {"url": "https://gateway.example:8443/qory-link/events", "types": ["*"], "interval_seconds": 30},
 "run": {"url": "https://gateway.example:8443/qory-link/run-configuration"},
 "proxy": {"address": "gateway.example:8443"}}
```

**Opening a run.** The session opens a run with a `POST` to `run.url`,
`Content-Type: application/json`, whose body is a `link-run-request.schema.json`
document. Toward the server the gateway then registers the run with a separate `POST`,
the labels and `about` in its body (§The server, The run endpoint); on the local link
the session opens the run with this `POST`, and it contains `about` too. Behind a
separate gateway the gateway attaches the run instead (Attach, above): the run's labels
and `about` are the starter's registration's, and the run request carries neither; the gateway refuses one with either, `400`
`invalid_request`.

```json
{"version": 1,
 "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d",
 "wall": true,
 "labels": {"forge": "example-forge", "repository": "example-namespace/project", "run_key": "rk-0001"},
 "about": {"title": "Fix the failing build", "details": {"requester": "requester"}},
 "images": {"default": "base",
            "definitions": [{"name": "base", "ref": "registry.example/agents/base@sha256:…", "runtime": "sysbox-runc"}]},
 "narrowing": {"egress": {"allow": ["api.example", "git.example"], "deny": ["tracker.example"]}}}
```

- `run_id`, required: the run's id. The session chooses it on both transports (§Sequence),
  a UUID in the canonical lower-case form.
- `wall`, required: whether the session runs the agent behind a wall.
- `labels`, on the local link alone: the run's labels, as `dev.qory.run.started`
  contains them.
- `about`, on the local link alone: what the run is about (§What a run is about). It
  selects no policy.
- `images`: the session's images, which the gateway resolves the policy's selection
  against (§Images): `default`, the machine's default, the name of one of `definitions`
  or a reference; `start`, the image the run starts in when its policy selects none, in
  place of `default`, the name of one of `definitions`; and `definitions`, the images
  the machine defines, each with `name`, `ref`, its reference, `runtime` when the
  definition sets one, and `docker: true` for nested Docker; `allow`, the machine's
  `images.allow`, the prefixes of the references a policy may name; and `prefixes`,
  more such prefixes, each an object with `prefix`, `runtime` when it sets one, and
  `docker: true` for nested Docker (§Images). A reference is not
  secret, but it may contain a registry's credentials in its user information: the
  gateway never logs or reports one. The user information of a reference, with a scheme
  in front of it, is everything up to and with the last `@` before the reference's
  trailing digest, `@sha256:` or `@blake3:` and 64 lower-case hexadecimal digits or
  `@sha512:` and 128, or before its end when it has no digest:
  `docker://me@example.com:pa/ss@registry.example/base@sha256:…` has
  `docker://me@example.com:pa/ss@`, `u:p@base:latest` has `u:p@`, while
  `registry.example:5000/base@sha256:…` and `base@sha256:…` have none. These contain
  each reference without it: a reload answer; the record's `request.json`;
  `dev.qory.session.started`'s `image` and the image step's name; the manifest check's
  request, errors and refusals; the wall's errors and refusals, the docker command's
  output in them included; a reload's refusal of another image; the refusal of a run
  configuration's image that is not pinned; and a run answer as Go's
  `server.LinkRunAnswer` prints it. The run answer and the wall's pull use the reference
  whole. Absent means none.
- `narrowing`, behind a separate gateway alone: the session's narrowing of the policy,
  `egress` with `allow`, `deny` or both, each in the grammar of the policy's
  `egress.allow`, and no other member. It only narrows: it can only remove what the
  policy allows. It combines with the policy the gateway holds for the run as a node's
  policy narrows a server's (§The policy): a side under `enforce` when it lists `allow`,
  so a host its `allow` does not cover is removed, and under `observe` otherwise; its
  `deny` adds to the hosts denied. A narrowing `allow` that puts an `observe` policy
  under `enforce` narrows too.

A member the schema does not define is refused, so a narrowing is never dropped
unread. Every run request opens a separate run, with a separate run id, and on the local
link a separate proxy secret. Behind a separate gateway the run key is decided before
the body is read (The run key on the one address, above), so no body is parsed for a
request without a run key that passes. The gateway then refuses a run request in this
order:

| Status | Code | When |
|---|---|---|
| `400` | `invalid_request` | a body the schema refuses: a `run_id` not in the canonical lower-case form, labels or `about` outside their rules, a member the schema does not define; and a `narrowing` on the local link |
| `400` | `run_key_invalid` | behind a separate gateway, a `run_id` that is not the run key's |
| `400` | `invalid_request` | behind a separate gateway, `labels` or `about` in the request |
| `409` | `run_attached` | behind a separate gateway, a run the gateway holds or is opening, live or ended, or holds a record of; its message `attach <run.url>/<run_id>: run_attached (status 409)` |
| `409` | `run_id_used` | on the local link, a `run_id` that already names a run at this gateway, live or ended; no names. Behind a separate gateway the gateway answers `run_attached` instead (above) |
| `403` | `wall_required` | a run without a wall whose policy selects what needs one, below; a session never posts it |
| `403` | a code of `refusal.Decides` | the gateway's decision of the run with `images`, below: `run_configuration_invalid`, `image_unknown`, `tool_unknown` and the like |

A session waits 140 seconds for its run answer, on the local link and behind a
separate gateway. On both links it waits 10 seconds for every other answer. The gateway
tries the server's registration, or the attach, for up to 120 seconds (Tries as a run
opens, below); the last try may start just before 120 seconds and has 10 seconds for
its answer, which leaves 10 seconds for the rest of the open. Those 10 seconds do not
cover every open: behind a separate gateway, a run with credentials reloads its run
configuration after the attach, with 10 seconds for its answer, and then requests its
secrets, with 30 seconds for that answer (`server.SecretsTimeout`), so after a late
attach, with one try of each, its open may take about 170 seconds and the start of its tools, and on the local
link a run that requests its secrets after a late registration may take 160 seconds and
the start of its tools. Such a session stops
waiting before the run opens.

A run request whose session stops waiting opens no run: once its connection goes, the
gateway sends the server no further request for it, the registration among them, opens
no run, and removes what it recorded of the run, so the same `run_id` sent again opens
as a first run request would, not `run_id_used` at the gateway. A registration the
server accepted before then stays the server's. A gateway that closes while a run
opens stops the open at once, at any step before the run answer: the tries of its
registration or attach, the request for its secrets, and the wait for its tools to
listen. The run does not open, the gateway removes what it recorded of the run, and the
run request gets a `503` without a body, as one that comes while the gateway closes.
The same `run_id` sent again, to the gateway that starts again, opens as a first run
request would; behind a separate gateway its attach is sent again. A run whose open
ended before the gateway closed gets its `200`. On the local link the closing gateway
then ends it with `run_closed`, as any live run; a separate gateway suspends it, as any
live run, for the gateway that starts again (§The gateway's link, A restart).

The gateway keeps the bytes it built for a `run_id` for 150 seconds of their `time`, by
the wall clock, half the server's window: when the same `run_id` comes again within
them, with every member but `time` the same, its labels and `about` among them, it sends
the same bytes, `time` included, for which a server that accepted them under the same
access key returns the same answer. After them, or when another member differs, it
builds the registration anew, with another `time`, and the server returns `409`
`run_id_used`. A session that stops waiting at 140 seconds and sends the same `run_id`
again at once has 10 of the 150 seconds left to get the same bytes. A session that goes
in the moment between the gateway's last look and the answer's arrival may leave a run
open, which ends `session_lost` as any run whose session sends nothing does.

**Tries as a run opens.** The gateway tries the server's registration again after a
failure that may pass, 1, 2, 4, 8 and 15 seconds after the try before ends, and then
every 15 seconds, and starts a try again only within 120 seconds of the run request's
arrival. A server that restarts within those 120 seconds therefore registers the run
once it is back. The attach behind a separate gateway has the same tries, and so does
the reload of its run configuration when it has credentials, within the same 120
seconds: when the attach ends less than a second before they end, or after them, the
reload gets one try. The run's secrets request has the same tries within the same 120
seconds too, and one try when they are over. Each try of it is a new request with a new
`timestamp`. The first has 30 seconds for its answer, and a later one the same but at
most until 130 seconds after the run request's arrival, so the session still waits for
the result. A certificate that does not verify ends the tries of the secrets request. A
reopen sends the secrets request once, since the session's next request starts the
reopen again, and a renewal waits at least 30 seconds between two requests (§Credentials,
Renewal). The gateway tries again after no answer, a transport failure or a
timeout, a `5xx`, signed or not, and a signed `429` `rate_limited`; it ignores
`Retry-After`. Every other answer is final: a `401`, any other coded refusal,
`not_found` among them, a signed answer other than a `5xx` with no code, and a document
that fails Forager's checks. The gateway builds the registration's body once, and each
try sends the same bytes, `time` included, for which a server that accepted them under
the same access key returns the same answer; the run's record has
`dev.qory.run.registered` once. Once the tries are spent the last answer is the
session's, as without them: its code and status passed on from `apiary`, with
`retry_after` from its `Retry-After` (Waiting before a request again, below), or a
`500` `internal`.

With `images`, the gateway then decides the run as the session decides it
on one machine today, in the same order, and before it sets anything: the policy in
force, from the node's policy and the run configuration, `run_configuration_invalid` for
a run configuration it refuses; what needs a wall, refused without one with
`wall_required`; the run's image among `images`, `image_unknown` for a name the machine
does not define, also for a `start` that names none of `definitions`, and
`image_not_allowed` for a reference under none of `allow`; the
credentials it resolves; and the tools it chooses beside the credentials (§Tools). The
open checks no placeholder against a variable: each join sends the names its session
passes a value for, and the gateway checks them against the run's placeholders then,
`placeholder_conflict` (Joining a session, below). A refusal with a code of
`refusal.Decides` is a `403` with that code and its names, `from: gateway`, as the
session gives them today; a refusal of the server's passes through with its status and
`from: apiary`. The checks of the session's image table and runtime, an image defined
twice, a daemon without a runtime or an `allow` that cannot be one, have no code: the session makes them before it
sends the request, as today. A `start` that names none of `definitions` is
`image_unknown` on both sides: the session refuses it before the request, and the
gateway refuses a request whose `start` is a name no definition has. A `start` written
as a reference, or without `definitions`, is `400` `invalid_request`. A refused run opens nothing: the gateway holds no
credential, starts no tool and makes no proxy secret for it. A run that fails to open
for a reason without a code is a `500` with `error: internal` and `from: gateway`. Every
refusal carries `message`, the text the session gives the user as the run's error, word
for word as today, so the user sees the line they see today. The session applies what
the answer gives and decides none of it again.

`wall_required` is a `403` from `gateway` to a run request whose `wall` is false and
whose policy in force selects what needs a wall. Its names are `tools` and `paths`, each
one the policy selects, `image=<name>` for an image the policy selects, or
`session_secrets` for a run configuration with session secrets. A credential needs no
wall: the gateway sets it for every run. The message for tools and path rules is `run it
with a wall: the policy selects tools or has path rules, and without a wall a program that
ignores the proxy is bound by neither`. The session turns it back into the error it gives
today, word for word, and writes no `dev.qory.run.refused` for it. The code is not one of
`refusal.Decides`, so a session never posts it on the link.

A run request the gateway refuses opens no run at the gateway. The session records the
`dev.qory.run.refused` it received, for every code but `wall_required` and `internal`,
only in the session's record, as with the server's `410` before `dev.qory.run.started`.
Before the server accepts the run's registration or attach, nothing reaches the server.
After it, the gateway writes its own `dev.qory.run.refused` in the run's record and posts
it: the code and `names` of its answer on the link, `status` for a code of the server's,
and `internal` with no names for a failure without a code. The session gets its answer
first, and the gateway then has up to 15 seconds to deliver the event, and spools what
is left. The gateway writes none for a server's `410`, since the server has ended the
run, and none when the session's run request has gone, since a retry of the run may still
open it. Behind a separate gateway the record of such a run is kept: a run request with
the same run key, also to a gateway that started again, is a `409` `run_attached`, and
the caller starts a new run. A session that fails after the run answer and before it
writes `dev.qory.run.started` posts its `dev.qory.run.refused` on the link: the gateway
holds that run, and delivers it.

The answer is a `200`, `application/json`, whose body is a `link-run-answer.schema.json`
document:

```json
{"version": 1,
 "run_id": "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d",
 "labels": {"forge": "example-forge", "repository": "example-namespace/project", "run_key": "rk-0001"},
 "policy": {"version": 1,
            "egress": {"mode": "enforce", "allow": ["api.example", "git.example"], "deny": ["tracker.example"]}},
 "digest": "<hex sha256 of the policy as canonical JSON>",
 "variables": {"NODE_ENV": {"value": "test"}},
 "placeholders": ["GIT_SECRET"],
 "reserved": ["EXAMPLE_SOURCE_KEY"],
 "image": {"name": "base", "ref": "registry.example/agents/base@sha256:…", "runtime": "sysbox-runc"},
 "applied": {"mode": "enforce", "allow": ["api.example", "git.example"], "deny": ["tracker.example"],
             "source": "fetched", "url": "https://apiary.example/v1/run-configuration",
             "digest": "<hex sha256 of the policy as canonical JSON>", "run_configuration": "sha256=<hex>"},
 "proxy_secret": "<the run's proxy secret>",
 "stack_proxy_secret": "<the run's stack proxy secret>",
 "certificate_authority": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n"}
```

- `run_id`, required: the request's, echoed.
- `labels`, on the local link: the run's labels as the gateway holds them, the run
  request's. The session's `dev.qory.run.started` contains exactly these labels. Behind
  a separate gateway the answer has none: the run's labels are its registration's, and
  the session's `dev.qory.run.started` has none.
- `policy`: the policy in force for the run, the one the gateway holds for it narrowed by
  the request's `narrowing`, and `digest`, the hex SHA-256 of its canonical JSON, which
  `dev.qory.run.policy_applied` reports. Each is present with the other; with neither,
  the gateway observes everything.
- `variables`: the run's variables, as a run configuration contains them (§Variables).
- `session_secrets`: the values of the run's session secrets, by name, each
  `{"value": "<the value>"}`, 1 to 16384 bytes of UTF-8 with no NUL, line breaks
  allowed, in a walled run alone (§Credentials, Session secrets). The reload answer
  never has them. Go's `server.LinkRunAnswer` prints each value as `[redacted]`. A run
  answer of more than 1 MiB is refused with `run_configuration_invalid`. Absent means
  none.
- `placeholders`: the variables the agent sees in place of a credential or a tool's
  secret the gateway holds, names alone: the session sets each to a value that is no
  credential, as it sets a credential's placeholder (§Credentials). Absent means none.
- `reserved`: the names of the variables the machine's credentials are read from: a
  walled run that passes one is refused with `variable_reserved`, and an unwalled run has
  its value left out, as today. Absent means none.
- `credential_hosts`: the hosts and placeholders of each credential the gateway holds
  for the run, from which the session reads which hosts the run's credentials cover. One
  entry per credential, in the order the policy selects them, each closed: `name`, the
  credential's name; `hosts`, 1 or more, the credential's hosts as the proxy matches
  them, which are the hosts `applied.credentials` lists for it, in its order; and
  `placeholders`, the variables the session sets to a placeholder for this credential,
  each also in `placeholders` and each once, empty when it sets none. A credential from
  the server also has `auth`, and so does a local model provider credential, its
  definition's. A host credential from the server has one entry per `apply` item, the
  answer's items when its value has `apply`, in their order: each with the item's hosts
  and its `scheme`, `username` and `header` as `auth`, and the credential's
  `placeholders` on the first entry alone, empty on the others. A harness credential
  (§Credentials, Harness credentials) and a push credential (§Credentials, Push
  credentials) have no entry. A model key, from the server or a local model provider
  credential, also has `format` and `endpoint`; its `hosts` are the endpoint's host
  alone, and its `placeholders` are empty. An entry with `format` has `auth` and
  `endpoint`, and one with `endpoint` has `format`. The session adds the variable it
  gives the default model provider credential (§Credentials, The variable of a model
  key) to the default model provider credential's `placeholders`. Names and hosts alone,
  never a secret. Absent means none.
- `default_model_provider_credential_name`: the name of the default model provider
  credential, the model key a session starts with when its join request contains none,
  an entry of `credential_hosts` with `format`: the run configuration's
  `default_model_provider_credential_name`, or the run's one model key (§Credentials,
  The default model provider credential). The join answer's
  `model_provider_credential_name` is the key each session starts with (Joining a
  session, below). Absent when the gateway holds no model key for the run.
- `image`: the image the run gets, as a definition of `images` has it, `ref` required:
  the one the policy in force selects, or the machine's default, `name` absent when the
  default is a reference. For a reference the policy names, `ref` is that reference,
  `runtime` the default's, `name` absent and `reference: true`. Present when the
  request's `wall` is true. The session's `dev.qory.session.started` reports it
  (§Images).
- `relay_image`: the reference of the machine's default image, which the relay starts
  from whatever image the run gets. Present when the request's `wall` is true and the
  machine has a default image; without one the relay starts from the run's image, one
  the machine defines, since an image by reference needs a default.
- `applied`, required: the members of `dev.qory.run.policy_applied` the gateway decides
  for the policy in force, every member but `variables`, `credential_variables` and
  `harness_hosts`, each present exactly when the gateway's is, under the rules of
  `events/run.policy_applied.schema.json`. The session's `dev.qory.run.policy_applied`
  is this object with the session's `variables`, `credential_variables` and
  `harness_hosts` added (Events, below). Its `credentials` list the run's harness
  credentials, with `purpose: harness`; a join's `dev.qory.run.policy_applied` leaves
  them out, and leaves out `credentials` when no other credential is left.
- `proxy_secret`, on the local link: the run's proxy secret (Agent traffic, below), 22
  to 256 characters of `A-Z`, `a-z`, `0-9`, `_` and `-`, which the relay's preamble
  carries as they are; the session refuses a run answer on the local link
  without one. Behind a separate gateway the answer has none: the run key opens the
  proxy's connections.
- `stack_proxy_secret`, on the local link: the run's stack proxy secret (The stack
  fetch, below), in the form of `proxy_secret`: at least 128 bits from the system's
  random source, made by the gateway for this run. After `QORY-RELAY` on the gateway's
  proxy address, it opens a connection to the run's stack proxy, which reaches
  `gateway.stack_hosts` and the run configuration's `stack_hosts` alone. Refused from the run's first join request on. Compared
  in constant time and never logged, it never leaves the machine. The session refuses
  a run answer on the local link without one. Behind a separate gateway the answer has
  none: `QORY-STACK` and the run key open those connections.
- `push_proxy_secret`, on the local link, for a run whose run configuration has a push
  credential: the run's push proxy secret (The push proxy, below), in the form of
  `proxy_secret`, made by the gateway for this run. After `QORY-RELAY` on the gateway's
  proxy address, it opens a connection to the run's push proxy, which sets the push
  credentials alone. It opens nothing once the run closes. It is compared in constant
  time and never logged, and it never leaves the machine. Absent for a run with no push
  credential. Behind a separate gateway the answer has none: `QORY-PUSH` and the run key
  open those connections.
- `certificate_authority`: the certificate of the run's certificate authority, PEM,
  present, with or without a wall, when the gateway reads inside HTTPS for the run: for
  a credential it holds, a tool it starts or a path rule, the policy's or the node's,
  and with a server always, since a reload may bring credentials or path rules and the
  agent's tools trust only what they were given at the start. Absent otherwise. Never
  its key, which stays with the gateway.
- `run_api`: the base URL of the run API for the run, the value of `QORY_RUN_API`,
  `http://run-api.qory.invalid/v1/runs/<run_id>` (§The run API). Present for a run with
  Qory Apiary, on the local link and behind a separate gateway, and absent otherwise.
  Qory Apiary serves only a run of a work item through a gateway's access key. Any other run gets a `404`, and a POST body over 64 KiB on a node's key gets `502` `answer_unverified`.
- `resume`: the run configuration's `resume`, the paused run whose runtime session
  this run continues (§The run API, The transcript of a paused run). Present when the
  run configuration has `resume`, on the local link and behind a separate gateway, and
  absent otherwise.

**The transcript request.** A session of a run whose run configuration has `resume`
reads the paused run's transcript with `GET <run.url>/<run_id>/transcript`, the path of
`run.url`, a slash, the `run_id` and `/transcript`; behind a separate gateway with the
run key, as on the join. The gateway reads `GET <run.url>/<run_id>/resume/transcript`
from Qory Apiary with its signed client, verifies the bytes against the signed digest
as it verifies a file of the run API (§The run API, A file), and streams them with
`Content-Type: application/x-ndjson`, at most 64 MiB. Bytes that fail the digest, or a
transcript over 64 MiB, end with no clean end of body: on the local link the
connection closes; behind a separate gateway, whose answers are signed whole, no answer
comes and the connection closes. The other answers:

| Status | `error` | `from` | When |
|---|---|---|---|
| `404` | `not_found` | `gateway` | the run configuration has no `resume`, or the run runs without Qory Apiary; nothing is sent |
| `404` | `not_found` | `apiary` | Qory Apiary answered a signed `404` |
| `502` | `transcript_unavailable` | `gateway` | any other answer of Qory Apiary, one that fails verification, or none; the gateway writes one line to its log |
| `410` | the end's code | `gateway` | the run ended at the gateway |

**The host calls.** Four requests of the link reach Qory Apiary for the run's host work,
and no container reaches them: the link's socket and the run key never enter one, and
the run API's route serves none of their paths (§The run API). `qory` sends them from the
host, as `Run.NextSession`, `Run.PushedCommits`, `Run.Findings` and `Run.PostFindings` in
Go:

| Request | Qory Apiary's | Largest body | Largest `2xx` body |
|---|---|---|---|
| `POST <run.url>/<run_id>/next-session` | `POST <run.url>/<run_id>/next-session` | 4 KiB | a `200` of 1 MiB, the run documents' limit, and any other `2xx` of 64 KiB |
| `POST <run.url>/<run_id>/pushed-commits` | `POST <run.url>/<run_id>/pushed-commits` | 64 KiB | 64 KiB |
| `GET <run.url>/<run_id>/findings`, GET findings | `GET <run.url>/<run_id>/findings` | none | a `200` of 16 MiB, and any other `2xx` of 64 KiB |
| `POST <run.url>/<run_id>/findings`, POST findings | `POST <run.url>/<run_id>/findings` | 8 MiB | 64 KiB |

Qory Apiary returns a next-session answer with `200`. The gateway reads at most one
byte over the limit of the answer's status, so a `201` of more than 64 KiB is a `502`,
as any answer over its limit.

Only a gateway with no link socket, `gateway.Config.NoLinkSocket` as `qory run` starts
it, keeps the host calls to the process that holds the link in memory. With a socket,
any process of the session's user that reaches the socket can send them for a local
run whose id it knows (The local link, above).

Each goes to the path of `run.url`, a slash, the `run_id` and the last part of the call's
path; behind a separate gateway with the run key, as on the join. A `POST` has
`Content-Type: application/json`. A GET findings has no body: one with a `Content-Length`
over 0 or a chunked body gets the gateway's `400`, and the gateway ignores a
`Content-Type` a caller sends with it. The method is part of the call: the gateway never
sends a `GET` on as a `POST`, nor a `POST` as a `GET`. The bodies
are qoryai/integrations' documents, such as `next-session-request.schema.json` and
`next-session-answer.schema.json`, and for findings `findings.schema.json` and
`findings-post.schema.json`: Forager reads none of them, and checks only the media type
and the size. The gateway sends the body as it came to Qory Apiary's run endpoint,
`run.url` of the discovery, signed with its access key as every request of the run API
(§The run API, What Qory Apiary gets), within 60 seconds. It sends a `POST` once, and
nothing again after a failure. A GET findings may reach Qory Apiary twice, when Qory
Apiary closes a connection that the gateway kept open before any answer. A `2xx` of
Qory Apiary's that verifies under the pin passes with its status and its body, with
`Content-Type: application/json` when it has one: a next-session answer's `200`, a
pushed-commits answer's `204` with no body, a findings answer's `200`. The session
waits 6 minutes at most, and sends nothing once the run's close began or for a run without
Qory Apiary. Behind a separate gateway, the 6 minutes have these parts. The request's
head has 10 seconds to arrive. A reopen of the run takes up to 120 seconds. The body has
60 seconds to arrive after the reopen. Qory Apiary has 60 seconds to answer. The answer
has 60 seconds to be written. 50 seconds are left for the connection. If the wait ends,
read the findings before you send the POST findings again (A POST findings again, below). The
other answers:

| Status | `error` | `from` | When |
|---|---|---|---|
| Qory Apiary's | Qory Apiary's | `apiary` | a signed answer of Qory Apiary's with a code and a status from `400` to `599` but `401` and `410`, such as `409` `run_ended` or `503` `unavailable`, with its `names` and its `message`; a name that contains a secret is a phrase in its place. With a `Retry-After` of whole seconds, such as on a `429` `rate_limited`, it has `retry_after`, those seconds (Waiting before a request again, below) |
| `400` | `invalid_request` | `gateway` | a GET findings with a body; a `POST` with a `Content-Type` other than `application/json`, or whose body the gateway did not read whole, on the local link a POST findings body that did not arrive within 60 seconds among them; on the local link, a run id of no run there; nothing is sent |
| `400` | `run_key_invalid` | `gateway` | behind a separate gateway, a run id that is not the run key's; nothing is sent |
| `404` | `not_found` | `gateway` | the run runs without Qory Apiary; nothing is sent |
| `413` | `payload_too_large` | `gateway` | the body is over its limit; nothing is sent. A POST findings whose `Content-Length` is over 8 MiB gets it with none of the body counted. On the local link the gateway reads none of it; behind a separate gateway it reads up to 8 MiB and one byte, only to sign the `413`. For a POST findings body over 8 MiB, the session's link returns an error with nothing sent, so only another client gets this `413` |
| `429` | `rate_limited` | `gateway` | a GET findings or a POST findings of a run that has one of the same method in flight, nothing of which is sent; a POST findings body over 1 MiB, nothing of which is sent, or a GET findings answer over 1 MiB, which the gateway drops, while the gateway's 512 MiB are full (below); no `retry_after` |
| `410` | the end's code | `gateway` | the run ended at the gateway: nothing is sent, or the gateway cancels the request it sent |
| `502` | `apiary_unavailable` | `gateway` | no answer of Qory Apiary's, one that fails verification, an unsigned `401` among them, a signed `410`, an answer with no code that is no `2xx`, a `2xx` over its limit, or a `2xx` body without `Content-Type: application/json`; the gateway writes one line to its log |
| `503` | none | | no body: the gateway closes and suspends the run, before the send or while Qory Apiary has the request, or behind a separate gateway the run's reopen goes on; send the request again, but a POST findings as below |

**What a findings call takes.** The gateway keeps at most 512 MiB of bodies and answers
(§The run API, The limits), and a POST findings body and a GET findings answer count there
past the first 1 MiB of each. A body counts as its bytes arrive, before the gateway signs
it, until the call to Qory Apiary ends. An answer counts as its bytes arrive, before the
gateway verifies it, until its write to the caller ends, within 60 seconds. Behind a
separate gateway, the copy of a `2xx` that the gateway signs counts too, until its write
ends. The other host calls have no body or answer over 1 MiB, so they take none of the
512 MiB.

A run has at most one GET findings and one POST findings in flight. A second one of the
same method gets the `429`, and the gateway reads its body only to drop it, or behind a
separate gateway to sign the `429`. The gateway reads no body until it checks the run
id, the run's end, the head (a GET findings with a body, or a `Content-Length` over
8 MiB), and whether the run has one in flight. Behind a separate gateway, it also checks
first whether the gateway's close began. The body of a request that fails one of these
checks counts nothing. Behind a separate gateway, the gateway reads the body of a run that
it reopens only once the reopen ends, so the body counts nothing during the reopen, up to
120 seconds, and then has 60 seconds to arrive. A POST findings body has 60 seconds to
arrive. Behind a separate gateway, the gateway signs its answer to a POST findings
that fails one of these checks, such as the `413` and the `429`, or whose run does not
reopen, the `503`, over the body: the body, up to 8 MiB and one byte, has 10 seconds to
arrive, or the connection closes with no answer. A request is in flight until the gateway writes its answer, at most 60
seconds after the call to Qory Apiary ends. Behind a separate gateway, only a GET
findings `200` is written in flight. For any other answer, the request is in flight only
until the gateway has the answer to sign. A caller that hangs up while Qory Apiary has
its request ends the call. A GET findings with a body gets the `400` and is never in
flight. Every refusal of a GET findings with a body closes the connection right after
it, and the gateway waits for none of the body.

**A POST findings again.** Qory Apiary has no key for a repeated POST findings: a second
request with the same raises makes new findings. Nothing was sent for a session's error
before the send: in a closed run, which wraps `session.ErrRunClosed` in Go, in a run
without Qory Apiary, and for a body over 8 MiB; and for the gateway's `400`, `404`,
`413` and `429`. After any other error, Qory Apiary may have stored the findings: read
them with GET findings before you send the POST findings again.

**Waiting before a request again.** When Qory Apiary's coded refusal of a host call
has `Retry-After: 7`, the link refusal has `"retry_after": 7`, and `Run.NextSession`,
`Run.PushedCommits`, `Run.Findings` and `Run.PostFindings` return an `*accesskey.Refusal`
whose `RetryAfter` is 7 seconds. A run that did not open has the same from the last
answer of Qory Apiary as the run opens: to its registration or attach, the reload after
the attach, or its secrets request. When that answer is a coded refusal with
`Retry-After: 7`, the link refusal has `"retry_after": 7`, and the refusal that
`server.Link.OpenRun` returns has `RetryAfter` 7 seconds; the gateway's tries before it
ignore `Retry-After` (Tries as a run opens, above). Wait that long before you send the
request again. On the local link, send the run request with a new `run_id`: the refused
one is `run_id_used`. Behind a separate gateway, a refused attach leaves the run key free
to send again. The gateway reads only a `Retry-After` of digits alone, sent once, and
passes a wait over 31 days as 31 days. For `Retry-After: 0`, an HTTP date, any other form
and no `Retry-After`, the link refusal has no `retry_after`, and `RetryAfter` is 0. A
`5xx` with the code `internal` is a `*server.StatusError`, with no wait. `Retry-After` is
outside the signature of Qory Apiary's answer (§Signed answers), as on the run API's
route.

A `410` on the link ends the session's run, and only the gateway ends a run there, so
Qory Apiary's `410` is a `502`. Qory Apiary returns the same result for a next-session or
pushed-commits request it already took: a second next-session request for the same
session gets the same answer, and a second pushed-commits request adds no commit the run
already has, so a caller may send either again after a `5xx` or a transport failure. This
is not so for a POST findings (A POST findings again, above).

**Joining a session.** The run answer opens the run; each session then joins it with a
`POST` to `<run.url>/<run_id>/sessions`, the path of `run.url`, a slash, the `run_id`
and `/sessions`: `/v1/run-configuration/<run_id>/sessions` on the local link and
`/qory-link/run-configuration/<run_id>/sessions` behind a separate gateway, with
`Content-Type: application/json`, whose body is a `link-join-request.schema.json`
document:

```json
{"version": 1,
 "passes": ["HOME", "NODE_ENV", "PATH"],
 "model_key": true,
 "model_provider_credential_name": "backup"}
```

- `passes`, required: the names of the variables the session passes a value for, in
  what it inherits, what the harness sets and its variables: names alone, never a
  value, each in the grammar of a variable's name (§Variables). The session leaves out a
  name outside that grammar, which can match no placeholder. An empty list means none.
  The gateway checks the names against the run's placeholders, those of the credentials
  and the tools it holds for the run, and answers the join with `403`
  `placeholder_conflict` when one is among them. The run stays open, and the sessions
  that run go on.
- `model_key`, required: whether the gateway sets a model key for this session's
  requests. The session sends `false` for a session with no runtime and `true` for
  every other. When it is `false`, the gateway's proxy sets no model key, the active key
  neither, from the join's `200` until the gateway receives the session's
  `dev.qory.session.exited`, and then sets the active key again; the answer has no
  `model_provider_credential_name`.
- `model_provider_credential_name`: the name of the model key the session starts with,
  one of the model keys the gateway holds for the run: a credential stored in
  Qory Apiary, or a local model provider credential. Absent, it means the default
  model provider credential, or, when the default model provider credential is in a key
  group, that group's active key. The name of a key of a key group means that group's
  active key: the key the proxy switched to after a limit refusal. The name of a key of
  the default model provider credential's group that is not active means the active key
  too. For a group other than the default model provider credential's that no session
  used yet, it means the named key, or, when it is in cooldown or out, the key a limit
  refusal switches to. When no key of that group is usable, it means the named key: the
  session's first request with the group's placeholder gets the gateway's `429` with no
  `Retry-After`, and the answer to its next batch has `stop` (§Credentials, Several
  model keys). The name of a local model provider credential means that key alone. A
  request with `model_key` `false` may not contain it.

The answer is a `200`, `application/json`, whose body is a
`link-join-answer.schema.json` document:

```json
{"version": 1, "session": 1, "model_provider_credential_name": "backup"}
```

- `session`, required: the session's number in the run, from 1. The gateway numbers the
  run's join requests that it answers `200` or `403`, in the order they arrive. The
  session sends one join request at a time. A `403` contains no number, and the
  refused join's number is one more than the number of the run's join before it. The
  session's `dev.qory.session.started` and
  `dev.qory.session.exited` contain it. The build join gets no number (The build join,
  below), so the agent's join after it is session 1.
- `model_provider_credential_name`: the name of the model key the session starts with,
  an entry of the run answer's `credential_hosts` with `format`: the request's
  `model_provider_credential_name`, or the run's active key. The session gives the
  runtime the variable and the endpoint of this one alone (§Credentials, The variable of
  a model key); a session with no runtime gets neither. Absent when the gateway holds no
  model key for the run, or when the join request's `model_key` is `false`.

A join is open from the gateway's `200` to it until the gateway receives the session's
`dev.qory.session.exited`. The gateway refuses a join while another join of the run is
open.

The gateway answers a join it does not accept with a code that already exists:

| Status | Code | When |
|---|---|---|
| `400` | `invalid_request` | a body the schema refuses, a member it does not define among them, and a `model_provider_credential_name` beside a `model_key` of `false`; a `model_provider_credential_name` that names no model key of the run; a join while another join of the run is open; a build join after a numbered join; and on the local link a `run_id` of no run of this gateway's |
| `409` | `join_in_build_phase` | a join without `build` while the run is in its build phase (The build join, below) |
| `409` | `build_join_used` | a build join of a run that had its build join |
| `409` | `build_join_after_switch` | a build join of a run that switched its image |
| `400` | `run_key_invalid` | behind a separate gateway, a `run_id` that is not the run key's |
| `403` | `placeholder_conflict` | a placeholder of a credential or a tool the gateway holds for the run among `passes`; the run stays open |
| `410` | the code of the run's end | a run that has ended, with the code and the `from` of its end at the gateway, as for a reload (The end of a run at the gateway, below) |

The session makes its checks of a session, such as its mounts, after the join answer. A
join that the gateway answers with a `403`, or that fails those checks, writes
`dev.qory.session.exited` with `state: failed`, `exit_code: -1`, the refusal's code as
`reason` and `duration_ms: 0`, and no `dev.qory.session.started` (§Sequence, The run and
its sessions). The run stays open.

Behind a separate gateway, the session sends a join request again, unchanged, after a
try that gets no answer (the connection does not open, its TLS or its binding fails, or
it resets or times out) and after a `503` with no code: the gateway may be restarting.
It tries for up to 120 seconds, with waits of 1, 2, 4 and 8 seconds, then 8 seconds
each. Before each try after the first it flushes its batches, so the previous session's
`dev.qory.session.exited` reaches the gateway before the join; a batch the gateway did
not accept is posted again at each of these waits, so a gateway back within the 120
seconds gets the batch and then the join within one wait. Every other answer, a `400`,
`403` or `410` among them, ends its tries, and the join has that answer. A join with
no answer after 120 seconds fails as after one try. When the flush at the end of the
previous join ended before the gateway accepted that session's events, the session
sends the next join request only once the gateway accepted them, flushing at the same
waits for up to 120 seconds; after them the join fails with no request sent. A gateway
that restarted in between then never takes the request for a repeat of the previous
join. On the local link the session sends a join request once.

Behind a separate gateway, a join request that repeats the last join the gateway
numbered gets that join's answer again, and nothing is numbered anew: for a join
answered `200`, the same `200`, with the same session number and model key; for a join
answered `403` `placeholder_conflict`, the same `403`, as long as the request's `passes`
still contain a placeholder of a credential or a tool the gateway holds for the run. A
join request repeats the last join when that join's session has neither started nor
exited and the request has the same `passes`, `model_key` and
`model_provider_credential_name`. The gateway writes each join it numbers to
`joins.jsonl` before it sends the join's answer (The record files), so a repeated join
request gets the same answer from the gateway that starts again.

**The build join.** A run that builds its image joins one session for the build before
any other join. Its join request has `build: true` and `model_key: false`:

```json
{"version": 1, "passes": ["HOME", "PATH"], "model_key": false, "build": true}
```

The answer is a `200` with `build` and no session number:

```json
{"version": 1, "build": true}
```

- The build join closes the stack proxy, as every join does. Its session gets no model
  key.
- The session writes a step of kind `build_join` around it (§The events). The build
  join is open from its `200` until the gateway receives that step's
  `dev.qory.run.step_exited`. A `dev.qory.run.exited` while it is open is refused.
- The build session runs in the run's opening image, with no runtime
  (`SessionSpec.Build`, `SessionSpec.Runtime` nil). A building run opens in the run
  request's `images.start` when its policy selects no image: qory sets it to its
  machine's build image, with nested Docker, and the image of the switch still starts
  as any image by reference does (§Images, The start image). The build session runs in
  `sessions/build/` of the run directory. It gets `QORY_RUN_ID` and no `QORY_SESSION`,
  `QORY_RUN_API` or `QORY_HOST_URL`, and no proxy password. It gets none of the run's
  variables (§Variables): none of the server's, the run's, the machine's or the
  harness's defaults, also by an `AGENT_` name, `QORY_RUN_SYSTEM` and
  `QORY_RUN_REPOSITORIES` among them. The names Forager, the wall and nested Docker set
  still reach it, such as the proxy variables, `NO_PROXY`, the CA variables and
  `DOCKER_CONFIG`, and so do the harness's computed values and the environment the
  session inherits: qory passes there only what the build needs. A run without a wall
  cannot switch, and the session refuses its build join before the request.
- A build join whose request got no answer may have reached the gateway. The session
  then takes no other call of the run but its close.
- It has no number in `joins.jsonl`, in the session events or in the close rules: a
  run with a build join and no other join closes as a run with no join, for example
  with `no_session` or `image_missing`.
- A run whose run configuration has a build-only credential is in its build phase until
  it switches its image (§Credentials, Build-only credentials). In it, the gateway takes
  the build join alone: any other join is `409` `join_in_build_phase`.
- A run takes one build join. The same request again, after a try with no answer, gets
  the same answer, as a repeated join does. Another build join is `409`
  `build_join_used`, and one after the switch `409` `build_join_after_switch`.

**Switching the image.** Once the build join's step exited, the session switches the
run to the image the build made: a `POST` to `<run.url>/<run_id>/image`, with
`Content-Type: application/json`, whose body is a
`link-switch-image-request.schema.json` document:

```json
{"version": 1, "ref": "registry.example/build/app@sha256:…"}
```

The answer is a `200` whose body is a `link-switch-image-answer.schema.json` document,
with the run's image from now on: the reference, the runtime and `docker` of the
`images.prefixes` entry that covers it, or else the default image's runtime, never the
start image's, and no nested Docker, and `reference: true`. Its `credential_hosts` are
the run answer's from now on, without the build-only credential; absent means the run
holds none.

```json
{"version": 1, "image": {"ref": "registry.example/build/app@sha256:…", "runtime": "sysbox-runc", "reference": true},
 "credential_hosts": [{"name": "registry", "hosts": ["registry.example"], "placeholders": []}]}
```

- The gateway takes one switch per run, after the build join's step exited and before
  any other join. The same switch again, after a try with no answer or a `503`, gets
  the same answer and changes nothing, also after a restart.
- Behind a separate gateway, the gateway writes `image-switch.json` before it answers
  (The record files).
- The switch puts a new policy in force, as a reload does. The proxy leaves the
  build-only credential out and closes every terminated tunnel to its hosts. The digest on
  the answer changes, so the session reloads and writes the
  `dev.qory.run.policy_applied` of the reload's `applied`.
- From the switch on, a reload answer has the switched image.
- The session uses the answer's `credential_hosts` in place of the run answer's: from
  the switch on, the build-only credential's hosts count neither for the image's fetch
  nor for a join.
- After the switch's `200` the session removes the run's wall, made for the opening
  image, and starts it again for the switched image: its networks, the relay and the
  run's forwarder, which checks the run API's POSTs when the caller set the check
  before or after the build join (`Run.SetRunAPICheck` in Go). It then reloads the
  run's configuration and records the reload's `dev.qory.run.policy_applied` before
  the switch returns, so nothing after it reads
  the build-only credential. Until the switch, the session itself refuses any other join, a step
  container, the setup and the image's fetch; it refuses a switch to another reference
  after a switch without a request.

| Status | Code | When |
|---|---|---|
| `400` | `invalid_request` | a body the schema refuses, or a run without a wall |
| `403` | `image_not_pinned` | a reference that is not pinned by digest |
| `403` | `image_not_allowed` | a reference under none of the machine's allowed prefixes (§Images) |
| `409` | `switch_not_ready` | no build join whose step exited |
| `409` | `switch_after_join` | a switch after a numbered join |
| `409` | `image_switched` | a switch to another reference after the switch |
| `410` | the code of the run's end | a run that has ended |

**Events.** The session posts its events to `events.url`, in batches cut as toward the
server (§The server, Delivery), with `Content-Type: application/cloudevents-batch+json`.
The body is a `link-batch.schema.json` document: events of the run as
`event.schema.json` defines them, with their ids and without `sequence`, in the
session's order. The gateway numbers the run's stream: one `sequence` per run, from
`0000000001` and contiguous, as §The events requires. Into a session's run it merges its
`dev.qory.run.egress`, `dev.qory.run.egress_ended` and `dev.qory.run.target_write` and, when it ends the run, the `dev.qory.session.exited` of a
join that is open and then its `dev.qory.run.exited`, with the reason it ended the run
with (The end of a run at the gateway, below), or `gateway_lost` when it sends its
record again. It numbers an event once, by its id, so a batch the
session sends again is not numbered twice, and it delivers the stream to the server under
its access key. The gateway is the node toward the server, so it registers the run, or
behind a separate gateway attaches it, and writes `dev.qory.run.registered`; the session
registers nothing on the link, and a link batch holds no `dev.qory.run.registered`.
`dev.qory.run.policy_applied` is the session's: the session writes it from the run
answer's `applied` at the open, with an empty `variables`; at each join, after its
`dev.qory.session.started`, with that session's `variables`, `credential_variables` and
`harness_hosts`; and again from the `applied` of a reload answer whose digest changed,
at the sequence where the new configuration takes effect, with the variables of the
session that runs then. Only the session has a session's resolved variables, the
variables it chose and the harness's hosts. From the moment a reload puts a new policy
in force on the run's proxy, the gateway holds every `dev.qory.run.egress`,
`dev.qory.run.egress_ended` and `dev.qory.run.target_write` of the run, those of the tunnels the policy closed first,
then each connection decided after, in the order it wrote them, and numbers them right
after the session's `dev.qory.run.policy_applied` of that policy, so
no connection under a policy precedes its event (§The server, Reload, rule 1); a
connection the gateway saw before the switch keeps its place, and when the run ends
before the session writes the event, what is held comes right before the run's final
event. The session keeps a separate file record of its events, numbered as today (§The
record files): that record is the session's, not the run's stream. The gateway keeps the
record of what it sent, which `qory run resend` sends again through `gateway.Resend`
(§The server, After Forager stops unexpectedly). The gateway answers a batch as the
server does: a `2xx` is accepted. A batch is of the run it names, checked before its
body is read: on the local link the one value of its `X-Qory-Run-Id`, which the session
sets to the run's id on every batch, and behind a separate gateway the run of the run
key it carries. On the local link a batch with no `X-Qory-Run-Id`, with two, or with the
id of no run of this gateway's is `400` `invalid_request`, which ends no run, so no run
can be probed. Behind a separate gateway a batch of a run the gateway does not hold is a
`410`, of the run's end while the gateway keeps it, 15 minutes after its record is
flushed, and `run_closed` after, or for a run that never opened there. Once the run
key's `attach_by` plus a skew of 300 seconds has passed, by the gateway's clock, a batch
of a run the gateway holds nothing of, its record included, is `409` `run_key_expired`
instead (The run key on the one address, above). A batch whose body does not arrive
whole, its client gone before the end, is `400` `invalid_request` too, and ends no run.
Any other `400` `invalid_request` to a batch, one over the size limit or one that does
not decode among them, ends its run at the gateway: the gateway writes
`dev.qory.run.exited`, `failed` with `reason: batch_refused`, since it no longer accepts
the session's stream, refuses the run's proxy secret, or behind a separate gateway its
run key on a bound connection's `QORY-RELAY`, and answers the session's further requests
with a `410` `batch_refused` (The end of a run at the gateway, below). The session stops
the runtime as after a `410` and records `dev.qory.run.exited`, `failed` with `reason:
batch_refused`, only in the session's record. Anything else but a `2xx`, that `400` or a
`410` is retried.

A session writes no event the gateway decides, but the decisions of the route to
`host.qory.invalid`, which the session's forwarder serves (§The route to the caller).
The gateway refuses a batch with a `400` `invalid_request`, and numbers nothing of it,
when any of its events:

- has a `subject` that is not the batch's run, the one its `X-Qory-Run-Id` names on the
  local link, or its run key's behind a separate gateway;
- has a type the gateway writes, `dev.qory.run.registered`,
  `dev.qory.run.egress_ended` or `dev.qory.run.target_write`;
- is a `dev.qory.run.egress` that is neither a decision of the route to
  `host.qory.invalid` nor the forwarder's refusal of a run API request that no session
  sent: the gateway takes the first only with `channel: qory_host`,
  `rule: wall:qory-host`, `host: host.qory.invalid`, `port: 80` and `method: HTTP`,
  and the second only with `channel: run_api`, `rule: wall:run-api`,
  `host: run-api.qory.invalid`, `port: 80`, `method: HTTP`, `decision: denied`,
  `outcome: refused` and `status: 403` (§The run API, The record); each with no
  `credential`, `tool` or `path_rule`. Its report line contains the first field that
  differs and its value, such as `a run.egress from the session whose port is 443, not
  80`;
- is a `dev.qory.run.started` whose `opened_by` is not `run`, or whose `labels`
  differ from the run's labels as the gateway holds them, none behind a separate
  gateway;
  or is a `dev.qory.run.started` when the run already has one with another id: a run
  has at most one;
- is an event, by an id the gateway has not numbered, after the run's
  `dev.qory.run.exited` or `dev.qory.run.refused`: nothing follows either; or is a
  `dev.qory.run.refused` after the run's `dev.qory.run.started`, whose place it takes;
- is a `dev.qory.run.exited` other than the close's: one with a `reason` other than
  `timeout`, `interrupted`, `no_session`, `model_key_limit`, `image_missing`,
  `image_user_root`, `image_access_denied`, `image_rate_limited`,
  `image_registry_unreachable`, `workflow_not_in_harness`, `read_needs_wall`,
  `read_needs_setup_outside`, `read_needs_setup_removed`,
  `write_needs_wall` and a starter's reason; one with a starter's reason (a code that is
  none of Forager's reserved codes and none of the ten codes from `image_missing` to
  `write_needs_wall` in this list) that is not `failed`; one with `no_session`,
  `image_missing`, `image_user_root`, `image_access_denied`, `image_rate_limited`,
  `image_registry_unreachable`, `workflow_not_in_harness`, `read_needs_wall`,
  `read_needs_setup_outside`, `read_needs_setup_removed`
  or `write_needs_wall` after the gateway numbered a join of the run; or one with
  `image_missing`, `image_user_root`, `image_access_denied`, `image_rate_limited`,
  `image_registry_unreachable`, `workflow_not_in_harness`, `read_needs_wall`,
  `read_needs_setup_outside`, `read_needs_setup_removed`
  or `write_needs_wall` that is not `failed` with `exit_code` `-1`; or one with
  `model_key_limit` that is not `paused`, before the gateway numbered a join of the run,
  or after a last `dev.qory.session.exited` with another reason. A session's batch
  contains only the close's `dev.qory.run.exited`, with the caller's outcome, its time
  limit, its stop from where it was started, its pause after a limit refusal, a close
  with no join, a close with no join after the fetch of an image its registry, or the
  registry's mirror, does not have, or whose user is root, a close with no join after
  the check of an image its registry refused, rate-limited or did not reach, a close
  with no join of a run whose workflow is not in the harness, or a close with no join of
  a read run that has no wall, whose setup is set to run inside the agent's container
  or whose setup container could not be removed, a close
  with no join of a run whose access is not read and that has no wall, or a close
  `failed` with a starter's reason, before or after a join, and the gateway writes the
  event of every other reason itself (The end of a run at the gateway, below); or is a
  `dev.qory.run.exited` while a join is open, from the gateway's `200` to it until the
  gateway numbers its `dev.qory.session.exited`;
- is a `dev.qory.session.started` whose `session` is not the number of a join the
  gateway answered `200`, or the second of one number, or one after the
  `dev.qory.session.exited` of its number; or a `dev.qory.session.exited`
  whose `session` is the number of no join the gateway answered `200` or `403`, or the
  second of one number; or a `dev.qory.session.started` while another session of the
  run has no `dev.qory.session.exited`;
- is a `dev.qory.run.policy_applied` that is not `applied` from an answer of this run,
  the run answer's or a reload answer's, with the session's members added: every
  member the gateway decides, `mode`, `allow`, `allow_first`, `deny`, `source`, `url`, `digest`,
  `run_configuration`, `node_policy`, `paths`, `credentials`, `tools`, `image` and
  `terminated`, present exactly when that `applied` holds it and equal to it. Only
  `harness_hosts`, `variables`, the variables' names and their sources, and
  `credential_variables` are the session's. A join's may also equal that `applied`
  without its harness credentials (The run answer, `applied`). The gateway accepts one that matches any policy it has put in force for the
  run, so a batch in flight during a reload is not refused;
- is a `dev.qory.run.refused` whose `code` is not one the session sets, the
  codes of `refusal.Decides`: `run_configuration_invalid`, `tool_unknown`,
  `image_unknown`, `image_not_allowed`, `image_user_root`, `image_missing`,
  `image_access_denied`, `image_rate_limited`, `image_registry_unreachable`,
  `variable_reserved`, `placeholder_conflict`, `model_key_missing`,
  `mount_contains_forager_files`, `mount_mode_conflict`, `mount_target_conflict`,
  `mount_shared_with_run`, `mount_through_link`, `engine_unreachable`,
  `workspace_shared_with_build` and `credential_conflict`. So a
  gateway's code `run_id_used`, the old codes `run_credential_refused`,
  `target_differs_from_credential` and `differs_from_credential`, the gateway's
  `run_closed` and every code of the server's are refused; and so is a `dev.qory.run.refused` with a name of the form
  `<member>=<value>`, a member being `labels.<key>` or `about.details.<key>`, the form
  only those old refusals carried.

`link-batch.schema.json` states what a schema can: neither type the gateway writes, and
a `dev.qory.run.egress` as `events/run.egress.schema.json` has it, whose values the
gateway checks so that its report line contains the field; an
`opened_by` of `run`, `timeout`, `interrupted`, `no_session`, `model_key_limit`,
`model_key_switch` and `model_key_unauthorized` as the only ones of Forager's reasons of
a `dev.qory.run.exited`, `cancelled` as the state of `timeout` and `interrupted`,
`paused` as the state of `model_key_limit` and `model_key_switch`, `failed` as the state
of `model_key_unauthorized`, and `124` as the exit code of
`timeout`, a `dev.qory.run.refused` code among the session's, and no name of the form
`<member>=<value>`; and of a `dev.qory.session.exited`, the rules of
`events/session.exited.schema.json` (§The events, How a session ends) and the session's
reasons alone: `timeout`, `interrupted`, `model_key_limit`, `model_key_switch` and
`model_key_unauthorized`, or a code of
`refusal.Decides` with `state: failed`, that of a refused join and that of the wall's
refusal at the join after `dev.qory.session.started`; and with no reason, no `signal`
and `exit_code` `-1`, `state: failed`, a failure at the join after
`dev.qory.session.started` and before the runtime starts. The gateway checks the rest.

**A stop in a batch's answer.** When the run's proxy has passed a model provider's limit
refusal to the session, or every key of the session's key group is in cooldown
(§Credentials, Several model keys), the gateway's `2xx` to the session's next batch has
a body, `application/json`, a `link-batch-answer.schema.json`
document:

```json
{"stop": {"reason": "model_key_limit"}}
```

Behind a separate gateway the answer is signed, as every answer on a bound connection
is. The session stops the runtime as at the run's time limit and writes
`dev.qory.session.exited`, `paused`, with `reason: model_key_limit` and the runtime's
`exit_code`, or `-1` with its `signal`. `session.Result` contains the reason. Before the
session writes the `dev.qory.session.exited` of a runtime that exited by itself, it
posts the batch it holds and reads the answer, so a stop that comes as the runtime exits
still sets the reason. The run stays open, so its host work goes on, such as qory's
`push` step, and its caller closes it `paused` with `model_key_limit` and the last
session's exit code (§The events, How a run ends). Any other `2xx` body, or none, means
the session goes on. The stop comes only in the answer to a batch: a session whose
runtime writes no event gets it with the batch of its next heartbeat, up to
`interval_seconds` later, and the runtime goes on until then.

`stop.reason` has two more values, for a key the model provider returned `401` for
(§Credentials, Keys out after a 401): `model_key_switch`, when a key of the session's
group is usable or has its renewal pending, for every format, and
`model_key_unauthorized`, when every key of the session's group is out after such a
`401`:

```json
{"stop": {"reason": "model_key_switch"}}
```

The session stops the runtime as for `model_key_limit` and writes
`dev.qory.session.exited` `paused` with `model_key_switch`, or `failed` with
`model_key_unauthorized`, whatever the runtime's exit status; its caller closes the run
with the same state and reason.

The gateway puts the stop in its answer to a batch that reaches it after the proxy
passed the refusal or the `401`, and clears the stop once it accepts the session's
`dev.qory.session.exited`. A runtime that writes nothing after the refusal and exits
leaves no such batch, so when every event the session queued before the exit was in a
batch whose post began before it, the session writes a `dev.qory.run.heartbeat` after
the exit and reads the answer to its batch before it writes
`dev.qory.session.exited`.

**Heartbeats and liveness.** A run has one source of heartbeats. For a session's run,
the session's `dev.qory.run.heartbeat` events on the link, every `interval_seconds` of
the link's discovery, are the run's heartbeats: the gateway numbers and forwards them
like any other event of the session's, and they are its sign that the session lives,
judged by their arrival, not by the server's rule (§The server). When the
session sends nothing for 3 × `interval_seconds`, counted from the run answer and again
from each request of the session's, the gateway ends the run with
`dev.qory.run.exited`, `reason: session_lost`, and answers the session's later requests
with a `410` `session_lost` (The end of a run at the gateway, below). When the gateway
stops, the server receives no events from it; when `qory run resend` sends the run's
record again, through `gateway.Resend`, the resend writes `dev.qory.run.exited` with
`reason: gateway_lost`.

**The end of a run at the gateway.** When the gateway ends a session's run, with
`session_lost`, `batch_refused`, `stopped` or the starter's outcome, it writes the run's
`dev.qory.run.exited` itself, with the state and the reason of that ending (§The events,
How a run ends) and `exit_code: -1`, as with `session_lost`: it holds no exit status of
the runtime's. When a join with a `dev.qory.session.started` is open (Joining a session,
above), the gateway first writes that session's `dev.qory.session.exited`, with the same
`state`, `reason` and `exit_code: -1`, no `signal`, and `duration_ms` from the session's
`dev.qory.session.started` to the run's end; the `dev.qory.run.exited` follows it. An
open join with no `dev.qory.session.started` gets no event. The
gateway numbers both events into the run's stream and delivers them toward the server.
It answers the session's next request on the link, and every one after it, with a `410`.
Every `410` on the link is a `link-refusal.schema.json` document, its `from` what ended
the run, and its `message` the text the session gives the user; a `410` that ends a run
carries the `state` and the `reason` of the gateway's `dev.qory.run.exited` of it, the
reason absent when that event has none: `{"error": "<code>", "message": "…", "from":
"gateway", "state": "cancelled", "reason": "stopped"}`. That `state` is `succeeded`,
`failed` or `cancelled`, never `paused`, since the gateway's endings never pause a run. `from` is `gateway` on every
`410`, since only the gateway ends a run there, and the code says why:

| Code | From | Cause |
|---|---|---|
| `stopped` | `gateway` | the run's starter ended the run; `state` and `reason` are the starter's outcome and reason, or `cancelled` and `stopped` when it gave no outcome, and `outputs` the outcome's outputs |
| `session_lost` | `gateway` | the session was silent for 3 × the heartbeat interval (Heartbeats and liveness, above); `failed` and `session_lost` |
| `batch_refused` | `gateway` | the gateway refused a batch from the run's session (Events, above); `failed` and `batch_refused` |
| `run_closed` | `gateway` | the run had already ended otherwise: after the session's final event, or when the gateway stops; no `state` |

**The end member.** When the server's signed `2xx` to a batch of the run carries `end`,
the outcome the run's starter gave (§The server, The end member), the gateway ends the run
with it, a direct node's gateway and a separate gateway alike: code `stopped`, from
`gateway`, and the gateway's `dev.qory.run.exited` of it has the outcome's `state`,
`reason` and `outputs`, and `exit_code: -1`. An `end` `cancelled` with no reason gives the reason
`stopped`, the starter ending the run with no outcome. The gateway still numbers the
run's last events and its `dev.qory.run.exited` and delivers them, and ignores any
later `end`, the first having ended the run. The session's next request is the `410`
`stopped` with that state, reason and outputs, its message "the run has ended: <state>, <words>":
the reason's words, `no outcome given` for `stopped`, and any other reason with spaces
for its underscores, "the run has ended: failed, checks failed" for `checks_failed`;
with no reason, "the run has ended: <state>", "the run has ended: succeeded".

The session stops the runtime as at its time limit, records its
`dev.qory.session.exited` and then its `dev.qory.run.exited`, each with the `410`'s
state and reason, and its code as the reason after a `410` without a state, and
`exit_code` `-1`, only in the session's record (§The events, How a run ends), and posts
nothing more on the link. A `410` with another code, or none, is `run_closed`.

**A session's run behind a separate gateway whose session is lost.** Such a run ends at
the gateway with `session_lost` once the gateway has heard nothing from the session for
3 × `interval_seconds` (Heartbeats and liveness, above). When the gateway
itself stops, `qory run resend` sending the run's record again, through
`gateway.Resend`, writes its `dev.qory.run.exited` with `gateway_lost` (§The server).
While the session lives, the run normally ends with its runtime exiting by itself; the
gateway can also end it, with `stopped`, or `batch_refused` after it refused a batch from
the run's session, and the session records that end (The end of a run at the gateway,
above).

**Resending a session's record.** Behind a separate gateway the session's machine holds
the session's record, `session.jsonl`, and what the gateway accepted of it,
`delivered.log` (§The record files). `session.Resend` sends the gateway every event of
that record the link takes that no accepted batch contained, in order and in batches
cut as the session cuts them, over the link as the run spoke to it, with the run's run
key, which its caller passes from `QORY_RUN_KEY`: the run key is never written to the run
directory, which a walled agent sees. A record that owes nothing is sent nothing and
needs no run key, and one with no `delivered.log` is of a run that never opened at the
gateway and is sent nothing. A record that owes something is refused, before any
request, without a run key, "resend <dir>: the run key is needed to send to its gateway;
set QORY_RUN_KEY", with a run key the resend cannot read, "QORY_RUN_KEY is not a run
key: " and the part that is wrong, and with the run key of another run, "resend <dir>:
QORY_RUN_KEY names the run <run id>, not this one". The record is never completed: the
gateway writes the end of a run whose session was lost. The gateway's `410`, after
`session_lost` or any other end, closes the resend, and the events stay in the
directory: a batch of a run the gateway no longer holds is that `410`, the run's end
while the gateway keeps it and `run_closed` after (Events, above), as long as the
gateway still has the run's record. Once the run key's `attach_by` plus a skew of 300
seconds has passed, by the gateway's clock, a batch of a run the gateway holds nothing
of, its record included, is `409` `run_key_expired` instead (The run key on the one
address, above), which stops the resend as every refusal of the run key does. A refusal of the run
key the gateway passes on, `400` `run_key_invalid`, or `409` `wrong_gateway`,
`run_key_expired` or `run_attached`, stops it with that refusal, its code, status and
message the gateway's, and what was not accepted is under `undelivered/` again; so does
a `401` `unauthorized`, which the gateway does not send, so a resend never sends again
into one. Any other refusal of a batch is sent again.

**Reload.** The run request is one-shot per `run_id`: sent again, it is `run_id_used` on
the local link, and behind a separate gateway the gateway answers `run_attached`, unless
its session gave up before the run opened (above), or, behind a separate gateway, its
attach failed, and the gateway asks for the attach again (Attach, above). A
reload is a `GET` of the run's configuration by its run id instead,
`<run.url>/<run_id>`: the path of `run.url`, a slash and the `run_id`, with no query.
The gateway's answers on the link, the run answer and the reload's among them, contain
the digest headers `X-Qory-Configuration` and `X-Qory-Run-Configuration`, unsigned on
the local link and covered by the answer's signature behind a separate gateway, and
the session follows the rule it follows toward the server (§The server, Delivery and
Reload): a different run-configuration digest means it fetches the run's configuration
again and applies it, and the same digest means the policy in force is unchanged. The
answer is a `200`, `application/json`, with `X-Qory-Run-Configuration` and `ETag`, whose
body is a `link-reload-answer.schema.json` document: `version`, the policy in force with
its `digest`, `variables`, `placeholders`, `reserved`, `image` and `applied`, required,
as the run answer has them, but `image`'s `ref` without its user information (the run
request's `images`, above), so a reopened run's reload answer has the same bytes and
digest as before its gateway's restart. It never contains `proxy_secret`,
`certificate_authority` or `session_secrets`, which the run answer alone gives, once. The gateway decides a reload with the run request's `images` and the
union of the `passes` of the open joins (Joining a session, above), as the session
decides one today and in the same order, before it sets anything. A run configuration it
refuses fails the reload, and the policy in force stays: one it cannot read,
`run_configuration_invalid`; one that selects an image or tools other than the run
started with; a name the machine does not define, `image_unknown`; an image or path
rules, which need a wall the run does not have, decided by the run request's `wall` as
at the start; and a placeholder of a credential among the open joins' `passes`,
`placeholder_conflict`. A reload while no join is open checks no placeholder against a
variable. On the local link the gateway applies a reload itself, and every reload that
fails, with a code or without one, stays off the link: the gateway reports it to the
user with the text the session reports today, and the session's reload `GET` is answered
with the policy in force, its digest unchanged. Behind a separate gateway, to a refusal
with a code of `refusal.Decides` the reload's answer is a `403` with that code and its
names, `from: gateway`; a refusal of the server's passes through with its status and
`from: apiary`.

```json
{"version": 1,
 "policy": {"version": 1, "egress": {"mode": "enforce", "allow": ["api.example"]}},
 "digest": "<hex sha256 of the policy as canonical JSON>",
 "variables": {"NODE_ENV": {"value": "test"}},
 "placeholders": ["GIT_SECRET"],
 "reserved": ["EXAMPLE_SOURCE_KEY"],
 "image": {"name": "base", "ref": "registry.example/agents/base@sha256:…", "runtime": "sysbox-runc"},
 "applied": {"mode": "enforce", "allow": ["api.example"], "source": "fetched",
             "url": "https://apiary.example/v1/run-configuration",
             "digest": "<hex sha256 of the policy as canonical JSON>", "run_configuration": "sha256=<hex>"}}
```

Behind a separate gateway, the reload carries the run key, whose run the `run_id` must
be, and any other is `400` `run_key_invalid`, so no run id can be probed. On the local
link the reload names its run by its path alone, and the socket's peer, the gateway's
user, is what lets it in. A walled agent never reaches the socket; an unwalled one runs
as the session's user and can, so without a wall enforcement is cooperative
([the wall](../../../docs/wall.md)). A `run_id` of a run that has ended is a `410`, with
the code and the `from` of its end at the gateway (above) when it ended there, else
`run_closed` from `gateway`; behind a separate gateway the gateway keeps the end of a
run it let go of for 15 minutes after its record is flushed, and a run it does not hold
is `run_closed` after, unless the run key's `attach_by` plus a skew of 300 seconds has
passed, by the gateway's clock, and the gateway holds nothing of the run, its record
included, which is `409` `run_key_expired` (The run key on the one address, above); on the local link an unknown `run_id` is `400`
`invalid_request`. Toward the server
the reload names the run the same way, a signed `GET <run.url>/<run_id>` (§The server,
The run endpoint).

**Agent traffic.** On one machine the run's agent traffic goes to the gateway's proxy,
the discovery's `proxy.address` on loopback: inside a wall the relay opens every
connection with `QORY-RELAY`, a space, the run's proxy secret and a newline (§Limits),
and without a wall the session's forwarder does.
Behind a separate gateway the forwarder, the run's behind a wall and the session's
without one, opens every connection to the gateway's one address over TLS 1.3, with the link's trust, bound as every connection of
the link is (The binding, above), and with `QORY-RELAY`, a space, the run key and a
newline. Behind a wall the forwarder takes the relay's connection, which opens with
`QORY-RELAY` and a value the session makes for the run's forwarder alone, and takes that
line off before anything reaches the gateway. Behind a wall, in a run with a route to
the caller, the relay writes a second line right after the first: `QORY-PEER`, a space,
the 16 bytes of the address the connection came from on the enclosure's network in
lower-case hex, an IPv4 address in its IPv4-mapped form, and a newline. The run's
forwarder reads that line and takes it off, on one machine as behind a separate
gateway, so the gateway never gets it. After any failed dial to the gateway's one
address, such as a connection refused or reset, a TLS handshake cut short or a binding
that fails, the forwarder keeps the connection it took open, writes nothing to it, and
dials again for up to 120 seconds, waiting 250 ms after the first failed dial and twice
as long after each one after it, up to 2 seconds; after them it closes the connection.
A gateway in `Close` closes each new connection before its TLS handshake, so a
connection the agent opens while the gateway restarts waits in this hold for the
gateway that starts next (A restart, above). When a dial after the first succeeds,
the forwarder first checks the agent's connection: if the agent closed it, or it reset, during the hold, the forwarder closes
both connections and sends nothing, so a plain request or a `POST` to the run API on a
closed connection never runs. On each connection it sends the run key only once the
binding passed. Without a wall, on
one machine as behind a separate gateway, the agent's proxy URL is the forwarder's
address on loopback with a password, `http://qory:<password>@127.0.0.1:<port>`, the
password a secret the session
makes for the run's forwarder alone, 32 bytes from the system's random source in
base64url, which lives as long as the run. The session writes the password into no
event. Where the runtime prints it, as is or as the base64 of `qory:<password>`, the
record contains `qory-proxy-password` in its place, in the same form (§The record
files). A connection to the forwarder carries one request, a `CONNECT` and its tunnel
or one plain HTTP request and its reply, so every request is checked: it must carry the
password in its one `Proxy-Authorization`, Basic, the user name ignored, compared in
constant time. The
forwarder takes the header off, passes the request on with `Connection: close`, passes
on nothing the agent sends after a plain request, and closes the connection at the end
of its reply; a plain request that asks for an upgrade goes on with
`Connection: Upgrade` instead, and a `101` reply makes the connection a tunnel. It reads
the proxy's reply head to an upgrade up to 64 KiB. It closes the connection at the first
byte the agent sends before the reply to an upgrade. It closes a connection without the
password unanswered before anything reaches the gateway. At most 128 connections at once
wait to show the password or the hop line; one more closes the one that has waited
longest. A process of the agent's user can read the agent's environment, and the
password in its proxy URL with it, so the password keeps out the machine's other users,
not the agent's user: the same user is trusted, as on the local link. The run key
reaches neither the agent's environment, from which the session takes `QORY_RUN_KEY` out
whatever the agent inherits, nor any file, and the agent's view is the same as on one
machine. The gateway takes the bytes after that line as the run's proxy's, as a
connection the proxy secret opens on one machine, with at most 2048 characters of run
key; a run key it refuses (The run key on the one address, above), or one of a run not
live there, closes the connection unanswered. The run's proxy secret, on one machine, is
at least 128 bits from the system's random source, made by the gateway for the run; the
gateway compares it in constant time, never logs it, and refuses it once its run ends,
and it never leaves the machine.

**Host work.** Programs on the machine reach the run's proxy while no session runs,
before the first join, between joins, or after the last join and before the close,
through the host proxy, a second forwarder on loopback, for every run, walled or not.
Its proxy URL is `http://qory:<password>@127.0.0.1:<port>`, with a password the session
makes for the host proxy alone, as for an unwalled agent's forwarder, and the forwarder
checks every request the same way. On one machine it opens every connection to the
gateway's proxy with `QORY-RELAY` and the run's proxy secret; behind a separate gateway
with `QORY-RELAY` and the run key, over TLS, bound. The run's policy and credentials
apply to its requests, so the gateway sets a fetch's token, and no token is on the
machine. The programs trust the run's certificate through `ca-bundle.pem` in the run
directory (§Credentials, Termination). The host proxy ends when its caller closes it,
before each join request and at the run's close; from then on its port takes no
connection. It does not start in a run with a session whose wall could not be removed
and may still run, so a push does not run beside the agent's container, and it does not
start during a `copy` step, because a join during that step closes it. The session
writes its password into no event and no file.

**The engine's host work.** In a run with no wall, the machine's container engine
reaches the run's proxy during host work, such as a build's pulls and push, through the
engine proxy: a forwarder at the address of the proxy setting the engine reads when it
starts, which passes on only a request with that setting's password and reaches the
gateway's proxy as the host proxy does. The session opens one engine proxy at a time,
only while a host step of a kind other than `copy` is open, because a join during a
`copy` step closes it, and none for a walled run, whose image step listens at
that address (§Images). For a run with a certificate authority, the session writes the
run's certificate as `qory-run-<id>.crt` in `/etc/docker/certs.d/<host>/` for each host
its caller lists, and removes the files when the engine proxy ends: when its caller
closes it, before each join request and at the run's close. A symbolic link at the host's directory or at the file is refused. The session writes the
setting's password into no event and no file.

**The stack fetch.** Before a run's first session joins, qory fetches the harness
definition through the stack proxy. This is a forwarder on loopback that
`Run.StackProxy` starts, with a password made for it alone and checked as the host
proxy's is. On one machine it opens every connection to the gateway's proxy with
`QORY-RELAY` and the run's `stack_proxy_secret`. Behind a separate gateway it opens
them with `QORY-STACK` and the run key, over TLS, bound. The gateway serves these
connections through the run's stack proxy: enforce mode, a CONNECT or a plain HTTP
request to the hosts of `gateway.stack_hosts` and of the run configuration's
`stack_hosts` alone, on any port, setting only the run's harness credentials, with the
run's certificate authority on their hosts (§Credentials, Harness credentials). The
node's policy decides each host of the run configuration's `stack_hosts` (§Credentials,
Stack hosts from the server), and no host of `gateway.stack_hosts`. The run's policy does not apply.
Behind a wall or a separate gateway the stack proxy is guarded as the run's proxy is:
it reaches the gateway's machine or a private network address only for a host that the
node's policy and `gateway.stack_hosts` both list by name, not by a `*.` pattern, and
never a link-local or cloud metadata address, so the run configuration's entries open
none of these. Each decision is one line of the gateway's log, a refusal at the run's
limits at most once a second per limit, and one `dev.qory.run.egress` with `channel:
stack`. An
allowed host's line ends `allowed by gateway.stack_hosts entry <entry>`, or `allowed by
the run configuration's stack_hosts entry <entry>` for a host `gateway.stack_hosts`
does not allow. A host of neither list gets a `403` whose first line is `qory: add
<host> to stack_hosts in forager.yaml or in the run configuration.` and whose second
ends `the host is in neither stack_hosts list`. A host of the run configuration's
`stack_hosts` that the node's policy does not allow gets one whose first line is
`qory: allow <host> in the node's policy, or list it in gateway.stack_hosts.`, and one
the node's policy has path rules for gets `qory: list <host> in gateway.stack_hosts:
the node's path rules cover it.` The report line of a refused host ends with the cause
of its `403`. The gateway closes the stack proxy at the run's first
join request, so no session reaches it. qory also writes the fetch in the run machine's
log.

**The push proxy.** For a run with a push credential, qory pushes the work item's
branch through the push proxy. This is a forwarder on loopback that `Run.PushProxy`
starts, with a password made for it
alone and checked as the host proxy's is. On one machine it opens every connection to
the gateway's proxy with `QORY-RELAY` and the run's `push_proxy_secret`. Behind a
separate gateway it opens them with `QORY-PUSH` and the run key, over TLS, bound. The
gateway serves these connections through the run's push proxy: enforce mode, the hosts
of the push credentials' items alone, with the run's certificate authority on each, and
the push credentials alone set, on their items' paths, with the branch guard of each
item's `push_refs` (§Credentials, Push credentials). Behind a wall or a separate
gateway it is guarded as the run's proxy is. Each decision is one
`dev.qory.run.egress` with `channel: push`. A host that no push credential is for gets
a `403` whose first line is `qory: send only git's push through the push proxy.` and
whose second ends `no push credential of the run is for this host`; a path that no item
covers gets one with the same first line and a second that ends `no push credential of
the run covers this path`. The push proxy stays open from the run's open until its
close, and a reopened run on a separate gateway opens it again. `Run.PushProxy` returns
an error for a run with no push credential, during a `Join`, during a `copy` step, with
a session's wall kept, while a container that can write the run's binds may still run
or the setup container is up, on a walled run whose bundle could not be written, and
on a closed run; its forwarder ends at the next `Join`, at `Setup`, `RunStep` and
`RunAfter` before the container starts, and at `Run.Close`. No wall, relay or container gets the push proxy secret or the run key, so
a session, the setup step and After reach the run's proxy alone.

**The unprivileged mark.** A step container of `Run.RunStep`, a setup container
started with `SetupSpec.Unprivileged`, and the app container of `Run.StartApp` once its
images on the hosts of the run's credentials are pulled, reach the run's proxy through
the wall's relay.
While one may run, the run's forwarder opens every connection of the relay to the
gateway's proxy with `QORY-UNPRIVILEGED` in place of `QORY-RELAY`: on one machine
followed by the run's proxy secret, and behind a separate gateway by the run key, over
TLS, bound. The gateway serves such a connection through the run's proxy with its
policy, its allow list and its record, and with these differences: it sets no
credential and no key of a key group on any request, so the placeholders reach the host
as they are, but a credential with `steps: "read"` on an exact `GET` or `HEAD` to its
hosts and paths, and any other method but `TRACE` and `TRACK`, which get `405`, or a
method-override header, to that credential's hosts gets a `403` with the rule
`wall:steps-read` (§Credentials, Steps and package sources); a request for a tool's host
gets a `403` with the rule `wall:unprivileged`,
whose first line is `qory: run this from the session: steps and unprivileged setup
containers reach no tool.`; and the run API returns `403` `unprivileged` (§The run API).
A connection the forwarder took while the mark was on keeps it. The next join, setup
without `Unprivileged`, `StartApp` or `RunAfter` ends the mark: the forwarder takes a new hop token and
the wall starts the relay again with it, so a connection of the old relay never reaches
the gateway. `StartApp` turns the mark on again after the pulls of the app's images on
the hosts of the run's credentials, with another hop token and another start of the
relay; the app's other images are pulled with the mark, before the app's files are
copied in.

## The run API

The run API is how a run reads and writes its work item's artifacts in Qory Apiary, with
no key in the run: the gateway signs each request with its access key. Inside a wall,
without one, and in host work, a program reaches it at one base URL, the run answer's
`run_api`:

```text
http://run-api.qory.invalid/v1/runs/<run_id>
```

`.invalid` never resolves, so a request to the host reaches only the run's proxy. Send
each request as a plain `http://` request, with no credential:

- In a session and in its setup commands, read the base URL from `QORY_RUN_API` and send
  the request through `HTTP_PROXY`. `NO_PROXY` does not list the host.
- On the machine, in host work, call `Run.RunAPI` in Go: it returns an `*http.Client`
  and the base URL. The client needs no port and no password. It works from the run's
  open to its close, while a join runs too, on one machine and behind a separate gateway.

A run without Qory Apiary has no `run_api`, no `QORY_RUN_API` and no route, and
`Run.RunAPI` returns an error.

**The five requests.** The proxy serves these five requests, the path after the base
URL, and no other:

| Request | Largest body | Time |
|---|---|---|
| `GET /work-item` | | 60 seconds |
| `GET /artifacts` | | 60 seconds |
| `GET /artifacts/<version_id>/files/<filename>` | | 10 minutes |
| `POST /artifacts` | 32 MiB | 60 seconds |
| `POST /verdict` | 64 KiB | 60 seconds |

The gateway decodes each segment of the path and escapes it again. It sends nothing and
signs nothing for a request outside the five, `GET /resume/transcript` among them
(The transcript of a paused run, below), and `POST /next-session`, `POST
/pushed-commits`, `GET /findings` and `POST /findings`, which the host sends over the
gateway's link (§The gateway's link, The host calls): another path of the run, such as
`attach`, `outcome`, `reload` or `diagnostics`, the run's path with nothing after it,
another run's id, another method, an HTTP/1.0 request that reaches the proxy, a target
over 4 KiB as sent, a path after the run's id over 1 KiB once escaped, a query, even an
empty one, a fragment, a port other than 80, an empty segment, `.` or `..`, or a segment
that decodes to a slash, a backslash, a control character or bytes that are not UTF-8.
The run's forwarder sends every plain request it reads as HTTP/1.1, and it reads every
request of a run with a run API (The session, below). Only a request of a step
container or of a setup with `Unprivileged` reaches the proxy as sent, and it gets the
`403` first.

**The session.** Every request that reaches Qory Apiary carries the number of the session
that sent it, also when the next session has started by then. Such a push came from a
session that ended before its answer, so that agent never got a reply. The run's
forwarder reads the number when it reads the request's head, before any wait, and sets
`Qory-Session: <n>` on the request, a decimal number, `0` for none. It takes off every
`Qory-Session` the program sent, in any case, and a `Connection` that lists the header
takes off nothing of the forwarder's.

- Behind a wall, every session of a run with a run API, apart from a build session,
  gets a proxy URL with a password of that session alone, as with a route (§The route to
  the caller, Which program reaches it). `n` is the session whose password is in the
  request's one `Proxy-Authorization`, while that session runs, when the request comes
  from an address of that session's agent container by the relay's peer line. Behind a
  wall that reports no agent address, the password alone counts.
- Behind a wall, every other request gets a `403` from the forwarder and goes no
  further: no number is set, and nothing reaches the gateway or Qory Apiary. Such are
  one with no password or another, from another address, or with the password of a
  session that ended, and so one of the setup container, of After's container, of a
  build session (`SessionSpec.Build` in Go), which has no proxy password, and of a
  container or a build that the agent starts with nested Docker, through the proxy
  nested Docker sets, which has no password (§The wall, Nested Docker). The `403` has
  the JSON body `{"error":"run_api_no_session","message":"..."}` of a refusal of the
  route (The record, below), with the message `Send run API requests from the agent's
  container of the session that runs, through that session's proxy URL with its
  password: the run API takes no request that no session sent, such as one from the
  build session, the setup container, a container the agent started or a program on the
  host.` A failed call for the agent container's addresses gets it too.
- Setup commands in the agent's container get that session's number. So does a
  container that the agent passes its proxy URL with the password to, while its
  requests come from the agent container's address.
- Without a wall, `n` is the session that the forwarder serves.
- In host work, `Run.RunAPI`'s client sends the run's last session whose join the
  gateway answered `200`, `0` before the first.
- A plain request through `Run.HostProxy`, the push proxy, the stack proxy or the
  engine proxy gets the same `403` `run_api_no_session` from that forwarder, which the
  run's record has as a refused `dev.qory.run.egress` of the run API, at most one a
  second: no session sent it, and nothing reaches the gateway or Qory Apiary. Host work
  sends run API requests through `Run.RunAPI`'s client.
- A step container and a setup with `Unprivileged` get no number: the gateway answers
  their requests `403` before it reads the header.

Behind a wall, the forwarder of a run with a run API reads one request per connection,
as with a check before the push (A check before the push, below): plain-HTTP
keep-alive ends, a request's head must arrive within 10 seconds and stay within the
head limits, a plain request goes on as HTTP/1.1, and a sender that ends its side of
the connection before the reply gets no reply. This changes only plain HTTP through the
forwarder: a `CONNECT` tunnel, which HTTPS uses, does not change. A request whose
sender's connection ended before the gateway sends it to Qory Apiary is not sent.

The gateway takes exactly one `Qory-Session`: `0`, or the number of a session whose join
it answered `200`, with no sign and no leading zero. Any other value, or none, gets
`400` `bad_request`, and nothing is signed or sent.

**What Qory Apiary gets.** The gateway builds a request from the parsed path and signs it
as every request of the server (§The server), to `<run.url>/<run_id>`, the path and
`?session=<n>`, the session that sent it (The session, above). The signature covers the
query as part of the target. A caller's query gets `404`, so `session` is always the
gateway's. No header of the caller's crosses: not `Authorization`,
`Proxy-Authorization`, `Cookie`, `Qory-Session` or any `X-Qory-` header. A POST has `Content-Type: application/json` and the body as sent.
The gateway reads a POST's body whole first, since Ed25519 signs the whole message, and
sends a POST once: it sends none again after a failure.

**While Qory Apiary restarts.** A proxy in front of Qory Apiary may return a `502`,
`503` or `504` with no signature header while Qory Apiary restarts. The gateway sends a
GET again a second after such an answer, within the first 60 seconds of the request, a
file's GET included, and passes the first answer that verifies. A GET whose last try
got such an answer, and a POST, get `503` `unavailable`. A try that gets any other
answer that does not verify, an unsigned `401` or `200` say, ends the GET with `502`
`answer_unverified`, and so does a `502`, `503` or `504` whose signature does not
verify.

**What the caller gets.** An answer that verifies under the gateway's pin passes with its
status, its body, and only these headers: `Content-Type`, `Content-Length`,
`Content-Disposition`, `X-Content-Type-Options`, `Content-Security-Policy` and
`Retry-After`. A signed refusal of Qory Apiary's passes the same way. Every other answer
is the route's: JSON `{"error": "<code>", "message": "<text>"}`, whose `message` starts
with the fix.

| Status | `error` | When |
|---|---|---|
| `400` | `bad_request` | the request has no `Qory-Session` of `0` or of a session whose join the gateway answered `200` (The session, above); nothing is sent, and the `message` is `Send run API requests through the run's proxy, from a session of this run.`, then a line with the cause |
| `403` | `unprivileged` | the request came from a step container or a setup container with `Unprivileged`, on a connection with the unprivileged mark (§The gateway's link, The unprivileged mark); nothing is sent, and the `message` is `Run this from the session, not a step: steps and unprivileged setups have no run API access.` |
| `404` | `not_found` | the request is outside the five, `GET /resume/transcript` among them, which the session reads over the gateway's link (The transcript of a paused run, below), and `POST /next-session`, `POST /pushed-commits`, `GET /findings` and `POST /findings`, the link's host calls |
| `413` | `payload_too_large` | a POST's body is over its limit; nothing is sent |
| `429` | `rate_limited` | a limit below, or a body or answer over 1 MiB while the gateway's 512 MiB are full; with `Retry-After: 1` |
| `502` | `answer_unverified` | the answer fails verification under the pin, an unsigned `401` among them, but not a `502`, `503` or `504` with no signature header; its body does not reach the caller |
| `502` | `answer_too_large` | the answer is over the bound the gateway reads, 16 MiB for a `200` other than a file and 64 KiB for any status other than `200` and `401`; a `401` over 64 KiB is `answer_unverified`. The gateway verifies nothing, and the body does not reach the caller |
| `503` | `unavailable` | the gateway did not reach Qory Apiary, the answer was a `502`, `503` or `504` with no signature header (While Qory Apiary restarts, above), the caller cut a POST's body, or the request ran out of time |

**A file.** A `200` of `GET /artifacts/<version_id>/files/<filename>` streams, chunked, with
no `Content-Length`. Qory Apiary signs the digest of the file's bytes, so the gateway
verifies them at the end of the stream. A file whose bytes match ends in the last chunk.
A file whose bytes do not match, or whose stream fails, ends with no last chunk and a
closed connection, so the caller gets a read error, never a clean end of body. Treat the
bytes of a file as unverified until the read ends cleanly.

**The transcript of a paused run.** A run whose run configuration has `resume` continues
the runtime session of a paused run, one that ended `paused` with `model_key_limit` or
`model_key_switch` (§The events, How a run ends). The run answer contains the run
configuration's `resume` (§The gateway's link, Opening a run). Before the runtime of the
run's first session whose runtime has `resume` in its descriptor starts, the session
reads the transcript over the gateway's link, `GET <run.url>/<run_id>/transcript` (§The
gateway's link, The transcript request). The run API's route never serves `GET
/resume/transcript`: a request for it through `QORY_RUN_API`, from behind a wall or from
any other program, gets `404` `not_found`, and nothing is sent. For the link's request
the gateway sends Qory Apiary `GET <run.url>/<run_id>/resume/transcript` with this run's
id, signed as every GET of the run API is. Qory Apiary returns the transcript of
`resume.run_id` only when that run is the paused run this run continues: the same
organisation, work item and stage, and the run that ended with `model_key_limit` or
`model_key_switch` and queued this run. Otherwise, and when the run configuration has no
`resume` or the transcript is gone, it returns `404` `not_found`, so a run configuration
with another run's id reads no other run's conversation. The answer is a file, as a
`200` of `GET /artifacts/<version_id>/files/<filename>` is (A file, above): streamed,
its digest signed, with `Content-Type: application/x-ndjson`, at most 64 MiB. It
contains the paused run's `dev.qory.session.transcript` chunks of `resume.path` joined
in sequence order. The session writes the bytes at `resume.path`, under the runtime's
home or at its absolute path, before the runtime starts, then starts the runtime with
the descriptor's `resume.args` added, `{session_id}` replaced by `resume.session_id`:
`claude --resume <session id>` for Claude Code (§The descriptor, Resume). Without a
wall, the runtime's home is `HOME` of the launch's environment, or the home of the user
the session runs as when that is empty, where the session reads the transcript too: it
makes each missing directory, mode `0700`, and replaces the file, mode `0600`, through
any symbolic link above it. A launch with no home for a `resume.prefix` under it, and a
write that fails, are a failed resume, such as `Check that HOME of the runtime is
writable: the write to <resume.path> failed: not a directory`. Behind a wall, the
session writes them in the session's transcript directory, or in the writable mount
whose place inside contains an absolute `resume.prefix` (§The events, A session's
transcript), before the agent's container starts: it makes the slug directory, mode
`0700`, and creates the file, mode `0600`, where none exists, with no symbolic link
among its names. The resumed runtime appends to that file, under the paused run's slug,
so the session sends it as the session's transcript, with `resume.path` as `path` and
`resume.session_id` as `session_id`, from offset 0: the restored lines first, then the
new ones, whatever the slug of the working directory, with a wall or without one, and
with the same checks. For a descriptor with `resume.home_var`, `resume.path` is
absolute, below the paused run's value of the variable, which may differ from this
run's: the session writes the bytes at the same names below this run's resolved
`resume.prefix`, as many names as the descriptor's `resume.path` has below
`resume.prefix`, and sends the file under that path.
`/home/a/.codex/sessions/2026/11/13/rollout-<time>-<id>.jsonl` from a run with no wall
is written at `/var/lib/qory-codex-home/sessions/2026/11/13/rollout-<time>-<id>.jsonl`
behind a wall. A `resume.path` that is not absolute, has an empty, `.` or `..` name, or
whose names above those are not the names of `resume.prefix` after `${<home_var>}/`,
`sessions` for Codex, is a failed resume. When the runtime starts with the descriptor's
`resume.args`, its first `dev.qory.runtime.started` has `source` `resume` where the
descriptor's rule sets `startup`, when its `session_id` is `resume.session_id`: Codex
prints the same `thread.started` for `codex exec` and `codex exec resume`, and its rule
sets `startup`. A later `dev.qory.runtime.started`, and one with another `session_id`
keeps `startup`. A hook input whose `resume.path_from` is the path of a file other than
`<session id>.jsonl`, under any slug, writes one line, `Check that the runtime resumes
from <path>. The session reads the restored transcript there, and <path_from> of the
hook input is "<path>"`, and the session goes on reading the restored file. A
`resume.session_id` that is not 1 to 128 letters, digits, `-` or `_` starting with a
letter or digit, or that equals in all but case another session id of the run or the
id of a file below `resume.prefix`, with the fix `Use session ids that differ by more
than letter case`, or a `resume.path` other than
`resume.prefix`, a slug, `/`, `resume.session_id` and `.jsonl`, is a failed resume, and
so is a walled session whose transcript directory the wall does not bind, or whose
absolute `resume.prefix` lies inside a read-only mount (§The events, A session's
transcript). With a wall or without one, a `resume.session_id` that starts with `-`,
which the runtime would read as an option, is a failed resume, with the cause `its
session id <id> starts with -, so the runtime would read it as an option`. When the read
or the write fails, the session starts the runtime without a resume and writes two lines
of the session to `dev.qory.run.log`, with `stream: stderr`: `This run starts without
its earlier conversation, which could not be restored.`, then `<fix>: <cause>`, with a
fix such as `Check that Qory Apiary has the transcript of run <run id>` for a read that
failed.

The session writes the outcome as `dev.qory.session.resume`, after its
`dev.qory.session.started`, right before the launch starts, once every check of the
join passed, the wall's check of the transcript directory included: a session whose
join fails writes none. The session's setup commands inside the wall (§The wall) run
after it, so a session whose setup command fails has one, and its runtime does not
start. `state` is one of three:

- `restored`: the transcript is in place and the launch has the descriptor's
  `resume.args`. Whether the runtime then resumed is `source` of its
  `dev.qory.runtime.started`.
- `not_restored`: the run configuration has `resume`, and the runtime starts without
  the earlier conversation. `fix` and `cause` are the two parts of the second stderr
  line, masked as a `dev.qory.run.log` chunk is, in a run with a run key with paths
  written as in `dev.qory.session.started`'s `args`, each cut to at most 2048 bytes. A
  session whose runtime has no `resume` in its descriptor, a session with no runtime
  among them, gets `not_restored` with the fix `Use a runtime that can resume a
  conversation` and the cause `the runtime <name> has no resume`, and the same two
  lines on stderr. It reads no transcript, and the run's next session whose runtime has
  `resume` tries.
- `not_asked`: the run configuration has no `resume`. Every session of such a run
  writes it. A continuing run whose configuration had no `resume` gets `not_asked` too:
  Qory Apiary knows why.

In a run with `resume`, a session after the one that tried writes no
`dev.qory.session.resume`. For example, `{"session": 1, "state": "not_restored", "fix":
"Check resume.session_id in the run configuration", "cause": "its session id s.1 is not
1 to 128 letters, digits, - or _, starting with a letter or digit"}`.

`resume.runs`, optional, lists the paused runs this run continues, oldest first, through
each run's continuation: a run that ended `paused` queued a continuation, which may end
`paused` and queue the next. It has 1 to 256 run ids, each a lower-case UUID and each
once. For a longer chain, Qory Apiary sends the newest 256, so the first item may not be
the chain's first run. The last item is `resume.run_id`; a run configuration whose
`runs` ends in another run is `run_configuration_invalid`, with an error that starts
`set the last item of /resume/runs to /resume/run_id`. The gateway copies `runs` with
the rest of `resume` to the run answer.

**The limits.** Each run has 10 requests a second and 4 in flight through the route, and
1 of the 4 at most is a POST. A body that stalls holds that run's POST and its part of the
512 MiB. Each gateway, across its runs, signs 20 requests a second with a burst of 20, and
sends 8 `POST /artifacts` with a body over 1 MiB at once, each from the end of its body's
read to the end of the read of its answer. A smaller body takes none of the 8.

Each gateway also keeps at most 512 MiB of `POST /artifacts` bodies and of answers other
than files, and of the findings host calls (§The gateway's link, The host calls), counting
the bytes of each past its first 1 MiB. A body counts as its bytes
arrive, until the request ends, so a head with a `Content-Length` and no bytes costs
nothing, and a body that stalls costs what it sent past 1 MiB, at most 31 MiB. A read that
would pass 512 MiB ends: the caller gets the `429`, and nothing is sent. The connection
closes, except the local link's, where the gateway reads the rest of a POST findings body
and drops it. A caller still writing its body can get a connection error in place of the `429`. A
verified answer counts after its read, until its write to the caller ends. An answer that
would pass 512 MiB gets the `429`, and the gateway drops it. While stalled bodies fill the
512 MiB, other runs' bodies and answers over 1 MiB get the `429` until the stalled reads
end, within 60 seconds. A retry can pass once a stalled read ends; runs that stall again
can keep the 512 MiB full. The 512 MiB and the 8 sends hold back no verdict, and no body or
answer of 1 MiB or less. The gateway's bucket applies to every request. `POST /verdict`
takes none of the 8 and none of the 512 MiB, and a file, which streams, takes none of the
512 MiB.

Every request also takes a token of the run's rate limit, and every request inside the
six is a connection of the run (§The policy). A request over any of these limits gets
the `429`, at once, except that a request waits up to 5 seconds for a token of the run's
rate limit, for one of the 8, and, in order, for a token of the gateway's 20 a second.
One request of a run at a time waits for a token of the gateway's 20: a second one gets
the `429` at once.

**The record.** Each request writes one `dev.qory.run.egress` with `method: HTTP`,
`channel: run_api`, `request_method`, `path`, `status` and the rule `wall:run-api`, in
either mode. The forwarder's `403` `run_api_no_session` behind a wall (The session,
above) writes one too, in the session's batch, at most one a second: host
`run-api.qory.invalid`, port `80`, `decision: denied`, `outcome: refused`, `status:
403`, a `request_id`, and `request_method` and `path` as the route to the caller writes
them (§The route to the caller), the path without the query, each segment decoded and
escaped again, a secret as its phrase, cut at 1024 bytes. The gateway takes no other
`run_api` decision from a session. `decision` is `allowed` for a request the gateway sent, and `denied` for a
request it kept. For a request inside the five, `path` is `/v1/runs/<run_id>` and the
path after it, each segment decoded and escaped again, with a phrase in place of a
segment that decodes to a secret. A file request's `path` has the version id and the
filename the caller chose, percent-escaped. For a request outside the five, `path` is
the word `outside`, and no part of the path it sent reaches the record. `request_method`
is the method when it is a standard one, and `outside` for any other. `status` is the
status the caller got; for a file whose stream ended early, `502` when its bytes
failed the digest and `503` otherwise. The event has no body and no header value. A
`429` of the run's rate limit, which spends no token, is recorded at most once a second.
The gateway writes no signature, key or answer into a record or a log line.

**A check before the push.** A run can check each POST to the run API from behind its
wall before anything of it reaches the gateway: qory checks a push of artifacts against
the run's push checks. The check is set after the run opens, before its setup and its
first session; a run without one passes every POST on unchecked. The run's forwarder reads the POST whole, then the check lets it
go on, returns a hold for a verdict, or returns a refusal, which the program that sent
the POST gets at once:

| Status | `error` | When |
|---|---|---|
| `400` to `499` other than `407`, the check's | the check's code | the check returns a refusal for the POST; the body may contain `findings`, a list of strings, and `message` may contain line feeds |
| `400` | `bad_request` | the forwarder and the gateway could read the POST differently: not HTTP/1.1 to `http://run-api.qory.invalid/`, not exactly one `Host: run-api.qory.invalid`, a line that does not end in CRLF, a folded line, a `Transfer-Encoding`, or more than one `Content-Length`. A target that is not absolute-form gets the forwarder's plain-text `400`, as without a check |
| `413` | `payload_too_large` | the `Content-Length` is over the path's limit, 64 KiB for `verdict` and 32 MiB for any other path; nothing is read |
| `503` | `push_check_unavailable` | the check failed, held a POST to a path other than `verdict`, returned a refusal with no code or another status, or did not finish within 90 seconds, or the POST waited 90 seconds behind another POST of the run, since the forwarder checks one at a time; run the push again |

Each of these replies closes the connection, and nothing reaches the gateway. A POST the
check lets pass goes to the gateway as the program sent it, with `Connection: close`,
and the route treats it as any other. In such a run, as in every walled run with a run
API, the forwarder passes one request per connection through the wall: a CONNECT and its tunnel, or one plain request and its
reply. There is no plain-HTTP keep-alive or pipelining: the connection closes after the
reply, and a client opens another for its next request. A request's head must arrive
within 10 seconds and have at most 16 KiB, 100 lines and 8 KiB a line; a larger head gets
a `431`, and a head that net/http does not read gets a `400`, each in plain text. A plain
request that the forwarder does not check goes on as HTTP/1.1, an HTTP/1.0 one among
them. A POST with `Expect: 100-continue` gets two `100 Continue` replies, the
forwarder's before the body and the route's once the body goes on. The check gets no POST
outside the run's path, no GET and no other method.

A held verdict is a `POST /verdict` for which the check returns a hold, so that a check
after the agent's last session sets the run's end. The program gets `202 Accepted`, with
`Content-Type: application/json`, `Content-Length` and `Connection: close`, and nothing
of the POST reaches the gateway. The body is the body of Qory Apiary's `201` for a
stored verdict, with `null` for the artifact's version, since a held verdict has no
stored version. The `version` at the top is the version of the JSON, `1`, as in every
run API answer:

```json
{"version":1,"artifact":{"type":"verdict","name":"main","version":null}}
```

The forwarder checks one POST of a run at a time, so the check gets the verdicts of a
program that sends each after the reply to the one before in the order sent. A hold that the check returns after 90
seconds or the run's close gets the `503`.

**No tunnel.** A `CONNECT` to `run-api.qory.invalid` is denied with a `403` and, where the
policy would allow it, the rule `wall:run-api`, in either mode. On a proxy with the
route, the `403`'s body contains the fix: send plain `http://` requests to
`QORY_RUN_API`. A proxy with no route, a run's stack proxy or the proxy of a run without
Qory Apiary, denies a `CONNECT` or a plain request to the host the same way, and the
`403`'s body contains `this proxy has no route to the run API`. Where the policy would
not allow the host, the denial is the proxy's ordinary one.

## The route to the caller

The route to the caller lets a program in a session send a request to the program that
started the run, such as qory, and get its answer back: a script sends a request to qory
to start a test suite and reads the reply. The caller passes an `http.Handler` in
`OpenSpec.QoryRoute` (docs/go.md); a run with none has no route. A session's program
reaches the handler at one base URL, read from `QORY_HOST_URL`:

```text
http://host.qory.invalid
```

Send each request as a plain `http://` request through `HTTP_PROXY`, any method and any
path. `NO_PROXY` does not list the host. The launch of each session with a runtime gets
`QORY_HOST_URL`, its setup commands among them; a session with no runtime, such as a
host step's, and a run's setup get neither the variable nor the route. The route is open
while a session's launch runs, and closed before the first session, between sessions
and after the last. `QORY_HOST_URL` is a `fixed` name in every run, with a route or
not: behind a wall a value from the caller is `variable_reserved`.

**Where it is served.** The session's forwarder, in the process that runs the session,
serves the route, walled or not, with a gateway on the machine or a separate one.
Nothing of a request reaches the gateway, and the route sets no credential and reaches
nothing of the machine but the handler. If the process ends during a request, the
program's connection closes with no answer.

**Which program reaches it.** Without a wall, each session has a forwarder that serves
that session alone, whose proxy URL has a password. Behind a wall, each session's launch gets a proxy URL
with a password of that session alone, `http://qory:<password>@qory-proxy:3128`. The
wall's relay writes the address each connection comes from on the enclosure's network
before the request, and the forwarder serves a request to the route only when its one
`Proxy-Authorization` carries that password and it comes from the address of the
session's agent container, which the wall reports. Any other request goes to the
gateway's proxy, which denies the host with `403` and rule `wall:qory-host`: a request
of the setup container, which shares the wall's relay, never reaches the handler, also
when it carries the session's password, such as one a program read from the workspace.
A container of an earlier session that the wall leaves running has that session's
password, and gets `503` `session_not_running` while a later session runs. A build
session, `SessionSpec.Build` in Go, gets a proxy URL with no password,
`http://qory-proxy:3128`, so no password can reach the image it builds: its requests to
the route go to the gateway's proxy, as the setup container's do. The proxy that nested
Docker sets for the containers the agent starts has no password either (§The wall,
Nested Docker). The forwarder takes every
`Proxy-Authorization` off a request before anything of it reaches the gateway. A run
with a route behind a wall that does not report the agent's address does not open.

**What the handler gets.** The method, the path, the query, `Content-Type`, the body,
read whole first, and `Qory-Session`, the number of the session that sent the request.
The forwarder sets the same header on a request to the run API, with the session that
sent it (§The run API, The session).
The forwarder takes every other header off. The handler's context ends after 30
seconds, at the session's end or at the run's close; a program that goes away does not
end it. The program gets the answer's status, `Content-Type` and body after the handler
returns, with `Connection: close`. The answer to a `HEAD` has the `Content-Length` of
the handler's body and no body; a `204` and a `304` have neither; a `1xx` other than
`101` that the handler writes first is dropped.

**Limits and codes.** The forwarder answers these itself, with a JSON body
`{"error":<code>,"message":<text>}`:

| Status | `error` | When |
|---|---|---|
| `400` | `bad_request` | the request line is not `<method> http://host.qory.invalid/<path> HTTP/1.1`, with the host in lower case, no port and no trailing dot; the head has not exactly one `Host: host.qory.invalid`, in any case and with no port, or has a line that does not end in CRLF; the body has more than one `Content-Length` or a `Transfer-Encoding`; or the body does not arrive whole within 30 seconds of the head. The handler is not called |
| `413` | `payload_too_large` | the body is over 1 MiB; the handler is not called |
| `429` | `rate_limited` | the run sends over 10 requests in a second, or 4 calls of the handler have not returned, those that outlast their context among them; the handler is not called |
| `503` | `session_not_running` | the request's session does not run, it ends while the body arrives, or it or the run ends before the handler returns |
| `504` | `timeout` | the handler does not return within 30 seconds |
| `502` | `bad_answer` | the answer is over 1 MiB, its status is outside 200 to 599 or is `407`, or the handler panics, which is a report line too |

**Keep-alive.** Behind a wall, once the run has a route, the run's forwarder reads one
plain request per connection, as it does in a run with a run API:
plain-HTTP keep-alive ends after each request, and the program opens a new connection
for the next one. A `CONNECT` tunnel does not change. A program that ends its side of
the connection before the answer to a request that goes to the gateway's proxy gets no
answer.

**The record.** Each request the forwarder serves is one `dev.qory.run.egress` with
`host: host.qory.invalid`, `port: 80`, `method: HTTP`, `channel: qory_host` and
`rule: wall:qory-host`: `allowed` once the handler is called, `denied` for a request the
forwarder answers itself, with the status the program got. Of the refusals with `400`,
`429` and `503`, at most one each a second is recorded, as the gateway's proxy records
its limits. The run's masker replaces a secret of the run in the path. The session
writes the record in its link batch, and the gateway takes a session's
`dev.qory.run.egress` only with those values of `channel`, `rule`, `host`, `port` and
`method`, and with no `credential`, `tool` or `path_rule` (§The gateway's link batch
rules).

**No tunnel, no other path.** The gateway's proxy denies every request to
`host.qory.invalid` that reaches it with a `403` and the rule `wall:qory-host`, in
either mode, whatever the policy lists: a `CONNECT` to the host, a request through a
host proxy, the stack proxy or the engine proxy, one without a session's password
behind a wall, and any request in a run with no route. The name in upper case or with a
trailing dot is the same host. The `403`'s body contains the fix: send plain `http://`
requests to `QORY_HOST_URL` from a session of a run with a route.

## The runtime

The session starts a program, records it and stops it, and contains nothing specific to
one. What is
particular to one is behind an interface, `runtimes.Runtime` in the Go module, as an
enclosure is behind `wall.Wall`, and Claude Code is one implementation of it. A runtime
defines seven things: its name, reported in `dev.qory.session.started`; how a launch is
prepared so the program reports to the session and runs with the run's placeholders,
which may change the command and arguments, add variables and write into the run
directory, and nothing else (a script it writes there may record an approval where the
program reads it, then start the program); whether the program's standard output is
records to read; what events, if any, one record is; how the program is stopped, a
signal and a grace; whether the arguments it is started with mean it runs without an
interface, so the session is on pipes whatever the caller has; and the secrets it
declares, a descriptor's `secrets` (below), which a runtime in Go defines through the
optional interface `runtimes.Secrets`, checked by type assertion: a runtime without it
declares nothing. Behind a wall, the preparation receives the variables the enclosure
gets the placeholder value in.

There are three ways to a runtime, and a name resolves to the first that applies:

1. **A descriptor**, a runtime written as data (below): `<name>.yaml` in a directory
   the command sets, `~/.config/qory/runtimes/` for `qory`, then the one this contract
   ships under `runtimes/<name>/`. Nothing of a descriptor runs, so a machine adds a
   runtime or corrects one without a new binary.
2. **A bare runtime**, for a name nothing describes. Nothing is prepared and no record
   is read: the run's events, its log and its egress record are all there, the session's
   are not. Any program runs behind a wall this way, with no descriptor. A session with
   no runtime at all, `session.SessionSpec.Runtime` nil, runs a bare runtime too, has no
   default model provider credential (§Credentials, The variable of a model key), and
   has `bare` in its `dev.qory.session.started` (§The events, A session with no
   runtime).
3. **An implementation in Go**, for a caller that embeds Forager and whose program
   needs what a descriptor cannot express. It is set in `session.SessionSpec.Runtime` like any
   other.

**The installed program.** When the caller passes an installed folder, the session
starts a runtime's program from that folder of the machine, never from the run's image.
The caller installs the program on the machine and passes, with a session of the
runtime, the folder it installed it in and the version it installed, `session.SessionSpec.RuntimeInstall`, such
as `Dir` `/opt/runtimes/claude/2.1.320` and `Version` `2.1.320`. A session of a runtime
whose descriptor sets `install_required`, such as Claude Code, needs it, and a session
with no runtime passes none; `Run.Join` returns an error before the join request for
either mistake. A session of another runtime, such as Codex, may pass none: the session
then starts the command as the caller names it, from the run's image behind a wall, with
no folder bound and no `runtime_version` in `dev.qory.session.started`. A
`RuntimeInstall` the caller passes has every check below, for any runtime. The program
is a file inside `Dir`: the command, or, behind a wall, the argument after the first
`--` when the command is Forager's helper at `/qory/qory`, which the caller starts the
program through, as `qory run agent-env … -- <program>`. Without a wall the command
itself is the program. In the helper's form the session checks only the program after
the first `--`; the caller decides the words before it. `Run.Join` returns an error that
starts with the fix, before the join request, for:

- a `Dir` that is not absolute and clean, does not exist, is not a folder, or is a
  folder that others cannot read and enter. `Dir` may itself be a symbolic link: the
  session uses the folder it leads to. Behind a wall, a `Dir` that is, contains or lies
  inside `/qory` on the machine, as given or as it leads, is refused too: inside, one
  path would stand for two;
- a program path that is not clean, with a `.` or `..` name or a repeated or trailing
  `/`; a program outside `Dir`; a program reached through a symbolic link below `Dir`;
  and a program that is not a regular file that others can read and execute, or that
  has a second hard link;
- a `Dir`, a folder between `Dir` and the program, or the program, that its group or
  others may write, or whose owner is neither root nor the user that runs Forager;
- a `Version` that is empty, has more than 64 bytes, starts with a character other
  than a letter or a digit, or has a character other than a letter, a digit, `.`, `+`
  or `-`;
- a runtime whose name is not a lowercase letter followed by up to 63 lowercase
  letters, digits or `-`, the name of its folder in `/qory/runtime`, with or without
  a wall.

The session does not check the folders above `Dir`. The caller installs the runtime
under folders that only root or the user that runs Forager can write, as qory does, so
that no other user can replace `Dir` or a name on the way to it.

No walled agent can change the program: a `Dir` that is, contains or lies in a place a
walled run can write fails the session before the runtime starts. Those places are
`SessionSpec.Written` and the writable binds of the other walled runs still going, and
behind a wall also the workspace and the run's writable binds. A session without a
wall lists the folder `Dir` leads to, read-only, among the walled runs still going
until it ends, so a walled run that starts meanwhile and binds it writable is
`mount_shared_with_run`. Behind a wall, the
enclosure binds the folder `Dir` leads to read-only at `/qory/runtime/<runtime>`,
`/qory/runtime/claude` for Claude Code, and the session writes `Dir` as that path in
the command, in each argument and in each variable value it prepares. In a walled run
the folder is one of Forager's files (§The wall), so no mount and no workspace is,
contains or lies inside it. An image's symbolic link can lead a mount the run lists
to another path inside, and one at `/qory` or `/qory/runtime` leads the folder's bind
away. So on Linux, before it starts the program, the helper's exec exits 125 when
`/qory` or `/qory/runtime` is a symbolic link. It reads `/proc/self/mountinfo` and
exits 125 too when a mount lies at `/qory`, at `/qory/runtime`, or at or below
`/qory/runtime/<runtime>` beside the folder's bind and a shiftfs mount on that bind,
which Sysbox in shiftfs mode adds, and when the program lies below
`/qory/runtime/<runtime>` and no mount lies there.
`dev.qory.session.started` reports `Version` as `runtime_version`, and without a wall
in a run with a run key shows the program at `/qory/runtime/<runtime>` too; Forager
does not run the program to check it. The caller keeps the folder unchanged until the
run ends.

`session/runtimes/runtimetest` is what any of them is tested against: `Conforms`, that a
runtime leaves alone what doesn't belong to it, and `Replays`, that its records produce
exactly the recorded events and that each passes this contract's schema.

### The descriptor

`descriptor.schema.json`. One YAML file per runtime. It has fourteen parts, beside
`runtime`, the name, a lower-case letter and then up to 63 lower-case letters, digits
and dashes, and an optional `title`, the name a person reads: `Claude Code`.

**Sources**: how the session attaches. The terminal bytes always, with nothing to match
in them and so no source. `output`: JSON lines on the runtime's standard output, when
the session runs on pipes; a line that is not a JSON object is not a record. Output
records come from the runtime's standard output only: the local socket refuses a record
of the `output` source (§The local socket). `hooks`:
the runtime's hook events, for each of which the session installs its forwarder as a
command hook, the way `install` selects among the installers the binary has: a
descriptor selects an installer and never contains one, so a program that takes hooks
another way needs an installer in Forager before a descriptor can select it.
`claude-settings` adds a group per event under `hooks` in the JSON settings the launch
passes with its first `--settings`, leaving the groups already there; a launch that
passes `--settings` more than once is handled as §Sequence step 6 says.
`settings-file` needs no installer in a runtime's module: it adds a hook per event to the
runtime's JSON hook file, as four more members of `hooks` say. `file` is one of two:

- `{home: <path>}`, `~/` or `${<resume.home_var>}/` and a path with no `.` or `..` name,
  such as `~/.agent/hooks.json`.
- `{system: <path>}`, an absolute path in a folder of `system_config`, such as
  `/etc/agent/hooks.json`, for a runtime that trusts only the hooks there. When a
  read-only mount of the session with a target holds the place, the session reads the
  file from that mount, which must have a regular file there.

`format` is `json`. `at` is the dotted path of one event's list of hooks, with `{event}`
as one name, such as `hooks.{event}`; an object on the way that is missing becomes `{}`,
and a list that is missing `[]`. `entry` is the hook added at the end of each listed
event's list, an object in which the string `{command}` becomes the forwarder's command
line and the string `{timeout}` the number 5; it must hold `{command}`. Behind a wall the
session reads the file at that place, the image's or the mount's, keeps every member of
it and the order of its hooks, adds the entries, writes the result in the session's
directory, and the wall binds it read-only at the place (docs/wall.md, A runtime's hook
file). A file that is no JSON object, or that has something other than an object or a
list where `at` needs one, fails the launch. Without a wall the session changes no file
and adds no hook.
Only `settings-file` takes `file`,
`format`, `at` and `entry`, and it needs all four. The forwarder
writes the JSON it reads on its standard input to the local socket, as one record. A
forwarder exits 0 and prints nothing, which every hook interface reads as no decision,
so an installed hook observes and never changes what the runtime does.

`session_file`: the file each agent of the runtime writes its session in, which reports
the calls that failed and the subagents' texts. It needs `hooks`, and a `resume` with a
`subagent_path` and a `prefix` that starts with `${<resume.home_var>}/` or `/`. `format`
is `jsonl`. `path_from` names the member of a hook's input that contains the file's path,
such as `transcript_path`. `turn_ends` and `turn_starts` are lists of matches, as in a
rule: no rule maps a line after one that `turn_ends` matches, up to the next that
`turn_starts` matches, since a command that the runtime stops at the turn's end did not
fail.

The session reads a file once a hook named it and `subagent_path` matches it, at each
hook, each second and at the runtime's end. It reads whole lines, from the file's length
before the launch on, of at most 256 files. It opens and checks a file as it does the
transcript: no symbolic link, one hard link behind a wall, at most 64 MiB. It reads no
more of a file that became shorter, was replaced or has a line over 8 MiB. A line that no
rule matches gives no event, and no log line.

A rule of `session_file` produces `dev.qory.runtime.tool_failed` or
`dev.qory.runtime.text`. A failure has the call's `tool_use_id`. The event has the other
fields of the call's `dev.qory.runtime.tool_started`, and takes the place of its
`dev.qory.runtime.tool_finished`: a call has one end, the first the session reads. A
failure of a call that no hook started gives no event, and neither does one past 1024
calls without an end or 16 MiB of their data. A text has the agent's id in `agent_id` and
the session's in `session_id`, from `from_started`. A text whose two ids are equal is the
main agent's, which the output has, and gives no event.

**Rules**: for each source, a match and a target. `match` is a map of dotted paths into
the record to values: equality with a string, number or boolean, or `{present: true}`.
Every entry must match. `data` is a map of the event's fields to dotted paths whose
values are copied unchanged; a path that does not exist leaves the field out, which is
how optional fields work. Rules run in order and the first that matches produces the
events; a record no rule matches produces nothing. `except`, optional, is a match too: a
record that it matches does not match the rule. A rule without `each` produces one
event. No patterns, no expressions, no defaults. A mapping that needs more than
equality, presence and `text` is a Forager change. A rule with `each`, a path to an
array, matches a record when one element matches it; a path that starts with `each.`
reads the element: `each: message.content`, `each.type: text`, `text: each.text`. When
it is the first rule that matches, each element, in order, produces one event: that of
the first rule from this one on with the same `source` and `each` that the element
matches. One line's elements may so produce events of different rules, such as a
thinking block's and then a text block's; an element no such rule matches produces
nothing. After them, the first later rule with another `each` path that matches the
record produces events in the same way, once for each path, in the order of the rules:
Claude Code's user line produces `dev.qory.runtime.tool_result` from
`message.content` and then `dev.qory.runtime.tool_denied` from `tool_result_meta`. A
rule without `each` produces no event once a rule with `each` has produced the record's
events. A field of `data` with dots, such as `usage.input`, is a member of a nested
object of the event's data.

A rule's `sum`, optional, adds more fields: `over` is a dotted path to an object, and
`fields` maps each field to a dotted path inside each member of that object. The field
is the sum of the numbers at that path in the members that are objects and have a
whole number of at least 0 there, taken in the order of the members' names; a member
that would take the total past 2^53 is left out of it. A field is left out when no
member adds to it: when no member has such a number, or when every member that has one
is left out, as `1e308` alone is. Every field is left out when `over` is no object or
does not exist. Claude Code's result rule has `over:
modelUsage` and `usage.input: inputTokens`, so `{"model-a": {"inputTokens": 10},
"model-b": {"inputTokens": 3}}` gives `usage.input` 13. A rule sets each field once, in
`data` or `sum`, and sets no member of a field it sets; the session refuses a
descriptor that does, `rules[3]: set usage.output once, and set no member of it: a
rule's data and sum write each field once`.

A rule gives its event at least one field, each from one of these members. `data` copies
from the record. `text` is a map of fields to texts of the descriptor's, in which each
`{path}` stands for the string, number or boolean at that path: `error: "Exit code
{item.exit_code}\n{item.output}"`. Newlines at the text's end are left out, and so is a
field with a path to anything else. `set` is a map of fields to values of the
descriptor's, a string, a number or a boolean, for a field the record has no member for:
Codex's `thread.started` has no member for how the session started, so its rule sets
`{source: startup}`. `from_started` lists fields the session copies from the session's
last `dev.qory.runtime.started` of the main agent, the one without `agent_id`; it takes
`session_id` alone. It is for a runtime whose lines after the start contain no session
id: Codex's `turn.completed` maps to `dev.qory.runtime.turn_finished` with
`from_started: [session_id]`, and gets the thread id of `thread.started`. Only a rule of
the `output` source that produces another type than `dev.qory.runtime.started` has
`from_started`, and the session writes no event of such a rule before that start.
`from_call` lists fields the session copies from the event's tool call (Calls, below). A
field in two of `data`, `text`, `set`, `from_started` and `from_call`, or in one of them
and in `sum`, is refused, and so is a field of one of the six whose member another of
them sets, such as `usage` in `set` beside `usage.input` in `sum`.

**Tools**, optional: `drop_prefixes` and `summary`. `drop_prefixes`, optional, is the
prefixes that the runtime puts before the names of its tools with nothing between, such
as `collaboration` in `collaborationwait_agent`. The `tool` of every event is the name
without the longest of them that it starts with: `wait_agent`. A name that is only a
prefix stays. A rule's `match` sees the runtime's record as it is.

`summary` is a map of a tool's name, as the runtime reports it, to one dotted path
inside the tool's `input`, such as `Bash: command`. The session sets `summary` on each
`dev.qory.runtime.tool_started`, `dev.qory.runtime.tool_finished` and
`dev.qory.runtime.tool_failed` of a listed tool to the member of `input` at that path,
when it is a string: one input member, copied as `tools.summary` selects it, not
computed. The 1 KiB limit applies to each summary value, not to the tools.summary table:
the session cuts each summary at 1 KiB (1024 bytes) of UTF-8, at a character boundary. A
reader shows it beside the tool's name, as `Bash(make test)`. A name can have a prefix
of `drop_prefixes`: for a `tool` that two names of the table give, the one with the
prefix counts first, when `input` has a string at its path.

**Parent**, optional: where the runtime reports which tool call started a subagent.
`source`, `match` as in a rule, and two paths, `agent_id` and `tool_use_id`. A record
that matches contains a subagent's id and the id of the call that started it. The
session keeps, for each `dev.qory.runtime.tool_started` it wrote, the agent that made
the call, and sets the subagent's `parent_agent_id` to that agent when it is a subagent.
The session uses an earlier record here and in Calls; it still computes no value.

**Calls**, optional: where the runtime reports fields of a tool call that a rule copies
with `from_call`, for a record that has the call's id and not those fields. 1 to 8
entries; each has `source`, `match` and `each` as in a rule, `tool_use_id`, the path of
the call's id, and `data`, a map of fields to paths. A field has no dots and is none of
`session`, `line`, `truncated`, `summary` and `tool_use_id`. The session keeps a value
that is a string, a number or a boolean; another value, such as an array of blocks, sets
no such field of the call. A match of the first entry opens a call. A match of a later
entry adds its fields to an open call of that id. A match of the last entry ends the
call, after the session has mapped that record's events. A rule's `from_call` lists
fields the session copies from the open call whose id is the event's `tool_use_id`: the
rule sets `tool_use_id` in `data`, and each field is one that an entry sets. The session
writes no event of such a rule when no call of that id is open, and leaves out a field
the call does not have. Use `calls` entries of the rule's `source`: records of two
sources have no order between them. Claude Code's `calls` opens a call at an assistant
message's `tool_use` block, with `tool`, and ends it at a user message's `tool_result`
block, with `message`. Its denial rule has `from_call: [tool, message]`.

**Stop**, optional: `signal`, one of the six above, and `grace`, a duration. It is how a
runtime that closes its session on one signal and drops it on another defines which.

**Headless**, optional: `args`, the arguments that mean the runtime runs without an
interface. When one of them is among the arguments the runtime is started with, the
session runs on pipes even at a terminal, exactly as when the caller selects pipes: the
runtime is recorded as not interactive, and the descriptor's `output` source is read. A
short argument matches the whole token (`-p`); a long one matches the token or its
`--name=value` form (`--print`, `--print=…`). Nothing else is inferred: a runtime
started without an interface in another way, such as one that takes its prompt on
standard input, has no argument to list, and its caller sets headless itself. Absent,
the caller alone decides. Runtimes differ in how they are started without an interface,
which is why the descriptor defines the inference and not the
command.

**Secrets**, optional: what the runtime needs of a run's secrets. `declares` lists the
secrets it reads, each `{id, title, name, hosts, paths, auth}`: an id, unique
among the declarations; a title for a person choosing one; the variable the
runtime reads it from, which is not `HOME`, `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV`,
in any letter case; the hosts its value is set on, exact DNS names; optionally the
paths of those hosts, in the policy's path grammar; how it is set,
`auth.schema.json`, a scheme of the closed set, `bearer`, `header` with its `header`, or
`basic` with its `username`. A declared variable that is also a key's variable in
`model.keys` has the same `auth` there (Model, below). `one_of` lists groups `{id, required, of}`, `of` being
declared ids, each in one group at most: groups of declarations of which the runtime
needs at most one, and exactly one of a `required` group. `reserves` lists variables
the runtime reads a credential from beside the declared ones; `denies`, variables the
session leaves out of the server's set for the runtime, apart from the variable of the
model `endpoint` behind a wall (Model, below); `credential_files`, files
in which the runtime keeps its credential, `~` being the home of the user Forager runs
as. Behind a wall, a declared or reserved variable, and a variable of `model.keys`,
that neither a placeholder, the run nor the runtime's preparation sets is unset inside
(§Variables). The session checks `secrets` when it reads the descriptor: the schema,
that ids are distinct, that every id of a group is declared and in one group at most.

**Model**, optional: the model API formats the runtime sends its requests in, and where
a composer, such as qory, writes a run's model id, effort value and model endpoint, and
an agent's model id and effort value. `formats` lists one or more formats of
`api-format.schema.json`. `model` is the place of the model id. A place is exactly one
of `flag`, an argument the runtime is started with, which takes the value; `setting`, a
dotted key in the JSON settings file the launch passes, or with `config` a `key=value`
pair of `config.flag` (Config, below); or `variable`, an environment variable. An agent
place is where a value goes in an agent's file, exactly one of `frontmatter`, a key of
the file's frontmatter, for an agent file of Markdown such as Claude Code's, and `toml`,
a key at the top of the file, for an agent file of TOML such as Codex's; each key is a
letter, then up to 63 letters, digits, underscores and dashes. `agent`, optional, is the
agent place of an agent's model id: `{frontmatter: …}` or `{toml: …}`, such as Codex's
`{toml: model}`. `effort`, optional, has `run`, the place of the run's effort value with
`values`, the 1 to 16 values the runtime accepts there, and optionally `agent`, the
agent place of an agent's effort value with `values`, the values the runtime accepts
there, such as `{frontmatter: effort, values: [low, high]}`. A value is a lower-case
letter, then up to 31 lower-case letters, digits and dashes. Codex's descriptor places
an agent's model id in `{toml: model}` and an agent's effort value in `{toml:
model_reasoning_effort}`, with the run's values, `none`, `low`, `medium`, `high`,
`xhigh`, `max` and `ultra`: a Codex 0.167.2 agent file is a TOML file below `agents/` of
a config folder, such as `$CODEX_HOME/agents/reviewer.toml`, that takes the keys of
`config.toml` at its top. `endpoint` is where the base URL of the run's model API goes,
exactly one of `{variable}`, the variable the runtime reads it from, `{variable:
ANTHROPIC_BASE_URL}`, and `{setting}`, a dotted key of the runtime's settings, written
as a place's setting, `{setting: model_providers.qory.base_url}`; with `config`, the
session passes the URL as a TOML string. A flag is no place of the endpoint. The session
sets the default model provider credential's endpoint in an endpoint variable; for an
endpoint in a setting it sets no variable, and with `config` passes the endpoint as that
setting's pair (Config, below). `keys` lists 1 to 32 variables the runtime reads a model
key from, each `{format, auth, variable}`: the API format the key is for, how the
runtime sends it, `auth.schema.json` with `oauth` for an OAuth token, and the variable.
The session gives the default model provider credential's placeholder, that of its key
group for a key of one, to the variable of the key whose format is the default model
provider credential's and whose `auth` has its scheme, its header's name, case ignored,
and its `oauth` (§Credentials, The variable of a model key). Optional in the schema,
`keys` is what makes a run need a model key (§Variables, A model key). The session
refuses a descriptor whose keys break one of these rules when it reads it:

- A key's variable is not `HOME`, `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV`, in any
  letter case: `model.keys: read the key from another variable than HOME: a key may not be
  read from HOME, LD_PRELOAD, NODE_OPTIONS or BASH_ENV`.
- Each key's format is one of `formats`.
- Each pair of format and `auth` appears once.
- A key's variable is not in `denies` or `overrides`, and is not the endpoint's
  variable.
- A key's variable that is also in `secrets.declares` has the same `auth` there.

`overrides`, optional, lists 1 to 64 distinct variables that would override the model id
or effort value a composer writes. Behind a wall the session treats each as a name of
`denies`, and also leaves out the harness's computed value of it (§Variables); without a
wall `overrides` changes nothing. The Codex descriptor has no `overrides`: Codex 0.167.2
reads no variable for its model id or effort value, only `--model`, `--config`,
`--profile` and its `config.toml` files. Every object of the section is closed. The session
uses `keys`, `overrides` and `endpoint` of the section, and the gateway uses none of it.
In a run with a default model provider credential, the session sets the endpoint's
variable to the default model provider credential's endpoint. Without one, behind a
wall, and without a wall for a run whose answer has `credential_hosts`, the endpoint
rule sets whether a value of the endpoint's variable reaches the runtime, in place of
`denies` (§Variables, The model endpoint); otherwise `denies` applies.

**Config**, optional: how the session passes settings to a runtime that reads them as
TOML, such as Codex. `flag` is the argument that takes one `key=value` pair, `--config`,
where `key` is a dotted key and `value` a TOML value; the session passes one pair per
argument. With `config`, every place's `setting` of the model section goes to `flag`
too. `fixed`, optional, is the settings the session passes in every launch, walled or
not: 1 to 64 dotted keys, each with a TOML value, a string of at most 4096 characters
with no NUL, carriage return or line feed, a boolean, or an integer of at most 2^53-1
either side of 0, which the session writes in TOML's form:

```yaml
config:
  flag: --config
  fixed: {model_provider: qory, model_providers.qory.wire_api: responses, features.plugins: false}
```

A descriptor whose `fixed` has a key that is a setting of the model section does not
load: `config.fixed: remove model_providers.qory.base_url: it is a setting of the
model section`. Nor does one with a fixed key that is a dotted prefix of another fixed
key or of a model setting, or the reverse, or with two model settings that are equal
or one inside the other, such as `a` and `a.b`, since a TOML key has a value or a table
of keys, not both. Absent, a `setting` goes in
the JSON settings file the launch passes; the session writes none there.

With `config`, the session puts the pairs right after the launch's command, before every
argument of the launch: `config.flag` and `key=value` for each key of `fixed` and, in a
run with a default model provider credential whose `endpoint` is a setting, the default
model provider credential's endpoint in that setting, sorted by key. A string is a TOML
basic string in quotes, in which a quote, a backslash and every control character are
escaped, so the pair is one line; a boolean is `true` or `false`; an integer is written
in decimal. For Codex, `codex exec --json --model gpt-x "Fix the test"` starts as `codex
--config analytics.enabled=false ... --config
model_providers.qory.base_url="https://api.openai.com/v1" ... --config
web_search="disabled" exec --json --model gpt-x "Fix the test"`. Codex 0.167.2 reads
pairs before its subcommand for every subcommand. A later `--config` or `-c` of the same
key in the launch's arguments wins over the session's pair. Refuse such a run in the
composer: one whose arguments set a key of `fixed` or the endpoint's setting. The pairs
come before the resume's `args` are inserted and before the session's setup wraps the
launch, and the session's record of the launch lists them.

The join fails before the runtime starts when the launch's arguments set a setting the
session passes, because a later pair would win over the session's. Its error starts with
the fix on its first line and contains the flag, and no value of the arguments; the
cause is on the second line. The settings are the keys of `fixed` and the endpoint's
setting. An argument sets one when its key, with the spaces around it removed, is that
key, a key under it, or a key it is under, which replaces the whole table:
`model_providers.qory.name.x` and `model_providers.qory` both set
`model_providers.qory.name`. For a value that is a TOML inline table, such as
`model_providers={qory={base_url="x"}}`, the error contains the key that the table sets,
`model_providers.qory.base_url`, when that key is one of the settings, and otherwise the
setting below the pair's key: `--config features={hooks=false}` gets the error of
`features.plugins`, as `--config features.plugins.x=1` does. Arguments after `--` are
not read. For every runtime with `config`, the join fails on `config.flag` with such a
pair, as `--config k=v` and `--config=k=v`. For Codex 0.167.2, it fails on these too,
and for a pair with an inline table its error contains the key that the table sets, such
as `features.hooks` for `-c features={hooks=false}`:

- `--config` and `-c` with a pair that sets a key of `fixed`, the endpoint's setting,
  or one of these, which change where and how Codex sends its requests or put a
  profile over the session's settings: every setting at, under or above
  `model_providers`, such as `model_providers.qory.supports_websockets`; `profile`
  and `profiles`; `projects`, whose `trust_level` decides whether Codex loads a
  repository's `.codex/config.toml`, which can turn apps on through
  `features.connectors`; `responses_api_metadata`, which Codex adds to the
  `X-Codex-Turn-Metadata` header of every model request; `openai_base_url`,
  `chatgpt_base_url` and
  `experimental_realtime_*_base_url`, where `*` is one part of the key, such as
  `ws` or `webrtc_call`. The forms are `--config k=v`, `--config=k=v`, `-c k=v`,
  `-ck=v` and `-c=k=v`. `features.connectors`, the legacy name of `features.apps`,
  which Codex applies after `apps`, counts as `features.apps`;
- `--enable` and `--disable` of a feature whose `features.<name>` is a key of `fixed`,
  `plugins` or `apps`, or `connectors`, or one of the hook features below, as
  `--enable x` and `--enable=x`;
- `--oss` and `--local-provider`, which select a local model provider;
- `--profile` and `-p`, which layer `$CODEX_HOME/<name>.config.toml` over the
  settings, as `--profile x`, `--profile=x`, `-p x`, `-px` and `-p=x`;
- `--search`, which sets `web_search`;
- `--ignore-user-config`, which skips `$CODEX_HOME/config.toml`, the settings qory
  writes for a walled run, and `--ignore-user-config=x`, which Codex 0.167.2 does not
  take;
- `--dangerously-bypass-hook-trust`, which runs hooks that have no trust stored for
  them, and `--dangerously-bypass-hook-trust=x`, which Codex 0.167.2 does not take;
- `--remote`, which connects Codex to a remote app server, so the work runs outside
  the session, as `--remote x` and `--remote=x`;
- `--config` and `-c` with a pair that sets a key at, under or above `skills` or
  `cloud.skills`, which change the skills Codex loads, in the forms of `--config`
  above: `cloud.skills.x` and `cloud` both set `cloud.skills`;
- `--config` and `-c` with a pair that sets a key at, under or above one of the hook
  features, `features.unified_exec_tty`, `features.hooks` and `features.codex_hooks`,
  the legacy name of `hooks`, in the forms of `--config` above, such as
  `features.hooks.enabled`. `hooks` turns off the hooks Codex runs before each tool
  call, and with `unified_exec_tty` on, a command sent to a shell with a terminal runs
  no hook. qory turns `unified_exec_tty` off in the `config.toml` it writes for the
  run. The error has the fix on its first line and the cause on its second.

**Fixed**, optional: variables the session sets for the runtime in every launch, by
name, walled or not, `{CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1"}`: 1 to 64 names,
each a variable's name, each value a string of at most 4096 characters with no NUL,
carriage return or line feed. The runtime's preparation sets them (§The runtime), so
each is one of the run's fixed names (§Variables, The order): a value of the server,
the run, the machine, the harness's defaults or the environment the run inherits is
left out, and so is the harness's computed value of one. `dev.qory.run.policy_applied`
lists the values that lost, and why, by the rules in §Variables, The record of the
variables.
`claude-settings` sets each in the `env` of its copy of the `--settings` file, in
place of the file's value of the name in any letter case, and the launch's `LeftOut`
lists each file's value it replaced; a launch that passes no `--settings` gets a copy
whose `env` sets them too. A launch without a forwarder gets no copy: the session
passes its `--settings` file as it is, and sets the fixed variables in the process
environment alone. The session refuses a descriptor whose `fixed` has a name, in any letter case,
that `denied-variables.json` lists, `fixed: remove PATH: denied-variables.json lists
it, and a descriptor sets no such variable`, or that the descriptor lists in
`secrets.declares`, `secrets.reserves`, `secrets.denies`, `model.keys`,
`model.endpoint` or `model.overrides`, `fixed: remove AMP_MODEL from fixed or from
model.overrides: a variable that fixed sets is in no other list of the descriptor`.

**Egress hosts**, optional: `egress_hosts`, the hosts the runtime needs to reach,
`[api.anthropic.com]`: 1 to 16 exact DNS names, each once, no wildcard and no IP
literal. `runtimes.json` lists them for a server to allow for a run, and a machine's
policy can still block them. No Forager code applies this list to a run's policy.
`secrets.declares[].hosts` is a different list: the hosts a secret's value is set on.

**Agent variables**, optional: `agent_variables`, the variables the runtime sets in the
processes it starts, such as the agent's shell commands, to mark them as run by an
agent: 0 to 32 variable names, each once. `runtimes.json` lists them so that a composer
can remove them from commands that must run as they would outside an agent, such as a
project's tests. No Forager code sets or removes these variables. The Codex descriptor
lists the markers found in the code of Codex 0.167.2: `CODEX_CI`, `CODEX_SESSION_ID`,
`CODEX_THREAD_ID` and `CODEX_VERSION`, which Codex sets in the agent's shell commands,
and `CODEX_SANDBOX`, which Codex sets to `seatbelt` in a command it sandboxes on macOS.

**Install required**, optional: `install_required`, `true` when the session starts the
runtime only from a folder the caller installed it in,
`session.SessionSpec.RuntimeInstall` (§The runtime, The installed program). `Run.Join`
then returns an error for a session of the runtime without one: `set
SessionSpec.RuntimeInstall for a session of the runtime claude: the session starts a
runtime only from the folder it was installed in`. Absent or `false`, a session of the
runtime may pass no folder and starts the command as the caller names it, such as from
the run's image. `runtimes.json` lists it for every runtime.

**Install**, optional: `install`, where an installer gets the runtime's program. No
Forager code installs a runtime; a composer and a registry read it from
`runtimes.json`.

- `source` is `kind`, the publisher, `npm` today, `package`, the runtime's package, and
  `dist_tag`, the dist-tag of that package that points to the newest version.
- `platforms` lists 1 to 16 builds, each `os` and `arch` once, as an OCI platform names
  them, with `package`, the package that has the build, and optional `suffix`, what
  follows the runtime's version in the version of `package` that has the build. The
  order is kept as written: it sets the order of an image index's manifests, and so its
  digest.
- `layout` is where the program is in a build's tarball: `program`, its path in the
  tarball, or in the folder when `folder` is set; `folder`, optional, by platform as
  `<os>/<arch>`, the folder of the tarball an installer extracts whole, ending in `/`,
  one for each platform; `files`, optional with `folder`, the other files that the
  folder must contain; and `platform_files`, optional with `folder`, by platform as
  `<os>/<arch>`, the list for a platform whose folder has other files. An installer
  reads a platform's list there in place of `files`, `[]` for none. Each path is
  relative, and no name in it starts with `.`.

The Claude Code descriptor has `@anthropic-ai/claude-code` with dist-tag `latest`, the
program `package/claude` and these builds:

| Platform | Package |
|---|---|
| `linux/amd64` | `@anthropic-ai/claude-code-linux-x64` |
| `linux/arm64` | `@anthropic-ai/claude-code-linux-arm64` |
| `darwin/arm64` | `@anthropic-ai/claude-code-darwin-arm64` |
| `darwin/amd64` | `@anthropic-ai/claude-code-darwin-x64` |

The Codex descriptor has `@openai/codex` with dist-tag `latest`, the program `bin/codex`
and these builds, each a version of `@openai/codex`:

| Platform | Suffix | Folder |
|---|---|---|
| `linux/amd64` | `-linux-x64` | `package/vendor/x86_64-unknown-linux-musl/` |
| `linux/arm64` | `-linux-arm64` | `package/vendor/aarch64-unknown-linux-musl/` |
| `darwin/arm64` | `-darwin-arm64` | `package/vendor/aarch64-apple-darwin/` |
| `darwin/amd64` | `-darwin-x64` | `package/vendor/x86_64-apple-darwin/` |

Its `files` are `codex-resources/bwrap`, `codex-path/rg` and `bin/codex-code-mode-host`,
and its `platform_files` lists the last two for each `darwin` platform: Codex uses
`bwrap` on Linux alone. Both descriptors list the Linux platforms first, in the order of
the registry's runtime bridge.

**System config, protected folders and variable prefixes**, each optional, each 1 to 16
entries, each once. No Forager code reads them; a composer reads them from
`runtimes.json`, and from the runtime's `SystemConfigPaths`, `ProtectedFolders` and
`EnvPrefixes` in Go.

- `system_config` lists the absolute paths of the folders the runtime reads system-wide
  settings from, which apply over a user's settings: `/etc/claude-code` for Claude Code,
  `/etc/codex` for Codex.
- `protected_folders` lists the names of the folders in a project that hold the
  runtime's settings for that project: `.claude` for Claude Code, `.codex` for Codex.
- `env_prefixes` lists the first characters of the variables the runtime reads its
  settings from, each a variable name: `CLAUDE_` and `ANTHROPIC_` for Claude Code,
  `CODEX_` for Codex.

**Limits**, optional: `limits`, the runtime's limits on the agent's shell calls, for a
harness to plan its commands by, with at least one member. No Forager code applies
them.

- `shell_call_max_ms`, an integer of at least 1, is the most milliseconds one shell call
  runs before the runtime stops it. A runtime with no such cap leaves it out.
- `shell_call_setting`, optional with `shell_call_max_ms`, is the setting that raises
  the cap, which a composer sets to `shell_call_max_ms`.
- `background_calls`, a boolean, is `true` when the runtime can run a shell call in the
  background, one that goes on running after the call returns. It is what the runtime
  can do: a harness may still turn it off in its settings, such as with
  `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS` for Claude Code.

The Claude Code descriptor has `shell_call_max_ms` 3600000, one hour, under
`BASH_MAX_TIMEOUT_MS`, and `background_calls` `true`, for the Bash tool's
`run_in_background`. The Codex descriptor has `background_calls` `true` alone: Codex
0.167.2 has no cap on a shell call, and its `exec_command` keeps a command running after
the call returns.

**Result**, optional: `result: exit` for a runtime that prints no result line, such as
Codex. The session writes the `dev.qory.runtime.result` of each launch at its end, with
the outcome from the session's end and the usage that the runtime's module reads (§The
events, Codex's result). Absent, the session writes no result: the runtime's rules map
its result line, if it prints one.

**Resume**, optional: where the runtime writes the transcript of its session, and how
the session starts the runtime again from it. `path_from`, optional, is the member of a
hook's input that contains the transcript's path, `transcript_path` for Claude Code;
absent, the session takes the path from `path` alone. `session_id_from`, optional, is
the member of a hook's input that contains the runtime's session id, `session_id` when
absent. Each is a dotted path, such as `transcriptPath` or `sessionId`. `path` is the path while no hook
input contains it, a template with `{session_id}` and `{cwd_slug}`:
`~/.claude/projects/{cwd_slug}/{session_id}.jsonl`. A `*` in `path` matches any
characters other than `/` inside one path name, for a runtime that puts a date in the
path, `/var/lib/qory-codex-home/sessions/*/*/*/rollout-*-{session_id}.jsonl`.
`prefix` is the directory the transcript must lie under, with no `*`: below the
runtime's home, `~/.claude/projects/`, `~` being that home, absolute, for a runtime
whose home is at a fixed place, `/var/lib/qory-codex-home/sessions/`, or below the
value of `home_var`, `${CODEX_HOME}/sessions/`. `path` starts with `prefix`.
`home_var`, optional, is the variable of the launch's environment that contains the
runtime's home, `CODEX_HOME` for Codex. With it, `prefix`, `path` and `subagent_path`
start with exactly `${<home_var>}/`; without it, they start with `~/` or `/`.
`subagent_path`, optional, is the path of each subagent's transcript, a template as
`path` is, and starts with `prefix`: Claude Code's is
`~/.claude/projects/{cwd_slug}/{session_id}/subagents/agent-*.jsonl`, and Codex's,
for the rollouts of its child agents, `${CODEX_HOME}/sessions/*/*/*/rollout-*.jsonl`.
A session with `SessionSpec.Inactivity` and no wall counts the growth of each file it
matches as progress, beside the main transcript. With `{session_id}`, `{cwd_slug}`
matches any slug, as after a resume, and a session id that is not 1 to 128 letters,
digits, `-` or `_` starting with a letter or digit matches no file. Without `{session_id}`, other sessions' files may
match too: a file created before the runtime's start does not count, and one that
another session creates after the start counts too. Behind a wall, every file of the
session's transcript directory counts, at most 8 directories down, with or without
`subagent_path`; for an absolute `prefix` in a writable mount, every file below
`prefix` in that mount, other sessions' files too. Past 10000 entries, the session
reports once that old transcripts should be removed, and lists every entry from then
on. Absent, a session with no wall
counts the main transcript alone. None of the three contains a `$` anywhere else: a
descriptor with one fails the schema, and one whose `prefix`, `path` or
`subagent_path` starts with another variable fails to load with `resume: start "${OTHER}/s/"
with "${CODEX_HOME}/": home_var is CODEX_HOME, and the transcript lies below its
value`. The
session replaces `${<home_var>}` with the variable's value in the launch's environment,
the one the runtime gets (§The events, A session's transcript). `args` are the arguments the session adds when it resumes,
`["--resume", "{session_id}"]`. `after`, optional, is the argument of the runtime's that
`args` follow: with `after: exec` and `args: [resume, "{session_id}"]`, `codex exec
--json` resumes as `codex exec resume <session id> --json`. Absent, or when no
argument equals it, the session adds `args` at the end. `place`, optional, has one
value, `before_last`, and requires `after`: the session inserts `args` right before the
first `--` after the argument equal to `after`, or else right before the last argument,
the prompt. Codex's descriptor sets it: `codex exec --json --add-dir <dir> "<prompt>"`
resumes as `codex exec --json --add-dir <dir> resume <session id> "<prompt>"`, and
`codex exec --json -- "<prompt>"` as `codex exec --json resume <session id> --
"<prompt>"`. With no argument after `after`, or none equal to it, the runtime starts
without a resume and the session writes two lines, `This run starts without its earlier
conversation, which could not be restored.`, then `Put the prompt as the launch's last
argument, after exec: the launch has no argument after exec, and resume.place
before_last puts resume.args before the last one`. The session places `args` by
`after` and `place` with a wall and without one, and searches for the file of a `path`
with a `*` (§The events, A session's transcript). The session sends the transcript as `dev.qory.session.transcript`
(§The events, A session's transcript) and restores it in a run with `resume` (§The run
API, The transcript of a paused run), behind a wall through the session's transcript
directory, which the wall binds at `prefix` inside, or in the writable mount whose place
inside contains an absolute `prefix`, `home_var`'s value resolved. Absent, the session sends no
transcript, a wall binds no transcript directory, and a continuation starts the runtime
without a resume.

**Fixtures**: `fixtures/<case>/records.jsonl`, records as the runtime produced them, in
the shape of `record.schema.json`, beside `expected/events.jsonl`, one `{type, data}`
per event the rules produce from them, in order. A descriptor without fixtures is not
accepted. The tests validate every record and every expected event against the schemas;
`runtimetest.Replays` replays the records through the runtime and compares.

`runtimes/claude/descriptor.yaml` is the Claude Code descriptor. It pins no version: the
session starts the Claude Code the caller installed and reports that version (§The
runtime, The installed program). Its rules were written against 2.1.273 as installed and
its published hooks reference, and checked against 2.1.316 and that version's published
reference; its denial rule and `calls` were checked on recorded runs of 2.1.337. Its
hooks are the canonical source in both modes; its standard output adds what only the
output reports: the result line, the text and thinking blocks, each tool's
result and each denied tool call (§The events). Its `tools.summary` lists
`Bash: command`, `Read: file_path`, `Write: file_path`, `Edit: file_path`,
`Glob: pattern`, `Grep: pattern`, `WebFetch: url`, `WebSearch: query`, `Skill: skill`,
and both `Agent: description` and `Task: description`, because the 2.1.316 binary has
both names for the tool that starts a subagent and the init line of a recorded 2.1.316
run lists `Task`. Its `secrets` declare no secret, reserve no variable and have no `one_of` group: the run's model key is a model
key from the server or a local model provider credential (§Credentials). Its `model`
lists `anthropic-messages`; it places the model id as `--model`, the run's effort value
as `--effort` and an agent's effort value in the `effort` frontmatter, each of the two
taking `low`, `medium`, `high`, `xhigh` and `max`; it places the endpoint in
`ANTHROPIC_BASE_URL`; its `keys` are `ANTHROPIC_API_KEY`, an API key sent as the
header `x-api-key`, `ANTHROPIC_AUTH_TOKEN`, an API key sent as a bearer, and
`CLAUDE_CODE_OAUTH_TOKEN`, a subscription login's key sent as a bearer with `oauth`,
each for `anthropic-messages`; and its `overrides` are `ANTHROPIC_MODEL`,
`ANTHROPIC_DEFAULT_MODEL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`,
`ANTHROPIC_DEFAULT_SONNET_MODEL`, `ANTHROPIC_DEFAULT_HAIKU_MODEL`,
`ANTHROPIC_DEFAULT_FABLE_MODEL`, `ANTHROPIC_SMALL_FAST_MODEL`,
`CLAUDE_CODE_SUBAGENT_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL_FORCE`,
`CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL`, `CLAUDE_CODE_AUTO_MODE_MODEL`,
`CLAUDE_CODE_EFFORT_LEVEL`, `CLAUDE_CODE_SUBAGENT_EFFORT` and `CLAUDE_CODE_EXTRA_BODY`.
Its `egress_hosts` lists `api.anthropic.com`, its `agent_variables` list `AI_AGENT`,
`CLAUDECODE`, `CLAUDE_CODE_CHILD_SESSION` and `CLAUDE_CODE_ENTRYPOINT`, the markers
found in the code of Claude Code 2.1.316 and 2.1.337, which both versions set in the
agent's shell commands, and its `install_required` is `true`. Its `fixed` sets three
variables to `1` and `CLAUDE_CODE_MAX_RETRIES` to `15`. With `DISABLE_AUTOUPDATER`,
Claude Code does not update itself, so the session runs the version the caller
installed, from a folder that is read-only behind a wall. With
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, Claude Code 2.1.316 sends no log lines to
Datadog, does not call `/api/claude_cli/bootstrap`, and makes no other request that its
environment-variable reference lists as nonessential. With
`CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL`, an interactive Claude Code
2.1.316 does not auto-install the official plugin marketplace, so it makes neither
request of the install: the fetch from `downloads.claude.ai` and the clone from
`github.com` when that fetch fails. A marketplace already installed in the home still
refreshes from `downloads.claude.ai`. With `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`
set, as in every Claude Code launch, and `FORCE_AUTOUPDATE_PLUGINS` unset, it refreshes
only when a command asks for it, run by the agent or by a person:
`claude plugin marketplace update`, `claude plugin update`, or **Update** in the
`/plugin` menu. `FORCE_AUTOUPDATE_PLUGINS` turns on the background refresh again, and
the refreshes for a plugin missing from the marketplace's cached catalog: when that
plugin is installed, and at start when it is enabled.
`CLAUDE_CODE_MAX_RETRIES` is how many times Claude Code retries a failed API request,
10 by default. The value 15 is for a separate gateway's restart: in a direct test,
Claude Code with 15 went on through an outage of its proxy of 300 s.
Claude Code 2.1.316 applies the `env` of its settings sources in the order user,
project, local, `--settings`, managed, each over the ones before, so the copy's value
wins over a workspace's `.claude/settings.json` or `.claude/settings.local.json`. A
managed settings file, which the image or the machine provides, can still set any of
the four variables to another value.

On a pseudo-terminal, Claude Code with `ANTHROPIC_API_KEY` set waits for a person to
approve the key, unless the configuration it reads lists the key's last 20 characters,
after trimming the space around it, under `customApiKeyResponses.approved`. That
configuration is `.config.json` in `CLAUDE_CONFIG_DIR`, else in `~/.claude`, when that
regular file has content, or is empty with a write bit set and no `.claude.json` exists,
and otherwise `.claude.json` in `CLAUDE_CONFIG_DIR`, else in `~`. When the
session is interactive, the run has a wall and `ANTHROPIC_API_KEY` is a placeholder of
the run, `claude-settings` writes `approve-key.sh` into the session's directory and starts Claude Code
through it with `/bin/sh`, so an image for such a run contains `/bin/sh`. The script
adds the placeholder value's entry, `utside-the-enclosure`, to that configuration inside
the enclosure, then starts Claude Code with its arguments. A missing file becomes one
with the entry alone, mode 0600; an empty one gets the entry and keeps its mode. A JSON
object without `customApiKeyResponses` gets the entry as its first member, and keeps
every member and the bytes before and after its opening brace, ending in one newline. A
file with `customApiKeyResponses`, one that is no object, and a path that is neither a
regular file nor missing stay as they are; Claude Code then shows its approval prompt
unless that list approves the placeholder value already. The script writes the new
content to a temporary file beside the configuration, copies it over the configuration,
through a link when it is one, and removes the temporary file; whatever fails, the
configuration keeps its content and Claude Code starts. The entry is always the
placeholder value's: a model key's placeholder,
`qory-model-sets-the-credential-outside-the-enclosure` for the key `model`, ends in the
same 20 characters. A headless session, and an OAuth credential in either mode, need no
approval, and Claude Code starts as it is. A run without a wall starts Claude Code as it
is too: the script would write into the developer's configuration, so Claude Code shows
its approval prompt for the placeholder value, and the approval the person gives stays
in that configuration for later runs. A session's setup commands inside the wall (§The
wall) are started the same way, through a script the session writes into the run
directory, `preparation.sh`, which then starts the launch as the runtime prepared it, through
`approve-key.sh` when the runtime prepared that.

**`runtimes.json`** lists, for a server to vendor, every descriptor this contract ships,
in name order: `version`, 1, and `runtimes`, each with its `name`, `title`, `reserves`,
`denies`, `credential_files`, `fixed`, the descriptor's fixed variables by name,
`egress_hosts`, the hosts the runtime needs to reach, `agent_variables`, the variables
the runtime sets to mark the processes it starts as run by an agent, `install_required`,
`true` or `false`, `sources`, the descriptor's sources `output` and `hooks`, in that
order and without `session_file`, `system_config`, `protected_folders` and
`env_prefixes`, `install` and `limits` in the descriptor's shape, each of these two when the descriptor has it, `declares` with `id`, `title`, `name`, `hosts`, `auth` (`scheme`, and
`header` for the `header` scheme, `username` for the `basic` scheme and `oauth` when it
is set), `paths` when the declaration has some, `one_of` with `id`, `required` and `of`,
and `model`, the descriptor's model section in the same shape, `keys` with each key's
`auth` in the same shape, when it has one, `config`, the descriptor's `config.flag` as
`flag` and the keys of `config.fixed` as `fixed`, in the descriptor's order and without
their values, `{"flag": "--config", "fixed": ["model_provider", ...]}`, for a composer
to refuse a run's arguments that set one of them, when it has one, and `resume`, the
descriptor's `resume.prefix` and `resume.path`, `{"prefix": "~/.claude/projects/",
"path": "~/.claude/projects/{cwd_slug}/{session_id}.jsonl"}`, for a server to check a
transcript's path against, when it has one. A `prefix` that starts with
`${<home_var>}/` stands for any absolute path with no `.` or `..` name in that place: the
transcript's path is absolute, below the variable's value in the run that sent it. Every list is
present, empty when the descriptor has none, and so is `fixed`, an empty object;
`model`, `config`, `install`, `limits` and `resume` are absent when the descriptor has
none, and so are `agent`, `keys` and `overrides` in a `model` that has none of them. A
platform's `suffix` is `""` when it has none. `runtimes` is
a list of objects that a reader finds by `name`. A reader ignores a member of a runtime
that it does not define, unless the runtime's `must_understand` lists it (§Versions,
Members a reader does not define). `go generate ./contracts`
writes it from the descriptors, and a test fails while the file differs from what that
writes.

**`api-format.schema.json`** is the fixed list of the formats a model API uses for its
requests and answers: `anthropic-messages`, Anthropic's Messages API;
`openai-responses`, OpenAI's Responses API; `openai-chat`, OpenAI's Chat Completions
API; and `gemini`, Google's Gemini API. The file has no `$defs`: a schema that uses the
list, in this contract or in another, refers to the whole file with `$ref`.

## The local socket

`QORY_RUN_SOCKET` is an address, not a path to open: a path, or `unix:` and a path, is
the local socket, and any other scheme selects a transport, which a forwarder without it
refuses with an error that contains the scheme. The local socket is the only transport.
It is not the gateway's link, whose socket is the gateway's (§The gateway's link).
It is a Unix domain socket the session creates before the runtime starts, in a separate
private directory under the system's temporary directory, mode `0700`, because a socket
path has a short limit on some systems and a run directory in a deep checkout can exceed
it. A client connects, writes one record per line in the shape of `record.schema.json`,
and closes; the session reads until end of file, one connection at a time in the order
they arrive, so two hook calls in a row keep their order. There is no answer and no
framing beyond the newline. The forwarder the session installs as a hook is one such
client; a harness that reports something itself writes the same shape with
`source: hooks`. A record of the `hooks` source reaches a receiver only through the
descriptor's rules. The launch's socket accepts records of the `hooks`, `setup`
and `measure` sources and skips a record of the `output` source, writing no
event for it. Output records come from the runtime's standard output only, which the
session reads on the host, while any process in the agent's container can write to the
socket. The setup runner is another client: it writes records
of the `setup` source, which the session writes as the setup steps of a session with
setup commands inside the wall (§The wall, Setup inside the wall). Its `record` has
`command`, the command's number from 1, and `event`: `started`; `line`, with `stream`,
`stdout` or `stderr`, and `bytes`, the line in standard base64, a long line in parts of
4096 bytes, and `runner: true` on a line the runner writes when it cannot start or
wait for the command; or `exited`, with `exit_code`, 0 to 255. The helper's exec is a
third client: once the runtime exits it writes a record of the `measure` source
(§The events, The measure of the enclosure), and for a session with
`SessionSpec.After` or a `Run.RunAfter`, in After's container, records of the `after` source, as the setup
runner's without `command` and `started`, whose `exited` may have `reason`, `timeout`
or `out_of_memory`. The `after` source has a socket in a directory that no other
container binds, in After's container alone (§The wall, After), which accepts records of
that source only, over the first connection it accepts. A record of the `after` source on the
launch's socket is skipped. The session cuts
off a connection of the launch's socket that stays open longer than 5 seconds, so the
runner opens a connection for each batch of records. Each socket is removed when its
session, or its `RunAfter`, ends.

```json
{"source": "setup", "record": {"command": 1, "event": "started"}}
{"source": "setup", "record": {"command": 1, "event": "line", "stream": "stdout", "bytes": "YWRkZWQgMjE0IHBhY2thZ2VzCg=="}}
{"source": "setup", "record": {"command": 1, "event": "exited", "exit_code": 0}}
{"source": "after", "record": {"event": "exited", "exit_code": 143, "reason": "timeout"}}
```

**A refused call.** A runtime may run no hook after one that refuses a tool call, so the
hook that refuses can report the call itself: one line on `QORY_RUN_SOCKET`, a record of
the `hooks` source whose `hook_event_name` is `ToolDenied`.

```json
{"source": "hooks", "record": {"hook_event_name": "ToolDenied", "session_id": "01a1d1f8-0000-7000-8000-00000000f1a3", "tool_name": "Bash", "tool_use_id": "call_1", "reason": "Run only the commands that the workflow lists."}}
```

`session_id`, `tool_name` and `tool_use_id`, and for a subagent's call `agent_id` and
`agent_type`, are those of the hook's input. `reason` is the text that the hook gives the
runtime. A runtime's descriptor maps the record to `dev.qory.runtime.tool_denied`, as
Codex's does; with no such rule it gives no event. Claude Code reports its denials on its
standard output, and its descriptor has no such rule.

The hook refuses first, then reports. The refusal never depends on the report: with no
`QORY_RUN_SOCKET`, no socket there or a session that does not read, the hook gives up the
report within a short time, such as 250 ms, and its answer and exit status stay the same.

The runtime runs its hooks at the same time, so the denial may come before the call's
`dev.qory.runtime.tool_started`. Two hooks that refuse one call give two denials, and a
reader takes the first. After a denial the session writes no failure of the call from a
session file.

## Images

The agent's image is the machine's to choose, and a run's to select among. The machine
defines images by name, and a run's policy selects one by that name, as it selects
credentials and tools, or names one by its reference pinned by digest, which the machine
runs only when the reference starts with one of its allowed prefixes, `images.allow`. A
policy defines no image, so a repository chooses what it runs under only among what the
machine allows. A run whose policy selects none starts in the machine's start image when it has one, else in its default. Images
need a wall: without one the runtime is a process on the machine. An image needs no
runtime's program: the wall binds the folder the caller installed it in, read-only
(§The runtime, The installed program).

| Definition | Meaning |
|---|---|
| name | what a policy, the machine's start image or its default selects it by, in a credential's grammar |
| reference | the image, pinned by digest where the machine requires the same image every time |
| runtime | the container runtime the wall starts it under, one the machine's engine has: `sysbox-runc`, or `runc` in a pod with a user namespace. Absent is the engine's default |
| docker | a session that asks for it, `SessionSpec.Docker`, gets nested Docker (§The wall). It needs a runtime that runs a Docker daemon without privileges: `sysbox-runc`, or `runc` in a pod with a user namespace. Experimental |

```yaml
version: 1
egress:
  mode: enforce
  allow: [api.anthropic.com, registry-1.docker.io]
image: with-docker
```

```yaml
version: 1
egress:
  mode: enforce
  allow: [api.anthropic.com]
image: registry.example/agents/app@sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2
```

The machine's default is the name of one of its images, or a reference, which starts
under the engine's default runtime with no daemon. A name the machine defines is read
as that image first.

**The start image** (`OpenSpec.StartImage`, the run request's `images.start`) is the
image a run starts in when its policy selects none, in place of the default. It is the
name of one of the machine's images, never a reference, and it needs a wall. A policy
that selects an image wins over it. Only the run's start changes: an image by
reference, the image of a switch included, starts as any image by reference does, and
the relay starts from the default. qory sets it for a building run to its machine's
build image, so a build join that asks for it has nested Docker while the image it
switches to starts under the runtime of its `images.prefixes` entry or of the
machine's normal default. Forager reads nothing more into it.

- A start image that names none of the machine's images, a reference included, is
  `image_unknown`, with the start image as its name. The session refuses it before the
  run request: "Set StartImage to the name of one of Images: <name> is not one of their
  names", with a reference's user information left out. The gateway refuses a run
  request whose `images.start` is a name that no definition has with `403`
  `image_unknown`: "Name one of the machine's images as its start image: the start
  image <name> names no definition". A `start` written as a reference, or without
  `definitions`, fails the schema: `400` `invalid_request`.
- The session refuses a start image without a wall before the run request, with no
  code. Without a wall the gateway reads no images.

**An image by reference** starts as the machine's default does: under the default's
runtime, with no daemon, as the wall's user, which for such an image is a uid and a gid
in numbers, neither 0, so that no name or group of the image's `/etc/passwd` or
`/etc/group` chooses who the agent is: a wall user given by name, or as a uid alone, is
refused before anything is made. Before the wall starts, the image's fetch pulls it,
also when the engine holds it by that digest, and refuses one whose user is root. The relay always
starts from the machine's default image, never from the run's. The run sees its
workspace at `/workspace`, not at its path on the machine (below).

Against an image by reference, which a repository may have built, what holds is what
Forager enforces outside the enclosure: the wall, the egress policy, the credentials the
proxy sets, the tools the gateway starts and the `dev.qory.run.*` records. The runtime's
settings, its hooks and its prompts, and the `dev.qory.runtime.*` records, which the
runtime reports from inside, are not that boundary: the image can change or forge them.
So Forager checks no program that the runtime's settings start, and no configuration
file in the checkout.

A run configuration may name the image too, by reference only, beside its
`security_policy`. The run configuration, the server's policy and the node's policy must
name the same image wherever two of them name one; otherwise the run is refused,
`image_unknown`. The image is fixed when the run starts: a run configuration that names
another is refused, and the one in force stays.

**`images.allow`** lists the prefixes of the references the machine runs. An entry is
the start of a reference pinned by digest, in lower case, up to a whole part of it: a
registry, a name or a path, which may end in `/`, or a name and its `@`. An entry
covers a reference that starts with it when the entry ends in `/` or `@`, or the
reference's next character is one of them: `registry.example/agents` covers
`registry.example/agents/app@sha256:…` and `registry.example/agents@sha256:…`, and
neither `registry.example/agents-other/app@sha256:…` nor
`registry.example:5000/agents/app@sha256:…`. Nothing is normalised: an entry covers the
references written under it alone. No list allows no reference.

**`images.prefixes`** (`OpenSpec.ImagePrefixes`) lists more prefixes, each with the
runtime and nested Docker an image under it starts with. An entry covers references as
an entry of `images.allow` does, and the longest entry of either list that covers a
reference decides. An entry with a runtime starts its images under that runtime, with
nested Docker when it sets `docker: true`; an entry with no runtime starts them as an
entry of `images.allow` does. An image under an entry with `docker: true` runs whatever
is pushed under the prefix as the enclosure's root, a user of the machine's that is not
root, so list only a registry path the machine's owner controls.

```json
{"prefix": "registry.example/org/", "runtime": "sysbox-runc", "docker": true}
```

**Refused before the run starts:** a name the machine does not define, a start image
that names none of its images, a selection or a start image without a wall, an image
defined twice, a daemon without a runtime; an empty entry of `images.allow` or
`images.prefixes`, `*`, an entry that is not the start of a reference, an entry of
`images.prefixes` with `docker: true` and no runtime, a prefix of `images.prefixes`
that is in `images.allow` or twice in `images.prefixes`, and either list on a machine
with no default image, whose runtime an image by reference starts under. A reference
that is not pinned by digest, one with a tag, without a digest or in upper case, is
`run_configuration_invalid`, in a node's policy file and in a run configuration
alike. A reference under none of the machine's prefixes is `image_not_allowed`, with the
reference as its name: "the image <ref> is under none of the machine's allowed prefixes
(images.allow)". The image a run starts in is fixed when it starts: a run configuration
that selects another is refused, and the policy in force stays. A run that builds its
image switches to the built image once, after its build join (§The gateway's link,
Switching the image). The built image runs as any image by reference does, and a
reload checks the run configuration against the image the run started in.

**The user of an image by reference.** In the run's image step, before the first
container of the image starts, the session checks the image's manifest at its registry
with the run's credentials (An image pulled through the gateway, below). The wall then
fetches the image with the engine's pull, also when the engine holds it by that digest,
and reads the image's user. The first container of the image then finds the image by
its digest and pulls nothing. No user, `root`, and a uid of 0 in any spelling,
with or without a group, are root, and so is a name the image's `/etc/passwd` maps to
uid 0. A user given by a name the image's `/etc/passwd` does not map, or in an image
with no `/etc/passwd`, cannot be checked and is refused the same way: such an image
gives its user as a uid. Root is
`image_user_root`, with the reference as its name: "the image <ref> runs as root; a
run's image runs as the wall's user". The image's user decides nothing else: the agent
runs as the wall's numeric uid:gid, which gets a line in a copy of the image's
`/etc/passwd` and `/etc/group` when the image has none (§The wall). A fetch that fails
starts no container of the image, and the run's close removes the run's containers and
networks; an image the engine pulled stays in its store. An image its registry does not
have, with no manifest of the digest or no repository of the name, is `image_missing`,
with the reference as its name: "the image <ref> is not in its registry". When the
engine pulls from the image's registry alone, a denied pull, an unreachable registry and
a pull that times out are failures with no code. On the containerd image store of Docker
Engine 29 (containerd 2.x), a 404 from a mirror is `image_missing` when the upstream
cannot be reached or its authorization fails; a 403 or another error status from the
upstream is a failure with no code. The classic image store, and containerd 1.7 in
Docker 26 and 27, return the upstream's error. Docker Hub returns `401` for a repository
that does not exist, so that case stays a failure with no code.

**The workspace at `/workspace`.** A run whose policy names its image by reference sees
the bind that holds its workspace, the outermost, at `/workspace`, and the working
directory under it where it lies in that bind. Another bind whose path inside is
`/workspace`, holds it or lies under it is refused before the wall is asked. Forager
names the workspace at `/workspace`, by whole path components, in what it puts inside:
the working directory, the runtime's command, arguments and variables, the setup
commands' words, `QORY_HARNESS_HOME`, the harness's fixed and default values, and the settings the
runtime copies; `dir` of `dev.qory.session.started` is the working directory inside. A
value of the server's, of `--env` or of the machine passes as it is. The working folder
must be a full repository: a git worktree's `.git` file names the main checkout by its
path on the machine, which is not inside. An image that brings a tree for the run keeps
it at `/qory/seed`, and `qory` copies it into the workspace; Forager copies none of it.
`/qory/hooks` works as in every walled run, and what reaches it is what the runtime
reports from inside, which such an image can change or forge (§Images). Every other run
sees its workspace at the same path as on the machine.

**The record.** `dev.qory.session.started` contains `image`, the reference without its
user information (§The gateway's link, the run request's `images`), and when the
image is one the machine defines `image_name`; `container_runtime` when the image
starts under one, and `docker: true` when the session has nested Docker. For an image
by reference, the run's image step spans the check of the image's manifest, its fetch
and the check of its user; its `duration_ms` includes how long the wall took to fetch
the image (§The events, Steps).
`dev.qory.run.policy_applied` contains `image` when the policy or the run configuration
selects or names one.

**An image pulled through the gateway.** `(*session.Run).FetchImage` fetches the image
by reference as a host step of kind `image`, named after the reference without its user
information, before the first
join or between joins. The step first checks the image at its registry: the session
sends `HEAD /v2/<repository>/manifests/<digest>` through the run's proxy, with or
without an engine proxy, so the gateway sets the run's credentials on it. The host is
the reference's registry host, `registry-1.docker.io` for `docker.io`, over https, or
over http for a host on loopback. On a 401 with a Bearer challenge, the session sends
a GET to the challenge's realm through the same proxy, with its `service` and the scope
`repository:<repository>:pull` and no `Authorization`, and repeats the HEAD with the
realm's token. A realm whose host is not an ASCII host name or an IP address in
canonical form fails the step before the GET. A realm at a host or port other than the registry's is asked only
when no credential or tool of the run applies to that host, or when every credential
that applies has `paths` and one of them matches the realm's path; any other realm
fails the step before the GET. The session reads the run's credentials for this right
before the GET, after any reload. Only a 200 passes, with a `Docker-Content-Digest` equal to the digest
when the registry sends one. Every other result fails the step. The step's error starts
with what to fix, and a refusal has the reference as its name and in its detail, with
the status or the cause:

- `image_missing`: the registry returns 404 for the manifest.
- `image_access_denied`: the registry returns 401 to the HEAD with the realm's token; the
  registry returns 401 with no Bearer challenge; the HEAD gets 403; or the realm returns
  401 or 403. Docker Hub returns 401 for a repository that does not exist, so on Docker
  Hub this code also covers a missing repository. A HEAD response has no body, so a 403
  from the run's proxy, for a path rule or for plain http to a host with a credential,
  gives the same result as the registry's 403; the detail contains both, and the path
  rule to set.
- `image_rate_limited`: the registry or the realm returns 429. The run's proxy returns
  429 too at `gateway.run_limits` on a host it terminates, with the same result, so the
  detail contains both fixes: wait for the registry's limit, or raise
  `gateway.run_limits`. The detail contains the `Retry-After` in seconds when the
  response sets one.
- `image_registry_unreachable`: the run's proxy returns 502 to the CONNECT, because its
  connection to the registry or the realm failed, such as a host name that does not
  resolve or a port that refuses; or the session's TLS handshake or the certificate
  check fails; or the tunnel is reset after the proxy returned 200 to the CONNECT; or
  a try of the check takes longer than 30 seconds. The session reads each from the
  error's type, not from its text.

A host the run's proxy denies is a failure with no code whose error contains the host
to allow. A failure on the connection to the run's proxy itself is a failure with no
code too: a dial of the proxy that fails or does not open within the 30 seconds, and a
read or write that fails, such as a reset, before the proxy returned 200 to the
CONNECT. Any other status, such as a
500, and any other failure, such as a 502 from the registry or from the run's proxy on a
host it terminates, fail the step with no code.

The session makes the check again after a failure that may pass, for up to 120 seconds,
with waits of 1, 2, 4 and 8 seconds, then 8 seconds each; each try has 30 seconds. Such a
failure is a request with no answer (a host name that does not resolve, or a connection
that is refused, reset, closed or times out), a `429` and a `5xx`, from the registry,
the realm or the run's proxy. The session does not read `Retry-After` for these waits.
Every other failure ends the check at once, such as a certificate that does not verify
or a TLS alert from the registry or the realm. When the 120 seconds are over, the step
fails with the last try's error. When the gateway closes the run, the check ends at
once, and the step ends `cancelled`.

The token is held in memory alone. The engine may answer
a pull of an image it holds from its cache, as the classic image store does, so the
check, not the pull, is what checks the run's right to the image. The machine's
container engine then pulls the image, also when it holds it by that digest, and
fetches the layers it lacks. With `OpenSpec.EngineProxy`, the address and the password of the proxy
setting the engine reads when it starts, the pull goes through the run's proxy, under the
run's policy: for the step alone, a forwarder listens at that address, passes on only a
request with the password, and reaches the gateway's proxy as the host proxy does
(§The gateway's link, Host work). Each connection of the pull is a
`dev.qory.run.egress`, and the engine checks the manifest and each layer against the
pinned digest. For a run with a certificate authority, the Docker wall writes the run's
certificate as `qory-run-<id>.crt` in `<CertsDir>/<host>/`, `/etc/docker/certs.d` by
default, for the reference's registry host and for each host of `credential_hosts`, and
removes the files when the step ends, also when the pull fails or its context ends.
The agent's container, After's container, the setup container, and the container the
wall reads the image's files from, are created with `--pull=never`, so the engine pulls the image in the image
step alone. Docker Engine reads that directory at each pull. On its classic image store it reads
none for `docker.io`, so an image there comes only through a blind relay, with no
credential; on its containerd image store this is unverified. For a registry that
asks for a token, the session gets a fresh one through the run's proxy right before each
pull, from the realm of the registry's challenge with its `service` and the scope
`repository:<repository>:pull`, and the Docker wall hands it to the engine as the
registry's bearer token, so the engine asks no token realm. A pull whose output says
`unauthorized`, `not authorized` or `authentication required` gets a fresh token and
runs once more. The session repeats the request for the token as it repeats the check,
for up to 120 seconds each time. A pull that fails is refused with the image code the
check would give:
`image_access_denied` for a denied pull, `image_rate_limited` for a rate limit, and
`image_registry_unreachable` for a registry the engine does not reach, also when the
run's proxy answers 502. A host the run's proxy denies, such as a layer host the policy
does not allow, is a failure with no code. Without
`EngineProxy` the engine pulls over the machine's network. The password and the token
are in no event, no record and no error line. With `EngineProxy` the Docker wall starts no pull outside
the run's image step, also none of an image the machine defines: the session sets
`NeverPull` on the wall's request, and the Docker wall creates the relay and every
container of the run's image with `--pull=never`, so no pull the wall starts goes
through another run's forwarder. An
image the machine defines that the engine does not have fails the run with an error
that starts with "Pull the image on this machine before you set the engine proxy".

**What an image provides.** The wall builds no image and changes none. An image runs:

- under any user id the machine assigns it, with no home directory: `HOME` points at a
  writable place;
- with its authorities in a bundle where the wall looks for one, so the run's
  certificate goes after them (§The wall);
- with the runtime at the path the launch sets;
- with no setuid program or capability needed for its work;
- for nested Docker, with `dockerd`, and what it starts, `containerd`, `runc` and
  `iptables` among them, in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`,
  `/usr/bin`, `/sbin` or `/bin`: the daemon's `PATH` is these directories alone. The
  users and groups the wall passes to the image by name are in the image's `/etc/passwd`
  and `/etc/group`.

## The wall

A wall is what makes a connection around the proxy fail. It is optional: with none, the
runtime is a process of the machine and enforcement is cooperative (§Limits). With one,
the runtime runs in an **enclosure** and the session stays outside it with the
proxy, the policy and the access key secret; the record is written from outside, and the
enclosure can read only the session's directory in the run directory, read-only, and, for a
runtime whose descriptor has `resume`, the session's transcript directory there,
writable (§The events, A session's transcript). A wall is built by an adapter, one per
container interface; the contract's rules refer to no specific tool and define one list
for all of them.

**What every wall guarantees:**

- no route out of the enclosure except to the gateway;
- a resolver that resolves nothing outside the enclosure;
- no cloud metadata address, which is a network path to credentials;
- no file of the host beyond the mounts the run lists, and no environment beyond what
  the run passes;
- a user that is not root, no added capabilities, no privileged mode, no host
  namespaces;
- no credential the run's policy selects: a placeholder where a program requires one set
  and the certificate of the run's authority, never a secret and never the authority's
  key;
- never the container runtime's socket: a process that can request a container on the
  host's network from the daemon has left the wall. A mount that is a socket, or a
  directory containing a runtime's, is refused.

**The run API from inside.** A walled program reaches the run API through the proxy, at
`QORY_RUN_API`, and the gateway signs each request outside the enclosure, so no key
enters it (§The run API).

**Names unset inside.** Every walled launch starts through Forager's helper, the
caller's binary, at the front of everything the launch starts, the session's setup
commands and Claude Code's approval of its key included, and after the wall's programs:
`exec --unset NAME … -- program args…`, which removes the names from its environment and
starts the program, found in `PATH`, as its child, then measures the enclosure when it
exits (§The events, The measure of the enclosure). A program found only through `.`
or an empty entry of `PATH` is not run, and ends the run with 127. The names are those a
source does not set and win with (§Variables); a name Forager, the wall or the
preparation sets for the run is never one of them; a name the wall sets only for a run
with an authority, such as a CA bundle's, counts as set only when the run has one. So an
image's `ENV` cannot set a name that is unset, with one exception: with nested Docker,
`DOCKER_CONFIG` is never unset, and a non-empty value in the environment, the image's
included, takes the place of the wall's docker configuration (Nested Docker, below).
A session has nested Docker only with `SessionSpec.Docker`, in an image the machine
defines with `docker: true` or an image by reference under an `images.prefixes` entry
with `docker: true` (§Images). A
name outside a variable's grammar is refused, and a program it does not find or cannot
execute ends the run with 127 or 126, as a shell's would. A run with no names to unset
starts its launch through the helper too, with no `--unset`. `dev.qory.session.started`
reports the launch without the helper.

**The session's environment file.** Each join writes the runtime's whole environment
to one file before the runtime starts: one JSON object, each value a string, mode
`0600`. In Go its path is `Run.SessionEnvPath()`. Behind a wall it is
`/qory/session-env.json`, bound read-only: the image's `ENV`, then the launch's
environment with the proxy, socket and bundle variables, the later value of a name
winning, without the names the helper unsets, and with the `HOME`, `TERM` and, with
nested Docker, `DOCKER_CONFIG` the agent gets when neither sets one; without
`HOSTNAME`. A wall user other than Forager's user cannot read it. Without a
wall it is `session-env.json` in the run directory, the launch's environment, which
the agent can change; the close removes it.

**A value with a line break.** Behind `docker` a container's environment goes through
an `--env-file`, one line per variable. A value with a line break goes to a second
file instead, mode `0600`, in the same private directory, which the close removes. It
is bound read-only at `/qory/env-lines` in the agent's container, After's, the setup
container and the app container, and the helper's `nest` mode with `--env-lines`
sets its values before the command, or each setup command, starts. No value is on a
command line. The file holds each `NAME=value` with a NUL after it. Of a name set twice,
the last value wins. Such a value needs the wall's `NestArgs` and a wall user that can
read the file, Forager's user: with another uid the wall refuses the value before the
container starts. The step container refuses such a value, and every container refuses
a value with a NUL.

**Forager's files.** A walled run, one without a server included, refuses a mount,
or the workspace, that is, contains or lies inside one of Forager's files: no run,
`mount_contains_forager_files`, with the mount and Forager's file as its names, in
that order. The session checks before it contacts the server and before anything starts,
so no event records that refusal, and checks again just before the enclosure binds the
mounts. Both paths are
resolved through symbolic links, a part that does not exist yet through its nearest
parent that does and a link whose target does not exist yet through that target, and
compared by whole components; a path that cannot be resolved is no run. The filesystem
judges what exists: two directories are the same when they are one file, by device and
inode, so a path written in another case on a disk that ignores case is the directory
it names. A part that does not exist yet is compared by name, regardless of case.
Forager's files are:

- the paths the caller lists as Forager's files: for `qory`, the directory of
  `forager.yaml`, with the access key secret;
- the directory of every credential program and every tool program the machine defines,
  and of the file a link to one leads to, the directory and not only the file, so an
  interpreter, a module or a configuration beside a program is covered too;
- the file a credential is read from;
- the private directories of the tools' sockets, made in the system's temporary
  directory, every run's on the machine, whether or not the run has tools;
- the private directories in the system's temporary directory where every run on the
  machine makes its record socket, `qory-run-*`, and where the `docker` wall writes a
  run's environment files, `qory-wall-*`, the relay's with the proxy's secret among
  them;
- the private directories in the system's temporary directory where every gateway on the
  machine makes its link's socket, `qory-link-*` (§The gateway's link);
- the wall's files: for `docker`, the directory of the `docker` command and of the
  helper, the command's configuration directory, `DOCKER_CONFIG` or `~/.docker`,
  whose context and credential helpers start programs, and `CertsDir`,
  `/etc/docker/certs.d` by default, where a certificate an agent wrote would be one the
  engine trusts for a registry;
- the runs directory, where the session makes the run directories;
- the session's registry of walled runs (below);
- the runtime's installed folder, `SessionSpec.RuntimeInstall.Dir`, which the enclosure
  binds read-only at `/qory/runtime/<runtime>` and nowhere else (§The runtime, The
  installed program): a place that is, contains or lies inside it would bind it again,
  writable or at another path.

An agent that can change a program Forager starts outside the wall, or read a file a
credential is read from, has left the wall.

**No bind from a place a walled agent can change.** An engine looks up every name of a
bind's source path again when it binds it, links included, so a check of the path
before cannot hold if a name is looked up in a directory an agent can write. So no name
on the way to a walled run's bind source is looked up in a writable bind, the run's or
another walled run's still going, or in a directory inside one. A bind's root is looked
up in its parent, so two binds of one root are allowed:

- the enclosure binds the outermost of the places the run lists, the mounts and the
  workspace, each once, and the session's directory, `sessions/<n>/` in the run
  directory, read-only. For a session with `SessionSpec.RuntimeInstall` it binds the
  folder `SessionSpec.RuntimeInstall.Dir` leads to, read-only, at
  `/qory/runtime/<runtime>` (§The runtime, The installed program). For a runtime with
  `resume` it also binds the session's transcript directory, `transcripts/<n>/` in the
  run directory, writable, at `resume.prefix` below the home of the agent's user inside,
  or at an absolute `resume.prefix`. An absolute `resume.prefix` inside a writable
  mount's place inside is read in that mount, with no bind, and one inside a read-only
  mount's gets no transcript (§The events, A session's transcript). The session makes
  that directory and checks that it is, contains and lies inside no other bind; the wall
  fails the session when it overlaps a mount, or when its place inside overlaps another
  bind's or `/qory`. The workspace is writable, or read-only for a session with
  `SessionSpec.WorkspaceReadOnly`, and is the working directory inside, through the bind
  that holds it, or bound at the same path as on the machine when no mount holds it; a
  run whose policy names its image by reference sees the bind that holds it at
  `/workspace` (§Images), and a wall binds a mount at the path the session gives it
  inside, its target or else its path on the machine, and refuses a mount whose path
  inside is, contains or lies under `/qory`. The session passes the wall every bind,
  each path clean, and the working directory lies in one of them by its names, or the
  run fails; a wall binds nothing of the caller's the launch does not list;
- a place inside another one, or the same, by their paths on the machine, of the same
  mode is reached through the outer one, which alone is bound, when neither is a mount
  with a target. Of the other mode it is no run, `mount_mode_conflict`, with the inner
  place and the outer one as its names, in that order: a read-only part of a writable
  bind is one the agent replaces, and a writable part of a read-only one writes what the
  run shows read-only;
- a mount may set `Target`, its place inside: an absolute, clean path, apart from
  `/qory`, `/var/lib/docker`, `/proc`, `/sys`, `/dev`, `/etc/hosts`, `/etc/hostname`,
  `/etc/resolv.conf` and `/sbin/docker-init`, so neither `/etc`, `/sbin` nor `/`, with no
  comma, double quote or newline. Empty, the place inside is its path. A target that
  breaks this fails the join, with no code. A name from `/` down to a target that is a
  symbolic link in the image, such as `/lib64` in an image where it links to `lib`,
  fails the session, and fails the setup container, After's container or a step
  container that binds the mount: the engine follows it, so the bind could resolve over another mount or
  over `/qory`. A name inside another mount's place inside is not read from the image.
  For a read-only mount with a target, a directory of the image on the way to the
  outermost mount whose place inside contains the target, in which the agent can rename
  the next name, fails the session, such as `/x` owned by uid 1000 above a read-only
  `/x/y/conf`: the agent could rename `/x/y`, and the bind moves with it. The agent can
  in a directory it owns, whatever the mode, since the owner may change the mode, and
  in one its group or the others may write, unless the directory has the sticky bit and
  the agent does not own the next name. For a wall's user that is a uid with no group,
  the engine adds the groups the image's `/etc/group` gives it, so a directory any group
  may write counts. Under a wall's user that is a name, or a uid other than the
  session's, a directory that a user other than root owns, or that its group or the
  others may write, counts. A directory the wall makes for the transcript directory,
  such as `~/.claude`, is the agent's, mode `0700`. The parent of the outermost place is
  not checked: its entry for the place is a mount point, which no rename moves. An image
  whose `/` the agent's user can write is not checked. A mount with a target is always bound, never reached
  through another bind, and its path on the machine is, contains and lies inside no
  other place's: `mount_mode_conflict` for the other mode, otherwise
  `mount_target_conflict`. So the agent cannot change a read-only file through a
  writable directory of the machine. A walled Codex run's system settings folder is
  such a mount, read-only at `/etc/codex` and holding `hooks.json` alone, which Codex
  0.170.0 reads as managed hooks because of that path; the folder has the owner and mode
  it has on the machine. Over its `hooks.json` the wall binds the session's copy, which
  has the file's hooks and then the session's (§The descriptor, `settings-file`), and
  Codex reads that copy. The agent cannot change, rename or replace the file, add a file
  beside it, or rename `/etc/codex` (docs/wall.md, Codex's hooks file).
  Inside, places are nested by their places inside, when one of them has a target: a
  read-only place may lie one name inside a writable one, such as a read-only
  `/var/lib/agent-home/hooks.json` in a writable `/var/lib/agent-home`, or deeper when
  each directory between them is a read-only place; otherwise it is
  `mount_mode_conflict`, since the agent can rename a directory of the writable place
  and the bind moves with it. A writable place inside a read-only one is
  `mount_mode_conflict`. Under nested Docker the filter on the inner daemon's socket
  refuses a container the agent starts that could change a read-only place: a
  privileged one, one in the enclosure's PID namespace, and a bind outside the working
  folder, not recursive, or read-write over a read-only path (Nested Docker, below). A
  symbolic link on the machine among the names from a place's path down to a place
  inside it, of either mode, such as a link at
  `/srv/runs/r1/codex-home/hooks.json` that an agent of an earlier session made, is
  `mount_target_conflict`, at the join and again before the wall step: the engine
  follows it. The names below a nearer place are checked from that place's path. Two places at one place inside,
  and a target that is, contains or lies inside the workspace inside, or the session's
  directory, are `mount_target_conflict`, with the inner place and the outer one as its
  names, in that order, the session's directory last. For a run whose policy sets its
  image by reference, the workspace inside is `/workspace`. The session lists the binds
  in the order of their places inside, fewer names first, so a bind comes after the
  one whose place inside contains it;
- a session with `SessionSpec.WorkspaceReadOnly` binds the workspace read-only for its
  container alone, so a write into the workspace inside fails with `Read-only file
  system`. Under nested Docker the filter on the inner daemon's socket refuses a
  container the agent starts with the workspace bound read-write, or privileged, so a
  write from a container fails as well (Nested Docker, below). In a run that does not
  call `(*session.Run).RemoveSetup`, the setup container still binds the working
  folder writable (Setup, below) until the run closes, so a service a setup command
  starts there, such as one at `qory-setup:5432`, can still write the workspace, for
  example when the agent asks it to. After `RemoveSetup` the name `qory-setup` no
  longer resolves and no service of the setup container remains. The host steps still
  write the workspace, so it keeps every check of a
  writable place, the links and the way to Forager's files among them; the registry
  lists the workspace as writable when no mount holds it; and a settings file that lies
  in the workspace or in the setup container's folder is not read (§Sequence). A
  writable mount that holds the workspace, is the same place or lies inside it is
  `mount_mode_conflict`; a read-only mount that holds it is its one bind. Such a session needs a wall and no `SessionSpec.Setup`, which runs in
  the agent's container: `Run.Join` returns an error before the join request, and
  writes nothing, for either. In a run that had a build join (§The gateway's link, The
  build join), such a session whose workspace, or one of whose mounts of either mode,
  is, contains or lies inside the build join's workspace or one of its writable mounts,
  each as it resolves, is a refused join, `workspace_shared_with_build`, with its place
  and the build join's as its names:
  the build session could write there. A read-only mount of the build join is no such
  place;
- a place, of either mode, whose path goes through a link inside a writable place of
  the run's and that does not resolve into it is no run, `mount_through_link`: the
  agent that writes the link would choose what is bound. Its names are the place as
  passed, the link, absolute and clean, the last one inside the writable place on the
  way, and the writable place as passed. The same holds of a link inside a place the
  caller records as written by walled runs (`SessionSpec.Written`), whether or not a run that
  wrote it is still going: the names are the place, the link and the written place;
- the runs directory is one of Forager's files, so the run directory lies in no
  place the run lists, and a writable place that holds a directory a name on the way
  to one of Forager's files is looked up in is `mount_contains_forager_files`;
- the session keeps a registry of the walled runs still going on the machine, per user,
  with each run's binds: the places, the run directory and the wall's extra binds, for
  `docker` its helper, the hook socket's directory, the session's transcript directory,
  the runtime's installed folder and the private directory that contains the run's
  environment files and, with a CA, the bundle the enclosure binds. The wall's are
  listed when the run starts, those it makes later as their patterns, which never
  conflict with another session's. A run is no run, `mount_shared_with_run`, when one of
  its binds lies inside a writable bind of another run's or is reached through one, when
  one of its writable binds holds a bind of another run's or a directory a name on the
  way to one is looked up in, or when one of its binds is, holds or lies inside another
  run's run directory, whatever the modes: a run directory is its run's alone. Two binds
  of the same root never conflict otherwise, and neither do two read-only ones. Its
  names are the path of this run's, the other run's id and the other run's path. A place
  that lies inside a writable directory among another run's extra binds is refused too.
  A run whose helper, another directory of Forager's its wall binds, or the runtime's
  installed folder lies inside a writable bind of another run's, or is reached through
  one, does not start. The session
  checks and lists the run in one step, before it contacts the server, and the run
  leaves the registry when it ends, however it ends, unless its wall could not be
  removed. A run is still going while its session holds its entry, or, once its session
  is gone, while the container engine its entry records, pinned by its selection and by
  its id when it gave one, holds a container labelled `dev.qory.run=<id>`, in any state.
  The selection is pinned by the variables the command reads: for the command named
  podman, `CONTAINER_HOST` or `CONTAINER_CONNECTION` set and recorded; for any other
  command, `DOCKER_HOST` or `DOCKER_CONTEXT` set and recorded, or the context the
  command shows. A variable of the other kind never pins. A command other than podman is
  asked by its id, through its pinned selection; podman is asked by its pinned selection
  when it gave no id. A run that cannot ask that engine, reaches another, or finds an
  entry whose engine is a command other than podman with no id, or podman with neither a
  pinned selection nor an id, is no run, `engine_unreachable`, whose names are the
  earlier run's id and then the absolute path of its entry in the registry.

Each of these refusals lists its names in the order given with it. A place of this run's,
a mount or the workspace, is named by its path as the caller passed it, and its run
directory by the runs directory the caller passed; a bind of another run's is named as
that run passed it, a file of Forager's, a link and a registry entry by their paths, and an
earlier or another run by its id. The first name of each `mount_` refusal is one of this
run's places, or for `mount_shared_with_run` also its run directory; the first name of
`engine_unreachable` is the earlier run's id. The session checks again just before the
enclosure binds, with the wall's extra binds, and a place that resolves otherwise, or
whose names are looked up in other directories, than at the start does not start. So no
name on the way to a bind source is looked up in a place a walled agent of this user's
can write. A process outside every wall, the user's or another user's, can still change
a path between the session's last check and the bind.

When the run has a separate authority (§Credentials), a wall sets the enclosure's trust
to one bundle, the image's authorities with the run's certificate after them, and points
the variables programs read a bundle's path from at it: `SSL_CERT_FILE`,
`GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and
`AWS_CA_BUNDLE` unless the caller sets others. The bundle is the image's and one more,
never the run's alone, because those variables replace a program's trust and do not add
to it; an image that keeps a bundle in no place the wall reads gets the run's alone and
reaches only the terminated hosts over TLS, which is the image's to mend. The
authority's key never crosses.

A run may set limits on what the agent uses, processors, memory, processes and the
size of `/dev/shm`; an adapter passes them to its engine and a run that sets none gets
the engine's defaults. They are no guarantee of the wall's: they keep one run from
starving a machine, not an agent inside.

The proxy is part of the list, because it dials from outside on behalf of what is
inside: behind a wall or behind a separate gateway it is **guarded**, and what is on Forager's machine or
a private network is not reached by default.

An IPv6 address contains an IPv4 address in its last 32 bits in `::/96` (other than
`::1` and `::`), `::ffff:0:0/96`, `::ffff:0:0:0/96` and `64:ff9b::/96`, and in bits 16
to 47 in `2002::/16` (6to4). An address in `64:ff9b:1::/48` (local-use NAT64) contains
one at each of the four positions RFC 6052 defines for an IPv4 address after a prefix
of 48, 56, 64 or 96 bits, with bits 64 to 71 skipped.

Two rules, in either mode, observe included:

- The link-local range, where a cloud keeps its metadata service, is refused whatever
  the allow list contains. So are the metadata addresses outside that range:
  `100.100.100.200` (Alibaba Cloud), `192.0.0.192` (Oracle Cloud Compute Classic),
  `fd00:ec2::254` (AWS, over IPv6), `fd20:ce::254` (Google Cloud, over IPv6),
  `168.63.129.16` (Azure WireServer), `fd00:ec2::23` (AWS EKS Pod Identity Agent, over
  IPv6), `fd00:a9fe:a9fe::1` (Akamai, over IPv6) and `fd00:42::42` (Scaleway, over
  IPv6), and an IPv6 address that contains one of the three IPv4 addresses.
- Forager's machine, loopback and every address it has, and the private network
  ranges `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `0/8`, `198.18/15`, `240/4`,
  `fc00::/7` and `fec0::/10` are refused
  unless an `egress.allow` entry of the node's policy lists the host itself and the
  run's policy allows the host. A `*.` suffix over it does not count, and neither does a name a
  harness declares under such a suffix, an entry of a server's `security_policy` or a
  session's narrowing: the machine's owner decides what is opened on the machine, a
  repository or a server cannot. A local MCP server or model endpoint is reached
  through the proxy like everything else, decided and recorded, when the node's policy
  lists it and the run's policy allows it, and the rule that lists it applies under
  observe as well. A session's narrowing of a policy that observes opens nothing, the
  node's policy's entries included. The session addresses such a server by the
  machine's host name or an alias of it, as the hosts file or a name server gives it,
  with no search domain added, not by `localhost`, which `NO_PROXY` keeps inside the
  enclosure.

An address is judged as itself, an IPv6 address without its zone, and one that does not
read is refused. An IPv6 address that contains an IPv4 address is also judged by that
IPv4 address, and refused where that address would be. An address in `64:ff9b:1::/48`
is refused where any of the four IPv4 addresses it contains would be.

A refusal the proxy can make without resolving, a literal address or `localhost`, is a
`denied` `dev.qory.run.egress` with the rule `wall:own-address` and a `403`; a name that
resolves to such an address is never dialled at it: a name's addresses are tried in
order, past any the guard refuses, and when none connects, the first one tried decides
the answer, the same refusal if the guard refused it and a `502` if it failed. Without
the guard the way around a wall is through the proxy.

**What crosses**, all three the session's, none containing a credential of the
gateway's: the proxy, as a network address; the pseudo-terminal or the pipes, through
the adapter's command; the hook socket, as a mounted file where a file can cross.

**The relay.** The agent reaches the proxy by a name, through a relay: a process of
Forager's on the enclosure's network and on an ordinary one, listening on a fixed port and
copying every byte to one address fixed when it starts, the proxy's. It reads nothing,
decides nothing and takes no instruction from the agent; the policy stays in the
gateway. It exists because the host is not always where a container expects it: with
the engine in a virtual machine the network's gateway is the virtual machine's, not the
host's. It forwards no packet between its two networks: IP forwarding is off in its
namespace, so what it passes on is the connections it copies and nothing routed
through it.

**The wall's user in the image's files.** Behind `docker`, every container of the run's
image that runs the agent's work, the agent's, the setup, step and After containers,
finds its user and group by name: tools such as `whoami`, `git`, `ssh` and Node's
`os.userInfo()` fail for a uid with no line in `/etc/passwd`. When the wall's user is
`uid:gid` in numbers and the image's `/etc/passwd` has no line with that uid, the wall
binds a copy of the file, read-only, with one line added:
`qory:x:<uid>:<gid>::<home>:/bin/sh`. The home is the `HOME` the container's process
gets, since the engine sets `HOME` from the line when nothing else sets it: `HOME` of
the launch's environment, else `HOME` of the image's, else `/`; with nested Docker,
root's home in the image is the agent's (§The events, A session's transcript). The same
goes for `/etc/group` and the gid: `qory:x:<gid>:`. The name is `qory-<uid>` or
`qory-<gid>` when a line of the file already has the name `qory`. Every line of the
image's file stays as it is, and an image without the file gets one with the line alone.
The wall's uid and gid alone fill the line; the image's files decide only whether a line
is added and its name. The wall adds no line for a wall's user given by name or as a uid
alone, for a file that is a symbolic link or lies in an `/etc` that is one, for a file
over 16 MiB, or where a mount of the launch shows something at the file's place.

**The run's authority in the image's trust stores.** Behind `docker`, a run with an
authority also gets the run's certificate in the image's trust stores, so a program
that reads its authorities from a fixed file, and from no variable, trusts the proxy.
`trust-stores.json` lists the stores in order, each an object with `encoding` and either
`path`, a file of the image, or `variable`, which the wall sets to `/qory/ca-bundle.pem`.
It holds the four files `/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem`, and
the six variables of `wall.DefaultCAEnv`. `CATrust` of `wall.Docker` adds a
deployment's entries after them; `qory` is to set it from `wall.ca_trust`. `Prepare`
refuses an entry of `CATrust` with:

- an encoding the wall does not write; `pem` is the only one;
- both a `path` and a `variable`, or neither;
- a path that is not absolute and clean, lies in `/qory`, or holds a comma, a quote or
  a line break;
- a variable whose name is not letters, digits and `_`.

Its error gives the fix first and counts the entries of `CATrust` from 1, such as
`wall docker: give trust store 2 of CATrust a path or a variable, not both`.

For each path, the wall follows the image's symbolic links to the file at their end,
writes a copy of that file with the run's certificate after it, mode `0644`, in the
run's private directory, and binds the copy read-only over the file. Two paths that lead
to one file get one bind. The agent's container, the build join's among them, After's,
the setup containers, the step container and the app container bind the copies; the app
container binds none at or inside `/workspace`. The wall reads the headers and the files
out of a container of the run's image that never starts. The wall leaves a store as the
image has it, with no error, when:

- the path leads to no regular file, or through more than 40 symbolic links;
- the file lies in `/qory`, `/run/qory`, `/proc`, `/sys` or `/dev`, or is
  `/etc/passwd`, `/etc/group`, `/etc/hosts`, `/etc/resolv.conf` or `/etc/hostname`;
- the file's place holds a comma, a quote or a line break;
- the file is over 16 MiB;
- the wall's user cannot read the file;
- the wall's user can write the file, or can rename a folder on the way to it;
- a mount of the container is at the file, above it or below it.

A program that reads the variables finds the run's certificate in
`/qory/ca-bundle.pem` either way. `/qory/ca-bundle.pem` is the image's bundle, then the
run's certificate, which is always its last PEM block. A container that an inner Docker
daemon starts gets no copy.

**Setup.** `(*session.Run).Setup` runs a walled run's setup commands in the setup
container, a separate container of the run's image on the enclosure's internal network,
where its name is `qory-setup`. It runs once per run, before the first join and outside
every host step, and only behind `docker`: behind another wall it returns an error. Its
steps follow the run's last step (§The events, Steps): the image step when the policy's
image is a reference no step fetched yet; the wall step, `start the setup container`;
and a `setup` step for each command, with the command's name, its standard output and
standard error as the step's lines, with no `session`, and its exit status as the
step's `exit_code`. The setup container runs as the agent's container of a session
without Docker does: its commands run as the wall's user, with no capability and none
to gain, under `--init`,
with no health check of the image's, and with the limit flags the agent's container
gets, for `SetupSpec.Limits`. It has no IPv6 address but loopback's, or, in a run whose
image has Docker, an address in the internal network's IPv6 subnet. It gets the working
folder, writable, at `/workspace` for an image by reference (§Images), with a
join's checks of its places, and the helper at `/qory/qory` and, with an authority, the
bundle at `/qory/ca-bundle.pem`, both read-only: no home, run directory, hook socket or
container runtime's socket. It reaches only the relay, at `qory-proxy:3128`. Its
environment is the relay's proxy variables, the bundle's variables, the run's
placeholders, then the caller's variables. Before any step, `Setup` refuses a caller's
variable for one of the run's placeholders with `placeholder_conflict`; a `QORY_` name
other than `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES`, or a reserved name, with
`variable_reserved`; and a name of `denied-variables.json`, such as `LD_PRELOAD`, with
`Remove <NAME> from the setup's variables: the gateway gives the agent its forge token.`
(or `model key`), then `Without a run key, define the token under gateway.credentials in
forager.yaml.` (or `the key`), for a name of its `forge_tokens` or `model_keys`. A
value that contains the password of one of the run's forwarders or of the engine proxy,
as it is, in a proxy URL or as the base64 of `qory:<password>`, is refused. The helper keeps the container
running (`Docker.HoldArgs`), and each command runs in it through `docker exec`, as the
wall's user, in the working folder, with no input. The container runs until
`RemoveSetup` removes it, or else until the run closes. While it runs, a service a setup
command starts is reachable from the agent's container by the name `qory-setup`, such
as `qory-setup:5432`; such a service writes its output to a file, so its command
returns. A command that exits otherwise than 0 ends its step
`failed` with its exit status, and `Setup` returns a `*session.SetupError`. Any other
failure in a step of the setup, such as a setup container that does not start or that
stopped, ends the step `failed` with `-1`, or `cancelled` when the caller's context
ended, after the failure's text as a `dev.qory.run.log` line on `stderr` with the
step's `step` and no `session`, and is the error `Setup` returns. After a step
of the setup that does not end `succeeded`, no later step of it starts and no session
joins the run. The setup container has no Docker daemon. While it runs, its services
use the relay of every session, so a request recorded during a session may be a service's;
the setup container and the agent's run code from the working folder as the wall's user.
`SetupSpec.Timeout`, when above zero, limits the whole `Setup` call: at the limit the
step that runs ends `cancelled` with `-1` and the reason `timeout`, the setup container
is removed with its wall step, and `Setup` returns a `*session.SetupTimeoutError`.

**Further setups.** `SetupSpec.Name` starts a further setup after a join, beside the
first setup if it runs: 1 to 32 of `a-z`, `0-9` and `-`, not starting with `qory-`,
once per run, also after its removal. It gets the network `qory-<RunID>-in-<name>`, the
relay `qory-<RunID>-relay-<name>`, reached there at `qory-proxy:3128`, and the container
`qory-<RunID>-setup-<name>`, reached there by the names `qory-setup` and `<name>`; no
other setup or join uses them. Its wall steps are `start the setup container
<name>` and `remove the setup container <name>`. A join with `SessionSpec.SetupName`
set to the name has the agent's container on that network alone, so it reaches that
setup and not the first. Its folder is, contains or lies inside no place that a join,
setup or step of the run bound writable; a join that names it works in that folder and
binds nothing else that overlaps such a place; no other join or setup binds it. No step
runs while one runs. One that fails stops only the joins that name it.
`(*session.Run).RemoveFurtherSetup(ctx, name)` removes its container, then its relay
and network; a relay or network that stays is reported and left to the close.

**Removing the setup container.** `(*session.Run).RemoveSetup` removes the setup
container and returns once it is gone: every process in it has ended, and the name
`qory-setup` no longer resolves, so a connection to `qory-setup:5432` fails, a later
join's too. Call it after `Setup`, when no session is running and no host step is open:
before the first join, between joins, or after a session ended and before a `push` step.
For `docker` it runs `docker rm --force --volumes`, which leaves the relay and the
networks. It writes one `wall` step after the run's last step, `remove the
setup container`, which ends `succeeded` with `-1`. What the setup commands wrote in the
working folder stays. The folder stays in the run's entry among the walled runs still
going, and a settings file in it stays unread (§Sequence), because a setup command may
have written the file. `Setup` does not run again. In an open run with no setup
container the call returns nil and writes no step, also after a join or during a host
step: a run with no wall, a setup that never ran, a setup container that did not start,
and a setup container that the call removed already. A session or another call of the
run that is running, or a closed run, is an error before the step, with nothing removed.
While the setup container runs, an open host step is such an error too, and so is an
agent's container that could not be removed and may still run. A removal that fails
ends the step `failed`, or `cancelled` when the caller's context ended, with `-1`, after
the failure's text as a `dev.qory.run.log` line on `stderr` with the step's `step` and no
`session`, and is the error. A `docker rm` that fails with `no such container` is no
failure; any other output, such as a missing engine socket's, leaves the container's
state unknown and fails the step. The setup container may then still run and change the
working folder: the caller closes the run and runs no `push` step, no session joins it,
also when a later call succeeds, and the close tries the removal again. After a setup
that failed the call still removes the container, and no session joins.

**Setup inside the wall.** With `wall.setup: inside`, a walled session may have setup
commands, `SessionSpec.Setup`: each a name, such as `install` or `start services`, and
a program and its arguments. The session runs them inside the enclosure before the
runtime, one after another, after the runtime's preparation (§The runtime), as the
runtime's user, in its working directory, with its environment, through the relay and
the proxy: a command reaches what the policy allows, with the run's placeholders where
the gateway sets the run's credentials. Forager reads nothing into what a command does.
The session writes `preparation.sh` into the session's directory and starts the runtime
through it with `/bin/sh`, so an image for such a run contains `/bin/sh`. For each
command the script starts the setup runner, `SessionSpec.SetupRunner`, with the
command's number from 1, `--` and the command's words, each word in single quotes, with
no input. The runner, `session.RunSetupCommand` in the caller's binary, runs the
command and sends records of the `setup` source to `QORY_RUN_SOCKET` (§The local
socket): that it started, each line of its output, and its exit status. The session
writes the command's `setup` step from them (§The events, Steps): it takes a record in
order alone, and reports one out of order, or one after the setup ended, and records
nothing of it; these reports count against the run socket's cap of 10 bad lines per
connection. The session writes each line of a step, masked as the step's line is,
to the user's terminal too, where the runtime's output goes: on pipes to standard
output or standard error as its stream is, and on a pseudo-terminal to standard
output, each line break as `\r\n`. A runner that cannot reach the socket exits `125` and runs nothing; the
socket does not cross into an engine in a virtual machine, such as a Mac's, so there a
session with setup commands inside ends with `125`. The script starts the runtime, as
the runtime prepared it, once every command exits 0. A command that exits otherwise is
the session's exit status, and neither a later command nor the runtime starts;
`dev.qory.session.exited` records it as it records a runtime's exit. A process a command
leaves running, such as a service it starts, keeps running; its output reaches the
step for one second after the command exits, and has no reader after that, so a
service started this way writes its output to a file. The run's time limit counts the setup. A
stop during a command, by any of the run's stop signals, asks it to leave with
`SIGTERM`, and the runtime never starts; a command that does not leave within the stop
grace is killed as a runtime is. `dev.qory.session.started` contains the commands'
names as `setup_commands`, with the script as `command` and `args`. A run without a
wall has no setup commands inside.

The setup's records come from inside the enclosure, as the runtime's hook records do:
code in the working folder can write records of the `setup` source to the socket, and
so forge a setup step's lines or its exit status, as it can forge the events of the
runtime's hooks. It cannot send records of the `output` source through the socket,
which refuses them. It can still write a line to the runtime's standard output, which
the session reads as output: a tool command runs as the same user as the runtime, so it
can open `/proc/<pid>/fd/1` of the runtime's process. Only the helper's `/proc` files
are out of its reach, because the helper makes itself not dumpable.

**After.** A walled session may have `SessionSpec.After`, a program and its arguments,
such as a commit of what the agent left in the workspace, with `AfterTimeout`, how long
it may run, above zero. It needs a wall whose enclosure removes the agent's container
and starts After's (`wall.AfterWrapper`); the Docker wall does. Once the runtime exits
for any reason but the run's close, the session removes the agent's container, which
ends every process in it, a `nohup` or a `setsid` job and, with nested Docker, the inner
daemon and every inner container. It then starts After's container with the helper's
exec in its `--after-only` mode, and no program of the agent's has run in it.

After's container is a new container of the run's image, under the run's container
runtime, with no capability and none to gain, with no nested Docker, daemon or store
volume, on the inside network. Under `sysbox-runc` it starts through the wall's helper,
which drops every capability and becomes the wall's user (§The wall, nested Docker);
under any other runtime it starts as the wall's user. It binds the mount that holds
the working directory, as the agent had it, a directory with After's socket at
`/qory/hooks`, the helper and the bundle, and none of the agent's other mounts, the
agent's hook socket or its transcript. Its environment is the image's, the proxy
variables with no password, the bundle's variables and `QORY_RUN_SOCKET`, and none of
the run's variables. Its proxy URL has no password, so it has no route to the caller
(§The route to the caller): a request without the password gets `403` from the
gateway's proxy, which denies the route's host, and one with the agent's password gets
`503`, since that session ended; the handler is called for neither. Forager does not
narrow the run's proxy for After: the proxy applies the credentials the run's
configuration holds, and its push guard as it is. A setup
container shares the workspace and the inside network with After's container, and could
change the workspace or `.git` between After's checks and its commit, so the session
removes it first, as `(*session.Run).RemoveSetup` does: the wall step "remove the setup
container" comes before the after step, and the run is then as one after `RemoveSetup`.
When that removal fails, After does not run: the wall step ends `failed`, the after step
ends `failed` with `-1` and a line, and `ContainerKept()` is true.

After runs in the working directory, as the runtime's user, with no input, in a new
process group, with the container's environment less `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_INDEX_FILE`, `GIT_EXEC_PATH`, `GIT_OBJECT_DIRECTORY`,
`GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_COMMON_DIR`, `GIT_NAMESPACE`, every name that
starts with `GIT_CONFIG`, `GIT_SSH` or `XDG_`, `GIT_ASKPASS`, `GIT_PROXY_COMMAND`,
`GIT_EXTERNAL_DIFF`, `GIT_SEQUENCE_EDITOR`, `BASH_ENV`, `ENV`, `LD_PRELOAD`,
`LD_LIBRARY_PATH`, `LD_AUDIT` and `QORY_RUN_SOCKET`. Its `HOME` is a new, empty
directory of mode `0500` under the system's temporary directory, removed once After
exits. It gets `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
`GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, `GIT_EDITOR=:`, and through
`GIT_CONFIG_COUNT`, which wins over every configuration file, `.git/config` included:
`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.attributesFile=/dev/null`,
`protocol.allow=never`, `protocol.https.allow=always`, `protocol.ext.allow=never`,
`submodule.recurse=false`, `core.useReplaceRefs=false`, `core.commitGraph=false`, an
empty `credential.helper`, `commit.gpgSign=false`, `tag.gpgSign=false`, and
`hook.<event>.enabled=false` for each hook event of githooks(5). So git reaches a remote
over HTTPS alone: a remote with a local path or a `file://` URL, whose `receivepack` or
`uploadpack` setting git would run, and one over ssh, whose `core.sshCommand` git would
run, fail the push. Git 2.55 and later run no hook of `.git/config`'s
`hook.<name>.command` with these settings; git 2.54 runs such a hook whatever they are,
so the caller's check of `.git/config` must fail on `hook.*` keys before it sets After. Other keys of
`.git/config` that name a program, such as a filter, also still apply: the caller checks
them first. The workspace is the one input After shares with the agent; a program a key
of `.git/config` or a `.gitattributes` names runs in After's container, as its user, with
no root, capability or key, and with the run's credentials as the proxy applies them.

After's container is new from the run's image, so the mount that holds the working
directory is the one place in it that the agent could have changed. After's `PATH` keeps
the image's absolute directories that exist and lie outside that mount, by their names
and with every link followed; `/usr/bin:/bin` is the `PATH` when none is left. So After
finds the same tools as the agent, and a write into the mount, also while After runs,
cannot change which program After's command finds. The program After runs, found in that
`PATH` or given as a path, with every link followed, does not run when it is in the
mount: the step ends `failed` with `126` and the reason as its line. This does not
change which programs git starts from `.git/config`, described above. At `AfterTimeout`
the group gets `SIGTERM`, and `SIGKILL` 5 seconds later. When the helper's exec ends,
the container ends, and with it every process After left.

The helper reports After on `QORY_RUN_SOCKET` in After's container as records of the
`after` source (§The local socket), and the session writes them as the session's `after`
step (§The events, Steps): `succeeded` on 0, and on `SessionSpec.AfterResultExit` when
it is set, with that status as `exit_code`; `failed` otherwise; `cancelled` with
`reason` `timeout` at `AfterTimeout`; and `failed` with `out_of_memory` when `oom_kill`
in the cgroup's `memory.events` rose while After ran. The session writes the step's
start itself, before it removes the agent's container, so a failure to remove it or to
start After's container is in the step: `failed` with `-1` and the reason as its line.
After's socket is in a new directory of the session's, made after the agent's container
was removed, so no process of the agent knew its path. The helper makes itself not
dumpable, closes the descriptors it inherited, and opens one connection to the socket
before After starts; the descriptor is close-on-exec, and no other process of the
container can take it through `/proc`. The session reads the first connection it
accepts and no other, and closes a later one unread, so a process After starts, git's
filter or hook say, cannot add a record to the step. When the helper cannot connect, it
exits `125` with the reason on standard error, After does not run, and the step ends
`failed` with `-1`, that output as its line. When After's container ends with no `exited`
record, the step ends `failed` with `-1`.

The step lies between the runtime and `dev.qory.session.exited`, which keeps the
runtime's `state` and `exit_code`. The session decides whether the runtime timed out
when it exits, as it does without After, and then starts the step; a pause, a runtime
stopped at the time limit and a runtime stopped by the caller's context all get After.
The session allows the step `AfterTimeout`, 5 seconds from `SIGTERM` to `SIGKILL`, 1
second for After's last output and 1 minute for the removal and the start. At the end of
that window it removes After's container, and the step ends `cancelled` with `-1` and
reason `timeout`. When the caller's context ends before or while After runs, After
runs on, and the step, the agent's removal and After's start included, gets no more than
the stop grace from that moment; the step then ends `cancelled` with `-1` and no reason.
A run closed from outside before After starts gets none, and cuts After at once when it
closes while After runs; `(*session.Result).After` is nil for a session with no After and
for a run closed before After starts, and `cancelled` with `-1` for one closed while After
runs. Every other exit gets After, `125` included. `Join` returns an error and no result,
and runs no After, when the wall's `Wrap` fails (with the Docker wall, a missing image
fails there), when the launch does not start, and when the wait for the launch returns an
error that is no exit status: the runtime exited 0 and a
write of its output failed (`SessionSpec.Stdout`, `Stderr` or the run's log), or `Wait`
failed; the runtime may have changed the workspace then. When the launch failed before any container existed, such as a docker run
that exited `125` with no container, After still starts on the unchanged workspace; if
its container cannot start for the same cause, the after step ends `failed` with `-1`.
The launch's error line, the engine's output in the session's stderr lines, comes
before the after step's failure line in the run's record and on the terminal. A
removal of the agent's container that the context's end or the run's close cuts is
tried again as the session ends, and counts as failed only if that removal fails. A run without a wall has no
After.

`(*session.Run).RunAfter` runs a command as After, outside every session: in the same
kind of container, with the same environment, credentials, time limit and exits. Before
the container starts, it closes the run's host, stack and push proxies, ends the
unprivileged mark (§The gateway's link, The unprivileged mark) and removes the setup
container. It returns an error, and writes no step, during a host step, while an
unprivileged setup container, a further setup or the app container is up, and for a run
that is closed or that the gateway ended. The end of the caller's context, the close and
the run's end at the gateway remove the container as soon as the engine has made it, with
no stop grace: the step ends `cancelled` with `-1`, or as the command ended if that came
first.

**Nested Docker.** *Experimental.* Under the nested runtime the enclosure has a root,
and whether that root reaches the mounts the run lists as the machine's root is
unverified, so the option is experimental: it may change, and a run that uses it mounts
nothing the machine's root must protect.

An image the machine defines with a daemon, or an image by reference under an
`images.prefixes` entry with `docker: true` (§Images), has a Docker daemon, never the
machine's, for each session that asks for one with `SessionSpec.Docker`. The daemon is
the session's: it starts in that session's agent's container and ends with it, and the
next session gets a new one only when it asks too. A session that does not ask gets
none: its agent's container, under the image's runtime, starts no daemon and has no
daemon socket, and the agent has no capability. `sysbox-runc` gives a container the full
bounding set whatever `--cap-drop ALL` asks. So under it, with or without Docker, the
agent's container of a session without Docker, After's container, the setup container
and each setup command's `docker exec` start as the enclosure's root, with `--cap-drop
ALL` and `no-new-privileges`. The wall's helper drops every capability, the bounding
set included, becomes the wall's user, clears the inheritable and ambient sets, and
starts the command, with no daemon. Under any other runtime they start as the wall's
user. A join that asks for
one in a run whose image has no Docker is refused before its join request,
`image_without_docker` with the image as its name, and writes nothing; so is `StartApp`
in such a run (§The wall, The app container). The daemon needs
a runtime that runs a daemon in a container without privileges: `sysbox-runc`, whose
container has a separate root, in a user namespace, mapped to a user of the machine's
that is not root, or `runc` in a pod with a user namespace (The runtimes, below). The
helper refuses to start the daemon where the enclosure's root is
the machine's, which it reads from `/proc/self/uid_map`, so a runtime without a user
namespace is no run. The agent's container of a session with Docker starts as that root,
with no privileged mode and `no-new-privileges`, and with the
capabilities the runtime grants it inside its user namespace, which the daemon
needs; the wall's helper, not the image, starts it: `dockerd` on a Unix socket alone,
`/run/qory/dockerd/docker.sock`, which only the enclosure's root reaches, never a port
of the enclosure's network, with its configuration in `/run/qory/dockerd/daemon.json`,
and the daemon's output in a separate file. The daemon does not read the image's
`/etc/docker/daemon.json`. The agent reaches the daemon only through the helper's
filter on `/var/run/docker.sock`, in the agent's group with mode 0660 (The filter,
below). The daemon and what it starts run with the system directories §Images lists as
their `PATH` and, of the run's environment, only the proxy, with no user name or
password, and the run's bundle; the rest of the run's environment, such as
a `PATH` into the workspace or `LD_PRELOAD`, reaches the agent alone. Once the daemon
answers, the helper drops every capability, the bounding set included, becomes the
agent's user, and clears the inheritable and ambient sets. The daemon's store is a
volume of the run's, removed with the enclosure, with no size limit of the run's: the
run's limits do not bound it. A daemon that exits during the run is not started again,
and its output is root's inside the enclosure, not the agent's to read. Three guarantees
read differently under it, and every other stands as written:

- *no added capabilities*: the agent has none, and none to gain. The enclosure's root has
  capabilities inside its user namespace, every one under `sysbox-runc`, and nothing of
  the machine's. Under `runc` that namespace may be the pod's (The runtimes, below);
- *not root*: the agent runs as a user that is not root. The enclosure has a root, a
  user of the machine's that is not root. A container the agent starts runs as that
  root or as a user of its image, inside the enclosure and nowhere else, with only what
  the filter allows;
- *no file of the host beyond the mounts the run lists*: beyond those, and the runtime's
  files. Sysbox adds the machine's kernel modules, read-only, and its scratch
  directories, and shows emulated parts of `/proc` and `/sys`; `/proc/partitions` lists
  the machine's disks, none of which opens.

The containers the agent starts are inside the enclosure's network namespace, so they
reach the relay and nothing else, and what they reach is decided and recorded as the
agent's traffic. The daemon pulls through the proxy, so a registry is a host the policy
allows. Those
containers do not resolve the relay's name: the agent's docker configuration,
`DOCKER_CONFIG` at `/run/qory/docker` unless the enclosure's environment has a non-empty
`DOCKER_CONFIG`, the image's included, sets the proxy for them by its address, with no
user name or password. The docker command passes that proxy to every container it
starts and, as `HTTP_PROXY` and `HTTPS_PROXY` build arguments, to every build, so a
`RUN` step that writes its environment into a layer writes no proxy password. Through
that proxy a container the agent starts reaches the hosts the policy allows; its
requests to the route to the caller go to the gateway's proxy (§The route to the
caller), and its requests to the run API get the forwarder's `403`
`run_api_no_session` (§The run API, The session). The agent's environment keeps
the session's proxy password: an agent that copies it into an image on purpose can, and
the password works only while that session runs and from its agent container's address.
The directory and its `config.json` belong to the agent's user, mode 0700 and 0600,
inside `/run/qory`, which belongs to root with mode 0755: the agent's user passes
through it and cannot write in it. The helper sets these owners and modes whatever the
umask, and on a `/run/qory` already in the image, and refuses a link in either place.
The containers the agent starts get the run's bundle only when the agent mounts it into
them, and they inherit `no-new-privileges`, so a setuid program in them gains nothing.
Docker in Docker with `--privileged`, and the machine's socket, stay refused.

*The runtimes.* `wall/nest-runtimes.json` has an entry for each runtime the wall knows:

| Field | Meaning |
|---|---|
| `user_namespace` | `separate`: each container has a separate user namespace, and the helper refuses to start in the one of Forager's process. `shared`: the container's user namespace may be the pod's, the one of Forager's process |
| `ignores_cap_drop` | `true` for a runtime that gives a container every capability whatever `--cap-drop` asks |
| `cap_add`, `security_opt` | the `--cap-add` and `--security-opt` values of the agent's container of a session with Docker and, under a `shared` runtime, of the app container, always with the filter. No other container gets them |

`sysbox-runc` is `separate` and ignores `--cap-drop`. `runc` is `shared` and adds
`NET_ADMIN`, `SYS_ADMIN` and `SYS_PTRACE`, `seccomp=unconfined`,
`systempaths=unconfined` and `writable-cgroups=true`. A runtime with no entry gets no
option, and only the helper's check of the machine's root.

Forager compares the namespaces by their ids, `/proc/self/ns/user`: it passes the id of
its process to the helper as `--outer-userns`, under a `separate` runtime. On Linux it
refuses the run when it cannot read the id, before any container starts and with no code.
On another system, such as macOS, it passes none. Under a `shared` runtime
Forager refuses a run whose image has Docker, before any container starts, when
`/proc/self/uid_map` maps root to the machine's root, as on a server with no pod, or
cannot be read. The refusal has no code.

Root in the agent's container and in the app container is not separated from the pod
under `runc`: it may reach the other processes of the pod, the gateway with the run's key
among them. Whoever writes the image is root in these containers and can take the run's
key. The agent and the app are not root there: they would need a fault in the filter, the
daemon or `runc` first.

*The filter.* The helper starts it before the agent, as the enclosure's root, and it
passes the agent's requests on to the daemon. It passes the Engine API's `_ping`,
`version`, `info`, `events`, `system/df`, `auth`, `containers`, `exec`, `images`,
`build`, `session`, `grpc`, `networks`, `volumes`, `distribution` and `commit`, with
or without a version prefix such as `/v1.47`, and the streams of attach, exec, build
sessions and gRPC. It refuses any other path, such as plugins or swarm, and these
requests, each with `403` and a one-line `message` that the docker command prints, such
as `qory: --privileged is not allowed in this session`:

- a privileged container or exec;
- the host's PID, network, IPC, UTS, user or cgroup namespace, which are the
  enclosure's;
- added capabilities, devices, GPUs, device cgroup rules, a runtime other than `runc`,
  and `MaskedPaths` or `ReadonlyPaths`, which `--security-opt systempaths=unconfined`
  sets;
- every security option except `no-new-privileges`, written exactly as
  `no-new-privileges`, `no-new-privileges=true` or `no-new-privileges:true`;
- a bind whose source lies outside the working folder, `Launch.Dir`; a bind with
  `bind-recursive=disabled`; a read-write bind of a path that is read-only or holds a
  read-only path; a mount type other than bind, volume and tmpfs; a volume driver other
  than `local`, and any volume option;
- a network driver other than `bridge`, such as `macvlan` or `ipvlan`, which would put
  a container on the enclosure's link;
- a build with `--network=host`, or with its settings in a form body. BuildKit grants no
  build the host's network either;
- a body on `POST /containers/{id}/start`, which a daemon older than Engine 25 reads as
  the container's HostConfig;
- a body of a create of a container, exec, volume or network that has an object key
  that is not ASCII, or a key twice in one object, exactly or in another case, at any
  depth, `Labels`, `Volumes` and `Tmpfs` included. The daemon matches keys whatever
  their case, `ſ` as `s` included, and reads a second key for one field as well, so such
  a key could carry a value the filter did not check. The filter passes on the body as
  it read and checked it, encoded again.

The filter checks HostConfig's fields at the top level of a create's body too, where a
daemon older than Engine 25 reads them.

For each bind it allows, the filter opens the source in the working folder without
following a symbolic link, binds what it opened under `/run/qory/dockerd/binds`, and
gives the daemon that path, so a link put in the source's place after the check changes
nothing. For a bind in `Binds` form, `-v`, the filter creates a missing source and the
folders above it in the working folder, as Docker does, owned by the agent's user and
group, without following a link; a `--mount` bind of a missing source is refused, as
Docker refuses it. A bind is removed when its container is removed, or when the daemon
refuses the create.

When a container the agent started ends, and again when it is removed, such as after
`docker cp` into it, the filter gives the agent's user and group every entry in its
binds that another user or group owns, such as files written as root or as a user of the
container's image: it changes the owner of a link and never of what the link points to,
and enters no other mount. It leaves out what a container that still runs binds or takes
with `--volumes-from`, which is handed back when the last container that uses it ends,
so a database that another container runs keeps its files. The answer to the agent's
wait for the container, which `docker run` sends, comes after this hand-back, so the
agent can change and delete those entries once `docker run` returns. When the launch
ends, the filter stops the containers that still run, each with 3 seconds before the
daemon kills it, and hands back their binds before the agent's container exits: `nest`
stays the launch's parent, as the enclosure's root, passes on the signals docker-init
passes on, and exits with the launch's status after the hand-back. The launch and this
hand-back share the session's stop time; what the wall removes after it, with
`docker rm --force`, is not handed back. gVisor breaks the list: its daemon inside
starts only with every capability added.

**The app container.** *Experimental*, as nested Docker is. `(*session.Run).StartApp`
starts the app a pass checks in a container of the run's image, which must have Docker
(`image_without_docker` otherwise), between sessions, outside every host step, and with no
setup container running. The container runs under the image's runtime as the enclosure's
root, with `no-new-privileges`, an init and a Docker daemon of its own, as the agent's
container of a session with `SessionSpec.Docker` does. Under a runtime with
`user_namespace` `shared` (Nested Docker, The runtimes), the app reaches the daemon only
through the agent's filter (Nested Docker, The filter), with the same refusals and
`/workspace` as the working folder: the filter serves `/var/run/docker.sock` before the
daemon first starts, and the daemon listens on `/run/qory/dockerd/docker.sock` before and
after step 3. The pulls go through the filter. Under any other runtime there is no
filter: the app reaches the daemon's socket, in the wall's user's group with mode 0660,
directly. It is on the inside network alone, by the name `qory-app`, with the helper, the bundle and the copies
of `/etc/passwd`, `/etc/group` and the trust stores, and no other place of the machine. Its environment is
the relay's proxy variables with no password, the bundle's variables, the run's
placeholders and `AppSpec.Env`: values from `Run.SetupEnv`, not credentials, refused as
`SetupSpec.Env` is. A start runs in this order:

1. The window of unprivileged containers ends (§The gateway's link, The unprivileged mark).
2. The container starts. The helper starts its daemon and pulls each image of
   `AppSpec.Pull` whose registry host is a host of the run's credentials
   (`credential_hosts`, matched as the gateway's proxy matches them), through the run's
   proxy. The gateway's proxy sets the run's credential for that registry on these
   requests, as for a session. No file of the app is in the container yet. To have an
   image pulled here with a registry credential, list the registry's host in that
   credential: `registry-1.docker.io` for Docker Hub, not `docker.io`. An image on any
   other host is pulled in step 5.
3. If it pulled any, the helper stops the daemon and its `containerd` and starts the
   daemon again, so no process keeps a token of the pulls.
4. The mark goes on, and the relay starts again with a new hop token, so no connection of
   the pulls stays.
5. A `docker exec` of the helper, as the enclosure's root, pulls the other images of
   `AppSpec.Pull` through the daemon, on any host the run's policy allows. These requests
   have the mark: they get no credential, but one with `steps: read` on a `GET` or
   `HEAD`. A registry the run has no credential for cannot send the daemon's token
   request to a host the run has one for and get a token of the run's.
6. The files of `AppSpec.CopyDir` are copied into `/workspace` as a tar, through a
   `docker exec` of the helper as the enclosure's root, which keeps a link as a link and
   writes nothing outside `/workspace`. They are never bound: the app changes only its
   copy, which goes with the container.
7. The helper gives `/workspace` to the wall's user, without following a link, and
   starts `AppSpec.Command` as that user there.
8. A `docker exec` of the helper, as the wall's user, connects to `AppSpec.Port` on the
   container's address on the inside network until the port opens.

An app that listens on loopback alone does not start: its start ends at the time limit.
When the command exits before the port opens, or the time runs out after the pulls, and
the filter refused a request of the app, the error of `StartApp` has a second sentence,
which says what the last refused request asked for, such as `The app asked for
--privileged, and apps can't have that on this machine.`, and the `app` step has that
sentence as a line on standard error. The first sentence says how the start ended, which
may have another cause. The error is one line. A build on the host's network is refused by
BuildKit or `docker buildx bake`, not by the filter: when the command exited and the last
4 KiB of its output have that refusal, the sentence is `The app asked for the machine's
network, and apps can't have that on this machine.` An app that starts after a refusal
has no such line. In an app container with the filter, `/workspace` is a volume of the
container's, which goes with it.
An image the app pulls later goes through the proxy with no credential. The start is one
`app` step, whose lines are the container's output until the port opens; nothing after
it is read. From `StartApp` until `RemoveApp`, no session joins (`Call RemoveApp before the
join`), no setup without `Unprivileged` starts, and the image is not switched. A step
container reaches the app at `qory-app:<port>`, with `qory-app` in its `NO_PROXY` and
`no_proxy`, since the gateway's proxy does not reach the inside network.
Under every runtime the container is kept after it ends, until `RemoveApp`, the end of a
failed start or the close. `(*session.Run).AppEnded`, between steps, reads whether the app
ended, and its exit status, signal and memory kill; it writes no event.
`(*session.Run).RemoveApp` removes it with a `wall` step, `remove the app container`; a
removal that fails keeps the joins out until one succeeds, and the close removes it.

**One conformance suite**, the `e2e` package, checks the list from inside the
enclosure with a real session behind the adapter, and an adapter ships when the suite
passes for it. The suite needs Linux and the tool, so it runs in Forager's CI on a
Linux machine; the ordinary tests compare the commands an adapter generates with golden
files and need neither.

**What ships:** `docker`, through the `docker` command and no library, serving whatever
engine that command reaches. It is supported where the suite passes. An engine in a
virtual machine on a Mac is where a wall is developed, not a target: the suite passes
there without the hook check (§Limits). The agent's image is the caller's; the wall
builds none. Nested Docker is experimental, under `sysbox-runc`, or `runc` in a pod, on Docker Engine 28 or
later through the `docker` command, where the suite passes with it: Forager's CI
installs Sysbox on a Linux machine and runs the suite in an enclosure with a daemon. The
suite checks the list as the agent's user; what
the enclosure's root reaches of the mounts the run lists is the open question that keeps
the option experimental.

## Files of secrets and variables

| File | Defines |
|---|---|
| `enrolment.schema.json` | the enrolment request's body and its answer |
| `events/run.refused.schema.json` | the data of `dev.qory.run.refused`, a run a gateway refused or closed before it started, with its refusal code |
| `key-shapes.json` | the default key shapes, `{"shapes": [...]}`: each with a `name`, a `prefix`, `any_case`, `blank`, `word_start`, which counts a find only when the prefix starts the text, or the byte before it is not an ASCII letter, digit or `_`, or the prefix follows an escape: `\` and one letter, `\` and one to four octal digits, `\u` and four hex digits, `\x` and two hex digits, or `%` and two hex digits, an `alphabet` of ranges and single characters, such as `A-Za-z0-9_-`, and `min` and `max`, the least and the most characters of the token a find covers; a masker replaces each find with `***` |
| `key-shapes.schema.json` | the form of `key-shapes.json` and of a list that adds a deployment's shapes after the default ones; the rules it does not state, a name once, a name and a prefix of at most 64 characters, `max` at least `min`, a `max` of at most 256 unless `blank` is true or a byte of the prefix is outside the alphabet, in both cases when `any_case` is true, at most 64 shapes and the alphabet's form, are in its description |
| `denied-variables.json` | the built-in deny list of variables, `names`, `patterns`, `forge_tokens` and `model_keys`, each matching a whole name regardless of case, `*` matching any run of characters; `forge_tokens` and `model_keys` are the variables a forge's token and a model key are read from, which a credential's placeholder may take |

## Fixtures

| Directory | Contains | Validated against |
|---|---|---|
| `fixtures/policy/` | policy documents that are accepted: observe, enforce, enforce with nothing, observe with a deny list, enforce with a tool, a credential and a tool each with an argument of 4096 characters, the most one may have, and enforce with an image named by its reference pinned by digest, and enforce with paths that have a `{}` segment | `policy.schema.json` |
| `fixtures/server/` | server documents that are accepted, with the fixture access key id and the fixture signing key as the pin, one of them with `via`, its `ca_file` and its pin | `server.schema.json` |
| `fixtures/configuration/` | configuration documents a server returns: with its events and run endpoints, with a section this revision does not define, with `secrets` and two keys of a rotation, a gateway key's, with no `workspaces` | `configuration.schema.json` |
| `fixtures/run-registration/` | registration bodies: one without labels or `about`, and one with labels and an `about` of every member; and in the gateway shape, one with labels, `about` and `attach_seconds`, and one with `version`, `run_id` and `time` alone | `run-registration.schema.json` |
| `fixtures/run-attach-answer/` | attach answers: a run configuration of no policy, and one with variables and labels | `run-attach-answer.schema.json` |
| `fixtures/run-outcome/` | outcomes: with no state, with a state alone, with a reason that is no code, which the server drops, and with `outputs_invalid` and its `outputs` | `run-outcome.schema.json` |
| `fixtures/batch-answer/` | bodies of a signed `2xx` to a batch: an `end` with a reason, one without, one with `outputs_invalid` and its `outputs`, and none | `batch-answer.schema.json` |
| `fixtures/api-format/` | each API format of the list, one per file | `api-format.schema.json` |
| `fixtures/descriptor/` | descriptors that are accepted: one whose `model` places the model id in a setting, the run's effort in a variable and an agent's in the frontmatter, with two formats, a key for each, one of them in two auths, and two `overrides`, one whose `model` has no `effort`, and one with `resume`; one of a runtime that reads its settings as TOML, `config.yaml`, with its endpoint in a setting, an agent's model id and effort value in `toml` keys of the agent's file, `config` with `--config` and fixed settings of each value type, and a `resume` with `*` in its path, an absolute `prefix`, no `path_from` and `after` | `descriptor.schema.json` |
| `fixtures/run-configuration/` | run configuration documents a server returns: with a policy of each mode, with variables, with neither, which leaves the node's policy in force, and with an image named by its reference pinned by digest and no policy; `credentials.json`, with `default_model_provider_credential_name`, an API credential with `key_prefixes` and `pause_for_s`, an API credential whose endpoint has an IPv6 host and a port, and a host credential on an IPv4 host and a name; `credentials-forge.json`, with an API credential with `oauth` and `pause_for_s` and a forge's host credential with two `apply` items and a placeholder; `credentials-forge-push.json`, a forge's host credential whose `apply` item has `push_refs` and paths with a `{}` segment; `stack-hosts.json`, with `stack_hosts` of two names, a `*.` suffix and an IPv4 address; `session-secrets.json`, with two `session_secrets`; `harness.json`, with `harness_hidden`, a harness credential and a work credential on one host; `push.json`, with a read work credential and a push credential on the same git paths, the push credential's item with `push_refs`; `push-refs.json`, a push credential whose item has two `push_refs`; `steps-read.json`, two host credentials with `steps: "read"`, one bearer and one basic, each item with paths; `model-keys.json`, a key group of three API credentials with `resets_at`, `schedule_resets_at` and `pause_for_s`, and a host credential; `model-keys-cooling.json`, a key group whose third key has `cooldown_until`; `model-keys-groups.json`, two key groups, `anthropic` and `openai`, whose keys alternate in `credentials`; `model-keys-no-pause-for.json`, a key group of two subscription keys whose second key has no `pause_for_s`; `model-keys-use-up-to.json`, a key group of two subscription keys, each with `use_up_to_percent` and `use_up_to_windows`, the second with `cooldown_until`; `resume.json`, with `resume`; `model-keys-openai.json`, two keys of the `openai-responses` format with `paths`, in the key groups `openai` and `openai-2` of one key each, one a subscription whose `auth` has `oauth`, `account_header` and `account_claim`; `resume-runs.json`, with `resume` and its `runs` of three runs; `model-keys-openai-paths-segment.json`, a subscription key of the `openai-responses` format whose `paths` have a `{}` segment; `auth-undefined-member.json`, a model key whose `auth` has a member that `auth.schema.json` does not define, and a `must_understand` that lists a defined member; `credentials-methods.json`, a host credential with two items on one path, one with the `methods` `GET` and `HEAD` and one with `POST`, and an item with all seven methods | `run-configuration.schema.json` |
| `fixtures/model-keys-report/` | model keys reports: windows of two keys, one `rejected` with its cooldown, one `allowed_warning` and one `allowed`; cooldowns from `schedule` and `pause_for` with the windows `key` and `spend_limit`; one with no window; one with `unauthorized`; and one made while session 2 is open | `model-keys-report.schema.json` |
| `fixtures/key-shapes/` | lists of key shapes: two shapes, one with `word_start` and one with `any_case` and `blank`; and shapes at the bounds, a name of one letter, a prefix of one character, the alphabet `!-~` and the alphabet `-`, `min` and `max` of 8 and of 4096 | `key-shapes.schema.json` |
| `fixtures/model-keys-answer/` | answers to a model keys report: the windows of three keys, and none | `model-keys-answer.schema.json` |
| `fixtures/secrets-request/` | secrets requests: one when the run starts, one when a run with session secrets alone starts, `start-session-secrets.json`, and the renewal of a model key after a `401`, with `unauthorized` | `secrets-request.schema.json` |
| `fixtures/credential/` | an adapter's answer with members that the schema does not define, at its root and in an `apply` item, and a `must_understand` that lists a defined member; `methods.json`, an answer whose `apply` item has `methods` and a `must_understand` that lists them | `credential.schema.json` |
| `fixtures/batch/` | delivery bodies: a first batch, with the open's `dev.qory.run.started` and `dev.qory.run.policy_applied` and the first `dev.qory.session.started`, the `dev.qory.run.refused` of a run whose run configuration was refused, `run_configuration_invalid`; the gateway's `dev.qory.run.refused` of a run without a wall whose run configuration has session secrets, `wall_required` with `session_secrets`, `refused-wall-required.json`, and of a failure without a code, `internal`, `refused-internal.json`; the gateway's `dev.qory.session.exited` and `dev.qory.run.exited` of a session's run whose starter gave no outcome while its session ran, each `cancelled` with `stopped` and `exit_code` `-1`, `session-stopped.json`; and the `dev.qory.run.refused` of the server's `not_found` with its `status` `404`, `refused-not-found.json`, and of a code of the server's the schema's list does not hold, with its `status`, `refused-unlisted-server-code.json`; and the `dev.qory.run.policy_applied` of a walled run whose policy file was put under a ceiling with path rules, with its `ceiling_paths`, `policy-applied-ceiling-paths.json`; and the `dev.qory.run.policy_applied` of a walled run with a `not_agent` loss of each `with_prefix`, `policy-applied-with-prefix-applies.json`, `policy-applied-with-prefix-denied.json`, `policy-applied-with-prefix-fixed.json`, `policy-applied-with-prefix-overridden.json` and, for an endpoint value, `policy-applied-with-prefix-endpoint.json`; and the `dev.qory.run.built` of an image built from a commit of 64 characters, `built-sha256-commit.json`, and one with `environment_image` and `base`, `built-environment-image-base.json`; and the open's `dev.qory.run.policy_applied` with a harness credential and the stack proxy's `dev.qory.run.egress` of a request and of a tunnel, `harness.json`, and the same under `harness_hidden`, `harness-hidden.json`; the open's `dev.qory.run.policy_applied` with a work credential and a push credential's item, and the push proxy's `dev.qory.run.egress` of an allowed push and of a refused path of another repository, `push.json`; and the `dev.qory.run.egress` of a request of the route to the run API and of a request outside its six shapes, `run-api.json`; and the `dev.qory.run.target_write` events of two pushes, one `changed` and one `cut` at the run's end, `target-write.json`; and the `dev.qory.run.egress` and `dev.qory.run.egress_ended` of a tunnel and of a request, each `closed`, and of a tunnel `cut` at the run's end, `egress-ended.json` | `batch.schema.json` |
| `fixtures/signed/` | signed requests, one per file, under the fixture access key secret, with the status a receiver returns and the code of a coded refusal: discovery, batches, registrations and a reload | the receiver, replaying each in the order of their names with its clock at `1700000000` and checking each answer's signature |
| `fixtures/run/<id>/` | recorded runs, `events.jsonl` and `output.log` each, each run opened and joined by one session, or by two where this row states it: four closed, one on a developer machine, with a line of host work, which has no `session`, `session` `1` on each `dev.qory.run.log`, `dev.qory.run.resized` and runtime event of its session, and a `harness` of a 40-character commit, one behind a wall that reaches a tool started with an argument, with a credential an adapter mints, and one behind a wall in an image its policy names by reference, with its workspace at `/workspace`, its `join`, `image` and `wall` steps, a `harness` of a 64-character commit and a `dev.qory.session.exited` with `peak_memory_bytes` and `cpu_time_ms`, and one with two steps of host work, a `fetch` and a `compose`, each with its `dev.qory.run.log` lines with `step`, then the `join` step of its session; and one whose starter ended it with no outcome while its session ran, with the gateway's `dev.qory.session.exited` and `dev.qory.run.exited`, each `cancelled` with `stopped` and `exit_code` `-1`; and one joined by two sessions behind a wall, the second with no runtime and `bare: true`, whose `join` and `wall` steps lie inside a `copy` step | `event.schema.json` per line, plus the sequence, source and concatenation rules, that every `dev.qory.run.exited` contains `state` and `exit_code`, and that the sessions are numbered from 1, each `dev.qory.session.started` followed by its `dev.qory.session.exited` before the next one and before `dev.qory.run.exited`, and that a `dev.qory.run.log`, `dev.qory.run.resized` or runtime event with `session` lies inside that session, and that the steps are numbered from 1 after `dev.qory.run.started`, each `dev.qory.run.step_exited` once after its `dev.qory.run.step_started`, a `dev.qory.run.log` with `step` between the two, every step ended before a `dev.qory.run.exited` the close wrote, a `join` step outside every session with no session starting during it, an `image` or `wall` step inside a session, a session's `dev.qory.run.log` with `step` in an `image` or `wall` step only, and one step open at a time, apart from a `join`, `image`, `wall` or `setup` step that starts and ends inside an open `copy` step, a session inside a `copy` step with `bare: true`, and no session running when a `copy` step exits |
| `fixtures/run/about-*.json` | the `about` of `dev.qory.run.started` (§What a run is about): accepted ones, with a title alone, with every member and `details` 4 levels deep, with a `type` of two words and one of a dotted name; and refused ones, `about-refused-<reason>.json`, one per bound. A refused one named `about-refused-beyond-schema-<reason>.json` breaks a rule only Forager checks, and passes the schema: a `kind` of 64 characters and 128 bytes, two subjects with the same `type` and `ref`, a `url` with no host, a `url` with a user name and password, `details` over 8192 bytes as the event contains it, and `details` with a member name twice | the `about` of `events/run.started.schema.json`, expecting a failure for each refused one the name does not mark beyond the schema; the session's check, `session.CheckAbout`, expecting a failure for every refused one |
| `fixtures/link/` | documents of the gateway's link, each named after its schema: the discovery of the local link and of a separate gateway, each with its `proxy`, a run request without a wall, one with a wall and its `images`, one with `images.start` as well, and one with a narrowing as well, one with `images.allow` and a policy that sets its image by reference, one with `images.prefixes` as well, `link-run-request-image-prefixes.json`, a run answer with a wall, its labels, `placeholders`, `reserved`, `credential_hosts`, `image`, `applied` and `certificate_authority`, one with a wall and an `image` whose default is a reference but no `certificate_authority`, one with an image by reference, its `reference` and `relay_image`, one whose `credential_hosts` has an API credential from the server with its `auth`, `format` and `endpoint`, with `default_model_provider_credential_name`, one without a wall, with its `stack_proxy_secret`, and one without a policy, each with its `applied`, one of a run with a push credential, with its `push_proxy_secret` and the push credential's item in `applied` with `purpose: push`, one without a wall whose gateway holds a credential, with its `placeholders`, `credential_hosts` and `certificate_authority` and no `image`, one of a run with Qory Apiary, with its `run_api`, one that continues a paused run, with its `resume`, one with `session_secrets`, `link-run-answer-session-secrets.json`, one behind a separate gateway, without labels, `proxy_secret` and `stack_proxy_secret`, a reload answer with and without a policy, each with its `applied`, and one whose `applied` has `ceiling_paths`, a batch of a session's events without `sequence`, its `dev.qory.run.started` and `dev.qory.session.started` first, a batch of the `dev.qory.run.refused` of a session's code, a batch of a `dev.qory.session.exited` and a `dev.qory.run.exited` with `timeout`, `cancelled`, the run's with exit code `124`, two with `interrupted`, `cancelled`, one with the runtime's exit status and one with its signal, one of a refused join, `mount_mode_conflict`, one of a failure at the join after `dev.qory.session.started`, `failed` with `exit_code` `-1` and no reason, one of the wall's refusal at the join after `dev.qory.session.started`, `failed` with `exit_code` `-1` and `image_user_root`, one with `image_missing`, one each with `image_access_denied`, `image_rate_limited` and `image_registry_unreachable`, and one of a run closed with `no_session` after a line of host work, one of a run closed with `no_session` after a `fetch` step that failed with exit status `128`, `link-batch-step-failed.json`, one of a run closed with `no_session` after a `build` step and its `dev.qory.run.built` with `environment_image` and `base`, `link-batch-built.json`, one of a `push` step after a `dev.qory.session.exited`, before the `dev.qory.run.exited`, `link-batch-push-step.json`, one of a `machine` step, `start machine`, with the machine's start lines, right after `dev.qory.run.started`, `link-batch-machine-step.json`, and one whose `started_at` is before the time of `dev.qory.run.started`, `link-batch-machine-step-started-at.json`, one of an `app` step, `app start/first`, that ended `succeeded` with `-1`, `link-batch-app-step.json`, one of a `container` step stopped for disk space, `link-batch-container-step-out-of-disk.json`, one of a `copy` step after a `dev.qory.session.exited`, before the `dev.qory.run.exited`, `link-batch-copy-step.json`, one of a `merge` step, `merge main into feature/example`, right after `dev.qory.run.started`, `link-batch-merge-step.json`, one of a `commit` step, `commit the work of session 1`, then a `merge` step and a `push` step, after a `dev.qory.session.exited`, before the `dev.qory.run.exited`, `link-batch-commit-step.json`, one of a `host` step, `run the hook before session 1`, right after `dev.qory.run.started`, `link-batch-host-step.json`, one with a session's two decisions of the route to `host.qory.invalid`, a request the handler answered with `202` and one with no session running, `503`, `link-batch-qory-host.json`, one of a session with no runtime, with `bare`, `link-batch-session-bare.json`, a join request with `passes` and `model_key`, with `model_provider_credential_name` too, and with `model_key` false, a join answer with `model_provider_credential_name` and one of a run with no model key, a batch answer with `stop` and one with no member, a batch of a `dev.qory.session.exited` with `model_key_limit`, a `push` step and the run's `dev.qory.run.exited`, each `paused` with `model_key_limit`, `link-batch-exited-model-key-limit.json`, one of a `dev.qory.session.exited` `paused` with `model_key_limit` and the runtime's exit status, and one of two `dev.qory.session.transcript` chunks, `link-batch-session-transcript.json`, one of a `dev.qory.session.resume` of each state, `link-batch-session-resume-restored.json`, `link-batch-session-resume-not-restored.json` with its `fix` and `cause`, and `link-batch-session-resume-not-asked.json`, and refusals: `run_closed`, `session_lost` with its `state` and `reason`, `stopped` with `cancelled` and `stopped` and with the starter's `failed` and `checks_failed`, `batch_refused` with its `state` and `reason`, `placeholder_conflict`, `image_unknown`, `image_not_allowed`, `tool_unknown`, `credential_conflict`, `wall_required` and `internal`, once with a `message` of one line and once with one that spans lines, `run_key_invalid` and `run_attached`, from `gateway`, each with today's text as its `message` but `run_closed`, which shows it optional, and the signed `409` `instance_limit` to the registration and `run_key_expired` to the attach from `apiary` with Qory Apiary's `run.url` in its `message`, each the body alone; a batch answer with `stop` `model_key_switch` and one with `model_key_unauthorized`; a batch of a `dev.qory.session.exited`, a `push` step and the run's `dev.qory.run.exited`, each `paused` with `model_key_switch`, and the same `failed` with `model_key_unauthorized`, and one of a `dev.qory.session.exited` alone with each; a batch of a `dev.qory.run.exited` with a member that its schema does not define; a batch of a `dev.qory.run.exited` with `outputs_invalid` and its `outputs`; a batch of a `dev.qory.run.exited` with a `fault` and a `must_understand` that lists `/fault`; and a `410` `stopped` with `outputs_invalid` and its `outputs` | the `link-*.schema.json` its name starts with |
| `fixtures/invalid/` | documents that fail their schema, whose name is `<schema>-<reason>`, a session's `dev.qory.run.exited` with `timeout` and `succeeded`, one with `timeout` and an exit code other than `124`, and one with `interrupted` and `failed`, a `dev.qory.run.started` opened by a session or with a runtime member, a `dev.qory.run.log` whose `session` is `0` or whose `step` is `0` and a `dev.qory.runtime.started` whose `session` is text, a `dev.qory.run.step_started` with a `kind` outside the list, with no `name` or numbered `0`, a `dev.qory.run.step_exited` with no `state`, with a `state` outside the three, `paused` among them, with an `exit_code` of `-2` or with no `duration_ms`, a `dev.qory.session.started` whose `bare` is `false`, one whose `harness` is empty, has a member it does not define or a commit of 39 characters, a `dev.qory.session.exited` `cancelled` with no reason, `succeeded` with exit status 1, of a refused join with exit status 1, with `stopped` and an exit status, `cancelled` with `gateway_lost`, with `peak_memory_bytes` on a refused join, with a `cpu_time_ms` of `-1`, with a `peak_memory_bytes` of `1.5` and with one of 2^53, and, in a session's batch, with `stopped`, `succeeded` with no exit status and `cancelled` with a refusal's code, a run configuration whose `image` has a tag, one whose `image` is the machine's name for one, and one whose `stack_hosts` entry is a URL, a run configuration whose session secret's name is not a variable's name, a reload answer with `session_secrets`, a run configuration with an API credential that has `purpose`, with a `purpose` outside the three, and with a `harness_hidden` of text, a run configuration whose host credential has `steps` of `write`, one whose credential with `steps` has an item without `paths`, and one whose API credential has `steps`, a run configuration whose host credential's `apply` item has `methods` that are empty, list a method twice, list `get` or `FETCH`, or are a string, and an adapter's answer whose `apply` item has such `methods`, a run configuration whose host credential's `apply` item has `push_refs` that are empty, 65, list a ref twice, list a tag or a branch's short name, or has the old `push_ref`, and an adapter's answer whose `apply` item has such `push_refs` or has `push_ref`, a `dev.qory.run.egress` with a `channel` other than `stack`, `push`, `run_api` and `qory_host`, a run answer whose `push_proxy_secret` is too short, a run answer whose `credential_hosts` entry has `group` and no `format`, a reload answer with a `push_proxy_secret`, and a `dev.qory.run.policy_applied` whose credential has `hosts` and no `scheme`, or `name` alone, a descriptor rule whose `data` maps `session`, `line`, `truncated` or `summary`, or a member of `session`, a descriptor rule whose `set` sets `session` or a field to an object, whose `from_started` lists `agent_id`, is on a rule of the hooks source or on one of `dev.qory.runtime.started`, and a rule with none of `data`, `set` and `from_started`, a descriptor rule whose `from_call` lists `tool_use_id`, an entry of `calls` with a dotted field in `data` or without `tool_use_id`, a descriptor rule whose `sum` sets `summary`, has no `over`, an `over` that is no dotted path or no `fields`, a descriptor with the type `dev.qory.runtime.message`, a descriptor whose `tools` has no `summary` or a member it does not define, whose `tools.summary` is a list, is empty, has an empty tool name, or has a path that is a number or not a dotted path, a `dev.qory.runtime.text` with no `kind`, a `kind` outside the list, `truncated: false` or a `text` over 64 KiB, a `dev.qory.runtime.tool_result` with no `content`, a `content` that is an object or text over 64 KiB, `truncated: false` or an `agent_type`, a `dev.qory.runtime.tool_denied` with no `tool_use_id` or with a `summary`, a `dev.qory.runtime.tool_started` whose `summary` is a list or over 1 KiB, a runtime event whose `line` is `0` or text, and a `dev.qory.runtime.message`, a run configuration whose API credential has a `pause_for_s` of `0` or of `604801`, a `resets_at` or a `cooldown_until` that is no time, a `use_up_to_percent` of `0` or of `100`, `use_up_to_percent` without `use_up_to_windows`, `use_up_to_windows` without `use_up_to_percent`, an empty `use_up_to_windows`, or one with 12 windows, a window twice or a window in upper case, with seven API credentials, an API credential with no `group`, a host credential with `group`, with a host credential that has `pause_for_s` or `use_up_to_percent` with `use_up_to_windows`, and whose `resume` has no `session_id`, a `run_id` in upper case, or `runs` that are empty, list a run twice, list 257 runs or list a run in upper case, a model keys report whose entry has a `utilization` of `101`, a `status` or a `source` outside the list, a `window` in upper case, `rejected` with no `cooldown_until`, `cooldown_until` with another status, or no `observed_at`, or whose `time` has a fraction or whose `session` is `0`, a model keys answer with no `version`, a link batch answer whose `stop` has no reason or `timeout`, a `dev.qory.session.exited` `failed` or `cancelled` with `model_key_limit`, in an event and in a session's batch, a `dev.qory.session.exited` `paused` with no reason or with `stopped` and exit code `-1`, a session's `dev.qory.run.exited` `failed` or `cancelled` with `model_key_limit` or `paused` with no reason, a run outcome and a batch answer's `end` `paused`, a link refusal whose `state` is `paused`, a `dev.qory.session.transcript` numbered `0`, with an `offset` of `-1`, with no `session_id` or with `bytes` over 32 KiB, a `dev.qory.session.resume` `not_restored` with no `fix`, `restored` with a `cause`, with a `state` outside the three or with a `cause` over 2048 characters, a descriptor whose `resume` has no `args`, a relative `prefix` or a `path` without `{session_id}`, a descriptor whose agent place of an agent's effort has both `frontmatter` and `toml` or neither, one whose `model.agent` has `values` or both keys, a `dev.qory.run.target_write` with a `state` outside the four, with no `path`, with an empty `system`, with a `ref` or with a `request_id` in upper case, and a link batch with a `dev.qory.run.target_write`, a `dev.qory.run.egress_ended` with a `state` outside the two, with no `request_id`, with no `sent_bytes` or with a `received_bytes` of `-1`, and a link batch with a `dev.qory.run.egress_ended`, among them; and, named `<schema>-beyond-schema-<reason>`, documents that break a rule only the gateway checks, or for a descriptor the session, or for key shapes `mask.Merge`, and pass the schema: a session's `dev.qory.run.exited` `succeeded` with a reason of the starter's, a link batch with a `dev.qory.run.egress` of the gateway's, a CONNECT with no channel, and one each of the route to `host.qory.invalid` with another channel, rule, host or port, a link run request whose `images.start` names none of its `definitions`, one whose `images.prefixes` entry has `docker` and no `runtime`, and one whose prefix is in both `images.allow` and `images.prefixes`, a run configuration whose harness credential has `placeholders`, a run configuration whose push credential has `placeholders`, a run configuration whose harness credential, and one whose push credential, has `steps`, a run configuration whose default model provider credential has a `cooldown_until` in 2099, one whose two keys of one group have two endpoints, one whose `resume.runs` ends in another run than `resume.run_id`, and a descriptor rule that sets a field in both `data` and `sum`, or a field and a member of it, or a field in both `set` and `sum`, or that has `from_call` and no `tool_use_id` in `data`, or a `from_call` field that no entry of `calls` sets; for model keys of another format, an API credential whose `account_header` or `account_claim` comes alone, without `oauth`, with `oauth` false or beside a header scheme, or is out of its grammar, an `account_header` that is a reserved header or `Authorization`, an `account_claim` of `/` alone or with a control character, and whose `paths` are empty, 33, twice, with an inner `*`, with a `{` or `}` outside a `{}` segment or relative; a secrets request and a model keys report whose `unauthorized` is empty, of 7 or out of its grammar; a `dev.qory.session.exited` and a `dev.qory.run.exited`, in an event and in a link batch, with `model_key_switch` and another state than `paused`, or with `model_key_unauthorized` and another state than `failed`; and a descriptor whose endpoint is a flag or two places, whose `config` breaks its grammar or its limits, whose model key or declared secret has an `account_header`, or whose `resume` has a `prefix` with `*` or an empty `after`; and a run configuration whose API credential's `auth` has a `must_understand` that lists a member the schema does not define, and a `dev.qory.run.exited` and an adapter's answer with such a list; and key shapes: a list that is empty or missing, with a member it does not define, or whose shape has a `name` in upper case, with two hyphens in a row or a hyphen at the end, an empty `prefix` or one with a space, an empty `alphabet` or one with a space or a letter outside ASCII, a `min` of 7 or a fraction, a `max` of 4097, `any_case` or `word_start` as text, a `pattern` member, or no `blank` or no `word_start`, and, beyond the schema, which `mask.Merge` checks, a `name` twice or of 65 characters, a `prefix` of 65, a `max` below the `min`, a `max` of 257 for a `prefix` whose bytes are all in the `alphabet`, 65 shapes, and an `alphabet` with a `-` inside that joins no range, a `-` first, a range down or a range to `-`; a `dev.qory.run.exited` with `outputs` and another reason, with `outputs` empty, with a name twice, with a name that is no artifact type's name or with 33 names, with a `fault` without its `module` or its `from`, with a `from` other than `qory` and `workspace`, or with a `module` empty or of 65 characters, a run outcome with `outputs` and no reason, a batch answer's `end` and a link refusal with `outputs` and another reason | the schema the name starts with, expecting a failure, and a pass for each one the name marks beyond the schema |
| `fixtures/enrolment/` | enrolment requests with a node's code, `qecn_`, one carrying one fingerprint and one carrying two, and a gateway's request with a gateway's code, `qecg_`, under the fixture gateway key, the answer, the answer to the gateway's request, the answer for an adapter's key, `answer-adapter.json`, for a diagnostics key, `answer-diagnostics.json`, and for a member key, `answer-member.json`, all three unsigned, the signed refusals `key_limit` and `key_invalid`, each with one key and during a rotation with two, and the signed `429` `rate_limited` with one key | `enrolment.schema.json`; each proof under the fixture access key, the gateway's under the fixture gateway key, each answer's and refusal's signature under the fixture signing key, `answer-adapter.json`, `answer-diagnostics.json` and `answer-member.json` being checked against the schema alone |
| `fixtures/known-answers/` | `keys.json`, the fixture access key with its secret, instance id and X25519 keys, and the fixture signing keys, current and next; `signatures.json`, the request, enrolment and answer strings line by line with their signatures, a registration and a run API POST with `?session=3` among the requests, and its answer and the signed enrolment refusals among the answers; `discovery.json`, the body an answer signature covers; `registration.json` and `registration-answer.json`, the registration's body and its answer's; `small-order.json`, the public keys enrolment refuses; `keys.json`'s fixture gateway key, the seed being bytes 97 to 128, with its id `ak_f1xt0re00000000g`; `through-gateway.json`, the run key of `run-key-payload.json` and the requests and answers of a run through a gateway, line by line with their signatures, over `registration-gateway.json`, `registration-gateway-answer.json`, `attach.json`, `attach-answer.json`, `attach-run-configuration.json`, `discovery-gateway.json`, `outcome.json` and `outcome-answer.json`, and, for a fixed exporter value, a binding and an answer of the gateway on its link, signed under the fixture gateway key (Known answers of a run through a gateway, §The server) | `configuration.schema.json` for `discovery.json`, `run-registration.schema.json` for `registration.json` and `run-configuration.schema.json` for `registration-answer.json`, and each file of a run through a gateway against its schema, `run-key.schema.json` for the payload; each key recomputed from its seed, the files of a run through a gateway written again by `go generate ./runkey` and compared, each signature verified and signed again, each point checked with integer arithmetic |
| `fixtures/sealed/` | the secrets request's fixture: `run-configuration.json`, a run configuration with two credentials; `secrets-request.json`, the request for them; `secrets-answer.json`, its envelope, sealed to the fixture access key with a fixed ephemeral key, bytes 33 to 64, and signed under the fixture signing key; `sealed-plaintext.json`, what it opens to; `vectors.json`, its `info`, `aad`, lengths and hashes and the refused cases; and under `invalid/` envelopes each refused at one step, a wrong `aad`, a wrong `info`, a bad signature, an `exp` past the window, an `exp` too far ahead, another digest, another run id, an unknown suite, a value for a credential not requested and a session value not requested, and `plaintext-other-digest.json`, `plaintext-not-requested.json` and `plaintext-session-not-requested.json`, the plaintexts the cases of another digest, of a value not requested and of a session value not requested were sealed from | each file against its schema, and `invalid/` against `secrets-answer.schema.json`, which refuses only the unknown suite; each envelope sealed again with the standard library, its signature verified and signed again, and opened with `crypto/hpke`; each refused one at its step and at no step before |
| `runtimes/<name>/fixtures/<case>/` | descriptor fixtures | `record.schema.json` and the data schema of each expected type |

After a change to the body of a `POST`, a batch's or a registration's, Forager's module
signs the `POST`s under `fixtures/signed/` again, under the fixture access key secret, with
`go test ./contracts -run TestSignedFixtures -update-signed`; the same test without the
flag checks them.

Every fixture is synthetic. No host name of anyone's infrastructure, no real secret, no
recorded session of anyone's work.

## Sources

Public sources this contract was written from, and nothing else:

- CloudEvents 1.0.2: the [core specification](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md),
  the [JSON event format](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/json-format.md)
  with its batch format, the [HTTP protocol binding](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/bindings/http-protocol-binding.md),
  the [sequence extension](https://github.com/cloudevents/spec/blob/main/cloudevents/extensions/sequence.md)
  in its current form, without the retired `sequencetype`, and the published
  [JSON schema](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/cloudevents.json),
  vendored unchanged as `cloudevents.schema.json` under its Apache License, Version 2.0.
- HTTP: [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) §9.3.6 for `CONNECT`,
  §15.5.4 for 403 and §15.5.8 for why not 407, §10.1.5 for `User-Agent`, §8.8.3 for
  `ETag`, §15.3.3, §15.5.2 and §15.5.11 for 202, 401 and 410;
  [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)
  §3.2 for the absolute-form target a proxy receives;
  [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html) §2.1 for the
  `Authorization: Bearer` that carries the run key on a separate gateway's one address,
  and §7.6.1 of RFC 9110 for the fields of one connection the relay drops. UUID version 7 from
  [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html). The JSON Canonicalization
  Scheme of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) for the digest of a
  node's policy, `node_policy`.
- The proxy variables: [curl's environment](https://curl.se/docs/manpage.html#ENVIRONMENT),
  which reads `http_proxy` in lower case only; [Go's httpproxy](https://pkg.go.dev/golang.org/x/net/http/httpproxy),
  which reads both cases and exempts loopback; [Node's built-in proxy support](https://nodejs.org/api/http.html#built-in-proxy-support);
  [Claude Code's proxy configuration](https://code.claude.com/docs/en/network-config);
  [git's http.proxy](https://git-scm.com/docs/git-config#Documentation/git-config.txt-httpproxy);
  the [npm](https://docs.npmjs.com/cli/v11/using-npm/config#proxy), [pip](https://pip.pypa.io/en/stable/user_guide/#using-a-proxy-server),
  [uv](https://docs.astral.sh/uv/reference/environment/) and [cargo](https://doc.rust-lang.org/cargo/reference/config.html#httpproxy)
  configuration pages. Setting both cases and listing loopback in `NO_PROXY` is what the
  union of them requires.
- The wall: Docker's [`network create
  --internal`](https://docs.docker.com/reference/cli/docker/network/create/), which
  creates a network with no route out; the [`docker run`
  reference](https://docs.docker.com/reference/cli/docker/container/run/) for
  `--cap-drop`, `--security-opt no-new-privileges`, `--user`, `--env-file`, `--mount`
  and `--add-host` with `host-gateway`; Docker's [note on the daemon
  socket](https://docs.docker.com/engine/security/#docker-daemon-attack-surface), which
  is why the socket never crosses; the instance metadata service of
  [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html),
  the address the list contains; Kubernetes' [network
  policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/),
  the picture the relay matches: one named peer and nothing else.
- Claude Code, read at 2.1.273 and again at 2.1.316: the [hooks reference](https://code.claude.com/docs/en/hooks) for
  the event names, the input on standard input and the rule that exit 0 with no output
  is no decision; the [CLI reference](https://code.claude.com/docs/en/cli-reference) and
  [settings](https://code.claude.com/docs/en/settings) for `--settings` and
  `--setting-sources`; the [headless page](https://code.claude.com/docs/en/headless) and
  the [Agent SDK types](https://code.claude.com/docs/en/agent-sdk/typescript) for the
  JSON lines of `--output-format stream-json`; the [sessions page](https://code.claude.com/docs/en/sessions)
  for the statement that the transcript format is internal, which is why no descriptor
  maps it: the session copies the transcript as bytes for a resume (§The events, A
  session's transcript); the headless page's section [Follow subagent
  messages](https://code.claude.com/docs/en/headless#follow-subagent-messages) for
  `parent_tool_use_id` and `--forward-subagent-text`, and `SDKAssistantMessage` in the
  [Agent SDK types](https://code.claude.com/docs/en/agent-sdk/typescript) for
  `agent_id`.
- The gateway's link: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), TLS 1.3,
  the only version a separate gateway speaks, and §7.5 for the exporter the binding
  signs;
  [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html) §4.1.2.7 for the
  SubjectPublicKeyInfo the certificate pin is the SHA-256 of;
  [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html) §4 for the standard base64,
  with padding, the pin is written in.
- The server: [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), Ed25519, for the
  access key, the request and answer signatures and the proof of enrolment; Thormarker,
  "On using the same key pair for Ed25519 and an X25519 based KEM", IACR ePrint
  2021/509, for the X25519 key of the same seed;
  [machine-id(5)](https://www.freedesktop.org/software/systemd/man/latest/machine-id.html),
  for the keyed hash of the machine's identity beside the instance id;
  [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)
  §4, the model for a configuration document under `/.well-known/`; GitHub's
  [delivery headers](https://docs.github.com/en/webhooks/webhook-events-and-payloads#delivery-headers)
  and [best practices](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks),
  the model for the delivery headers and the ten-second answer.
