# The record

Forager records the whole session as events. It reports three things, all as
CloudEvents:

- the session's output,
- Forager's observations,
- what the runtime reports of its session.

Every event goes to files, always. With a server configured, every event the server's
configuration selects goes there too, sent by the gateway. See [the server](server.md).

## Where the record is

Install [`qory`](https://github.com/qoryai/qory) and compose a harness. Then run the
runtime through `qory` instead of starting it yourself:

```sh
qory harness compose
qory run                                # the composed runtime, at your terminal
qory run claude -- -p "Reply pong"      # one headless turn
```

Every connection the runtime makes goes through the gateway, and is recorded.
The run is written to its run directory, `<id>/` in the runs directory the caller
passes. `qory` keeps them under its state directory and prints the path:

- `events.jsonl`: the run's stream, one CloudEvent per line, numbered. The gateway
  writes it, with the run's delivery state toward the server beside it,
  `delivered.log` and `undelivered/`: every event the session posts on the gateway's
  link, and the gateway's. `delivered.log` begins `registered <seq>`, the sequence of
  the run's `dev.qory.run.registered`, once the server accepts the run's registration,
  then holds a line per batch the server accepted.
- `session.jsonl`: the session's record, one CloudEvent per line, numbered by the
  session's sequence, which is not the stream's: every event the session posts, and the
  few it records alone (below).
- `output.log`: the bytes of the run's `dev.qory.run.log` chunks, every session's, in
  sequence order.
- `sessions/<n>/`: a directory per session that started, `<n>` the session's number,
  `session.Result.SessionDir`. It contains the session's `output.log`, the bytes of its
  `dev.qory.run.log` chunks, so you can replay one session's terminal from that file
  alone, and the files the session writes for its runtime, such as `preparation.sh` and
  Claude Code's `settings.json` and `approve-key.sh`. A join that writes no
  `dev.qory.session.started`, such as one the gateway refuses, leaves no directory.
- `transcripts/<n>/`: behind a wall, a directory per session whose runtime has
  `resume`, such as Claude Code or Codex, bound writable at the descriptor's
  `resume.prefix` inside, `~/.claude/projects/` for Claude Code. The agent writes it,
  and the session reads the transcript from it. A session whose `resume.prefix` is
  absolute and lies in a writable mount's place inside has no such directory: the
  session reads the transcript in that mount.

The files the session writes for the runtime, these and `ca-bundle.pem`, are each
written to a new file beside it and renamed, so a link at its path is replaced, not
followed.

The gateway's record and the session's are in the same directory when the caller
points `gateway.Config.RunDir` at the session's runs directory, `OpenSpec.RunsDir`.
Otherwise the gateway keeps its record under `gateway.Config.Dir`, in `runs/<id>/`.

Behind a separate gateway the two records are on two machines. The gateway's machine
holds `events.jsonl`, with its `delivered.log` and `undelivered/` toward the server. The
session's machine holds `session.jsonl`, `output.log` and `sessions/`, and the session's
delivery state toward the gateway beside them:

- `delivered.log`: what the gateway accepted of `session.jsonl`, a line per batch, by
  the session's sequence, and `stopped` when the gateway ended the run.
- `undelivered/`: the session's batches the gateway did not accept, when there are any.

`session.Resend` sends the gateway what they say it
still lacks ([sending the session's record again](go.md#sending-the-sessions-record-again)).

A run behind a wall is recorded the same way. See [the wall](wall.md).

## Forager's events

| Type                          | When                                                                       |
| ----------------------------- | -------------------------------------------------------------------------- |
| `dev.qory.run.registered`     | Line 1 of the gateway's record, with a server; never posted                |
| `dev.qory.run.started`        | The run is open, before its host work and before any session               |
| `dev.qory.run.policy_applied` | After the open; after each session's start; when a new policy takes effect |
| `dev.qory.run.step_started`   | A step of the run's host work started, such as a fetch or a compose        |
| `dev.qory.run.step_exited`    | A step ended, with its state and exit code                                 |
| `dev.qory.run.built`          | After a build: image, size, commit, environment, environment image, base   |
| `dev.qory.session.started`    | A session joined the run: its runtime is about to start                    |
| `dev.qory.session.resume`     | Right before the runtime starts: whether the earlier conversation is back  |
| `dev.qory.run.log`            | One per chunk of a session's output, or of host work outside a session     |
| `dev.qory.run.resized`        | The pseudo-terminal was resized                                            |
| `dev.qory.run.egress`         | One per connection, or per request on a terminated host                    |
| `dev.qory.run.egress_ended`   | A connection or request ended: bytes each way, time taken, closed or cut   |
| `dev.qory.run.target_write`   | A git push began, then whether it changed, was refused or was cut          |
| `dev.qory.run.heartbeat`      | Every interval while the run is open, 30 seconds by default                |
| `dev.qory.session.transcript` | One per chunk of the transcript of a runtime with `resume`                 |
| `dev.qory.session.exited`     | A session ended, its join was refused, or the run ended while it ran       |
| `dev.qory.run.exited`         | The run ended: the result, the last event                                  |

Forager heartbeats while the run is open: the session sends one every interval the
gateway's discovery announces, `gateway.Config.Heartbeat`, and the gateway ends a run
whose session sends nothing for three. The exit code of a run is its last session's,
124 at the run's time limit, and -1 when no session ran.

`dev.qory.run.started` contains `machine` and `setup` when the caller sets
`OpenSpec.Machine` and `OpenSpec.Setup`. `machine` is the adapter that made the run's
machine, such as `aws-ec2`, or `none` when no adapter made it. `setup` is `outside`
when the run's setup commands run, or would run if it had any, in a container apart
from the agent's, and `inside` when they run, or would run, in the agent's container
before the runtime starts. A run that has nowhere to run setup commands has no `setup`.

`dev.qory.run.started` contains `qory_version`, qory's version, when the caller sets
`OpenSpec.QoryVersion`, and the gateway's `dev.qory.run.registered` contains it when
the caller sets `gateway.Config.QoryVersion`. Each has `forager_version` as well.

`dev.qory.run.started` shows what opened the run, in `opened_by`: `run`, Forager's open
of the run at its gateway, before any session. Each session then has a
`dev.qory.session.started`, with its number from 1 in `session`, the runtime, the
command and the image, and a `dev.qory.session.exited`, with how the session ended: the
runtime's exit sets `succeeded` or `failed`, `cancelled` comes with `timeout` or
`interrupted`, `paused` with `model_key_limit` or `model_key_switch`, and `failed` with
`model_key_unauthorized`. A join that is refused has only a `dev.qory.session.exited`, `failed`
with exit code -1 and the refusal's code, such as `mount_mode_conflict`, as its reason.
A session whose wall fails to start has its `dev.qory.session.started`, then its
`dev.qory.session.exited`, `failed` with exit code -1 and no reason, or the refusal's
code as its reason when the wall refused with one, such as `image_user_root`, an image
whose user is root. A failure with no reason, such as an image pull that fails, has the
error's text as a `dev.qory.run.log` on `stderr` of that session, and of the image or
the wall step that failed, before that step's `dev.qory.run.step_exited` and the
session's `dev.qory.session.exited`.
When the run ends while a session runs, that session's `dev.qory.session.exited` comes
right before the run's `dev.qory.run.exited`, with the same state and reason and exit
code -1. So every `dev.qory.session.started` has its `dev.qory.session.exited`.

A session ends `paused` with `model_key_limit` when the gateway's answer to one of its
batches has `{"stop": {"reason": "model_key_limit"}}`: the run's proxy passed a model
provider's limit refusal, or the gateway's `429`, to the runtime. It does so when
every model key of the run is at its provider's limit or at its Use up to percentage,
when the refused request body was over 8 MiB, so the proxy has no copy to send again,
and when the next key's credential does not cover the request's path. The session
stops the runtime as at the run's time limit, and the exit code is the runtime's.
Before it writes the `dev.qory.session.exited` of a runtime that exited by itself, the
session posts its last batch and reads the answer, so a stop that comes as the runtime
exits still counts. The run stays open for its host work, such as a push, and its
caller closes it `paused` with `model_key_limit`: a pause of the run, which Qory
Apiary can continue.

A model provider's `401` to a request with a model key on the model API's path takes
the key out of use; a key with `expires_at` is renewed first. For `anthropic-messages`
the proxy sends the request again with the next usable key, and the session goes on.
Otherwise the gateway's answer to the session's next batch has `stop`, and the session
stops the runtime:

- `model_key_switch`, `paused`, when a key of the session's key group is usable or
  has its renewal pending, for every format. The caller closes the run `paused` with
  `model_key_switch`, and Qory Apiary continues it on a usable key, or once the
  renewal returns a value.
- `model_key_limit`, `paused`, when no key of the group is usable and one is in
  cooldown.
- `model_key_unauthorized`, `failed`, when every key of the run is out and a `401`
  took at least one out. The caller closes the run `failed` with
  `model_key_unauthorized`.

When the runtime exits by itself, the session posts at least one batch after the exit,
a `dev.qory.run.heartbeat` when it has nothing else to post, and reads the answer, so
a stop that comes as the runtime exits still counts.

A runtime whose descriptor has `resume`, such as Claude Code or Codex, writes the
transcript of its session to a file, `~/.claude/projects/<working directory as a
slug>/<session id>.jsonl` for Claude Code, and
`${CODEX_HOME}/sessions/<year>/<month>/<day>/rollout-<time>-<session id>.jsonl` for
Codex, with `CODEX_HOME` from the launch's environment. A `*` in the descriptor's
`resume.path` matches inside one name, and the session reads the one file that matches;
more than one writes one line and sends nothing. `path` in each event is the file's path
as the runtime sees it: below `~/`, or absolute, such as
`/var/lib/qory-codex-home/sessions/2026/11/13/rollout-<time>-<session id>.jsonl`. When
the descriptor's `resume.home_var` has no usable value in the launch, the runtime starts
without a resume, and the session writes one line on `stderr` that starts with the fix.
The session sends that file as `dev.qory.session.transcript` events: whole lines as the
runtime appends them, each masked as a `dev.qory.run.log` chunk is, in chunks of at most
32 KiB, with `session`, `session_id`, `path`, `offset` from 0 and `bytes`. The session
reads the file once more to its end before the session's `dev.qory.session.exited`.
Behind a wall the wall binds the session's transcript directory, `transcripts/<n>/` in
the run directory, at `resume.prefix` inside, and the session reads the file there: only
the file of `resume.path`, such as `<slug>/<session id>.jsonl`, under a session id of 1
to 128 letters, digits, `-` or `_` that starts with a letter or digit and matches no
other of the run or below `resume.prefix` in all but case, and only a regular file with one link and at most 64 MiB, with
no symbolic link on its path. For anything else it sends nothing and writes one line on
`stderr` that starts with the fix and then shows the cause. When the run answer has
`resume`, the run's first session whose runtime has `resume` reads the paused run's
transcript over the gateway's link, `GET <run.url>/<run_id>/transcript`. In a run with
no wall it writes it at `resume.path` before the runtime starts: under `HOME` of the
launch, or the user's home when that is empty, or at an absolute path. Behind a wall it
writes it in the transcript directory before the agent's container starts. Either way
it adds the descriptor's arguments, such as `--resume <session id>`. The arguments go at the end, or right after the argument that equals
`resume.after`. With `resume.place: before_last` they go right before the first `--`
after `resume.after`, or else right before the last argument: `codex exec --json
"<prompt>"` resumes as `codex exec --json resume <session id> "<prompt>"`, and `codex
exec --json -- "<prompt>"` as `codex exec --json resume <session id> -- "<prompt>"`. A
session that resumes checks the launch's arguments again with the resume arguments at
their place, and the join fails when the launch's arguments then set a setting the
session passes. The runtime's first `dev.qory.runtime.started` then has `source`
`resume` where its rule sets `startup`, when its `session_id` is the restored one. When
the read or the write fails, or the paused run's session id starts with `-`, the runtime
starts without a resume, after two lines on `stderr`: `This run starts without its
earlier conversation, which could not be restored.`, then the fix, a colon and the
cause, a `404` from the gateway among the causes. Behind a wall the same happens when
the wall cannot bind the transcript directory where the agent's user writes it. See the
contract's §The events, A session's transcript.

Each session writes `dev.qory.session.resume` right before the launch starts, with
`session` and `state`. `restored` means the transcript is in place and the launch has
the resume arguments. `not_restored` means the run answer has `resume` and the runtime
starts without the earlier conversation; `fix` and `cause` are the two parts of the
second `stderr` line, masked, at most 2048 bytes each. A session whose runtime has no
`resume`, or that has no runtime, gets `not_restored` with the fix `Use a runtime that
can resume a conversation`, and the run's next session whose runtime has `resume`
tries. `not_asked` means the run answer has no `resume`, for every session of the run.
In a run with `resume`, a session after the one that tried writes none, and so does a
session whose join fails. Setup commands inside the wall run after it.

A runtime whose descriptor has `result: exit`, such as Codex, prints no result line, so
the session writes the `dev.qory.runtime.result` of each launch itself, right before the
session's `dev.qory.session.exited`, for a launch that wrote
`dev.qory.runtime.started`. `outcome` is `success` for a launch whose
session ended `succeeded`, and `error_during_execution` otherwise; `is_error` is false for `success` and
for a launch paused with `model_key_limit` or `model_key_switch`, and true otherwise.
`usage` is what the runtime's module in Forager reads; for Codex, the launch's tokens,
read from the rollouts below `resume.prefix` once Codex exited: for the launch's thread and each child agent's rollout, the children of
children included, the total less what the file had before the launch started.
`input` is Codex's `input_tokens` less its cached and cache-write tokens. The session
reads the first 64 KiB of every other rollout that changed during the launch to find
the child agents. When a changed file that it cannot read so, such as a symbolic link,
a FIFO or a file with a broken first line, has in its name the id of a thread that a
spawn started, the result has no `usage`; any other such file counts for nothing. The
ids of spawned threads are in these lines of the thread's rollout and of each child
agent's that changed: the `receiver_thread_ids` of an `item_completed` of a
`CollabAgentToolCall` of `spawn_agent`; the `agent_thread_id` of an `item_completed` of
a `SubAgentActivity`, or of a `sub_agent_activity`, of kind `started`; and the
`agent_id` in the output of a `spawn_agent` call, in its `function_call_output` or in
an `item_completed` of a `FunctionCallOutput`. The session takes no id from a child
agent's rollout that did not change: when an agent's parent is such a child agent, a
file of that agent that the session cannot read counts for nothing. It reads the
first 64 KiB of a rollout that did not change only to link a child agent that changed
to the thread. It reads the thread's rollout and the child agents' that changed with
the same checks as the transcript, and at most 256 files and 256 MiB together. Past
them, for a first line with no ids in its first 64 KiB, for a child agent's file that
changed between the session's reads, for a baseline whose `fstatat` of a file failed
with an error other than `ENOENT`, and for a count above 2^53, a count below -2^53, a
count that is not an integer or a sum of a count above 2^53, the result has no
`usage`, and the session writes one line on `stderr` with the fix first. See the
contract's §The events, Codex's result.

Behind a wall, the `dev.qory.session.exited` of a runtime that exited also has the
enclosure's peak memory and CPU time, as measured inside the enclosure, to size machine
types; they are not for limits or billing:

- `peak_memory_bytes`, the most memory the agent's container used, in bytes;
- `cpu_time_ms`, the CPU time it used, in milliseconds.

Each is left out when it could not be read, never 0. They include the setup commands
that run inside the enclosure before the runtime; with nested Docker they cover the
daemon and the containers the agent starts too. See
[the measure of the enclosure](wall.md#the-measure-of-the-enclosure).

Every `dev.qory.run.log`, `dev.qory.run.resized` and `dev.qory.runtime.*` event of a
session contains the session's number in `session`, so a reader of a run with several
sessions can show each session's terminal and events apart. A line of the run's host
work, such as a fetch or a compose, is a `dev.qory.run.log` on `stderr` with no
`session`, in a step. An event without `session`, of a record that Forager wrote before
the member was added, stays valid.

The record has the run's host work as a list of steps, as a CI job has. A step is one
named unit of host work, such as a fetch of a repository or a compose of the harness: a
`dev.qory.run.step_started`, the step's lines, and a `dev.qory.run.step_exited`. A
reader such as Qory Apiary's run page can show each step, the step that failed,
and the log lines of each step.

- `dev.qory.run.step_started` has `step`, the step's number in the run from 1, `name`,
  a readable name such as `fetch github.com/example-org/app`, and `kind`: `fetch`,
  `compose`, `image`, `setup`, `join`, `build_join`, `wall`, `build`, `push`,
  `machine`, `copy`, `merge`, `commit`, `after`, `container`, `app` or `host`. It has
  `started_at`, the step's start in RFC 3339 and UTC, only when the step started before
  the event was written (`(*session.Run).StartStepAt`). The run's first step may start
  before the run opened; any other step starts at or after the end of the step before it
  and the run's open.
- `dev.qory.run.step_exited` has the same `step`, `state` (`succeeded`, `failed` or
  `cancelled`), `exit_code`, -1 when no process exit status exists, and `duration_ms`,
  from `started_at`, or from the time of `dev.qory.run.step_started` without it, to the
  step's end.
- Each host line of a step is a `dev.qory.run.log` with the step's number in `step`,
  between the step's two events. A host line outside every step has no `step`.

The steps come after `dev.qory.run.started`, numbered in the order they start, one at
a time, apart from a join during a `copy` step:

- The caller writes the `fetch`, `compose`, `build`, `push`, `machine`, `copy`, `merge`,
  `commit` and `host` steps of its host work with `(*session.Run).StartStep`, before the
  first join, between joins, or after the last join and before the close, and the
  `image` step of an image by reference with `(*session.Run).FetchImage`. `push` is host
  work that sends the run's commits. `machine` is the start of the machine the run runs
  on: the caller writes its lines from a file the machine wrote, and can give its start
  and end with `(*session.Run).StartStepAt` and `(*session.Step).ExitAt`. `copy` is host
  work that copies the session's work out of the wall. `merge` is host work that brings
  the change up to date with its base: for a repository, a merge of the base into the
  change's branch. A `merge` step that stops on a conflict and leaves it for a session
  to resolve ends with `exit_code` `0`. `commit` is host work, outside every session,
  that records what a session left in the workspace and checks it. For a repository, it
  commits the files the session left uncommitted, and qory checks that commit. A
  `commit` step with nothing to record ends with `exit_code` `0`. A commit that cannot
  be made fails as other host steps do. A check that refuses the work also fails the
  step, and the run ends, and its `dev.qory.run.exited` has the check's `reason`. A
  fault that the harness reported in the session also fails the `commit` step, before
  anything is recorded. After a session that resolves a base conflict, the `commit`
  step's commit can close the merge (two parents) or leave it open. It is a `commit`
  step either way. After each session the order is `commit`, then `merge`, then `push`.
  When the step fails with a merge left open, it also undoes that merge. No `merge` or
  `push` step follows a failed `commit` step. `host` is other host work of the caller's,
  outside every session, that no other kind covers; the step's name describes the work.
- A run that builds its image writes one `build_join` step around its build join: from
  before the build join's request until the build session has exited. Its
  `dev.qory.run.step_exited` ends the build join at the gateway, and only then may the
  run switch its image.
- Each join writes a `join` step, `join session <n>`, around its join request and the
  session's checks. It ends before `dev.qory.session.started`, or `failed` before the
  `dev.qory.session.exited` of a refused join.
- Behind a wall, before the first join, `(*session.Run).Setup` writes a `wall` step,
  `start the setup container`, and a `setup` step for each command.
  `(*session.Run).RemoveSetup` writes a `wall` step, `remove the setup container`, before
  the first join, between joins, or after the last join and before the close. A
  further setup, between joins, writes `start the setup container <name>` and `remove
  the setup container <name>`. These `wall` steps lie outside every session. A setup
  step that runs past `SetupSpec.Timeout` ends `cancelled` with the reason `timeout`.
- Behind a wall, after `dev.qory.session.started`, the join writes an `image` step,
  with the image's reference without its user information as its name, when the
  policy's image is a reference that no step fetched yet, and a `wall` step, `start
  the wall`, up to the launch's start.
- With setup commands inside the wall, `SessionSpec.Setup`, each command is a `setup`
  step after the `wall` step, with the command's name, such as `install`, its output as
  the step's lines and its exit status. The runtime runs in no step. The command of
  a session with no runtime that joins during a `copy` step runs while that step is
  open. A session's lines have `step` only in its `image`, `wall`, `setup` and `after`
  steps.
- `SessionSpec.After` is an `after` step inside its session, before
  `dev.qory.session.exited`. `(*session.Run).RunAfter` writes an `after` step outside
  every session, whose lines have `step` and no `session`.
- A session with no runtime, `bare: true` in its `dev.qory.session.started`, may join
  during a `copy` step. The record then contains the `copy` step and, inside it, the
  join's steps as separate numbered steps: `join`, and behind a wall `image` when no
  step fetched the image yet, `wall`, and `setup` for each setup command. The session's
  lines outside those steps have no `step`, so no line of the session has the `copy`
  step's number. The caller exits the `copy` step after the session. A session with a
  runtime does not join during a `copy` step, and no session joins during a step of
  another kind.

The close ends a host step still open `cancelled` with -1, before
`dev.qory.run.exited`. When the gateway ends a run during a step, the run's stream has
no `dev.qory.run.step_exited` for that step; the session writes that step's
`dev.qory.run.step_exited` in `session.jsonl` alone, with the step's outcome. A step's `name` has `qory-proxy-password` in place
of a forwarder's password, and a phrase in place of a name that contains `qak_`,
`qrk_`, `qecr_`, `qecn_`, `qecp_`, `qecg_`, `qeci_`, `qecd_` or `qecm_`.

`dev.qory.session.started` contains `harness` when the caller passes it: one entry per
harness source the session's compose used, each with `source`, the source as it is
configured, and `commit`, the full commit id compose used, 40 or 64 hexadecimal
characters.

`dev.qory.session.started` contains `bare`, `true`, when the session's
`SessionSpec.Runtime` is nil, and no `bare` otherwise, also for a bare runtime the caller
set. The command may still be an agent, because Forager does not inspect it.

Every `dev.qory.run.exited` shows how the run ended in `state`: `succeeded`, `failed`,
`cancelled`, stopped before it said how it went, or `paused`, stopped at the model key
limit or to continue on another model key. The close of the run writes the outcome its
caller gives. A run its starter ends with an outcome has that outcome. When the close's
outcome has a reason, or the run ends without a close, or its starter gives a reason,
`dev.qory.run.exited` contains why in `reason`: an open code, Forager's or the
starter's, carried as given. A starter's code is none of Forager's reserved codes and
none of the image, workflow, `read_needs_*` and `write_needs_wall` codes, which the
close takes only before a join. The gateway accepts a starter's code in the close only
`failed`, before or after the gateway numbered a join of the run. When qory knows the
cause, it closes a failed run with one of its end codes, listed in `$defs/end_codes` of
integrations' `contracts/run/v1/outcome.schema.json`, whether or not a session joined
it. The close writes each of these reasons with its state, and posts them:

- `timeout`, `cancelled`, with exit code `124`;
- `interrupted`, `cancelled`, a run stopped from where it was started (a Ctrl-C);
- `no_session`, `failed`, a run closed with no session and no reason after its host work
  failed, such as a fetch;
- `model_key_limit`, `paused`, a run whose last session ended `paused` with
  `model_key_limit`, which Qory Apiary reads as a pause of the run;
- `model_key_switch`, `paused`, a run whose last session ended `paused` with
  `model_key_switch`;
- `model_key_unauthorized`, `failed`, a run whose last session ended `failed` with
  `model_key_unauthorized`.

The close writes and posts `image_missing`, `failed` with exit code `-1`, when its
caller gives it for a run with no session after the fetch of the run's image found that
its registry, or the registry's mirror, does not have it, and the same for
`image_user_root`, after the fetch found that the image's user is root, and for
`image_access_denied`, `image_rate_limited` and `image_registry_unreachable`, after the
check of the image at its registry got 401 or 403, got 429, or did not reach the
registry. qory closes a run with no session whose workflow is not in the harness with
`workflow_not_in_harness`, `failed` with exit code `-1`. qory closes a read run (the
contract's §The events, How a run ends) with no session that has no wall with
`read_needs_wall`, a read run whose setup is set to run inside the agent's container
with `read_needs_setup_outside`, and a read run whose setup container could not be
removed with `read_needs_setup_removed`, each `failed` with exit code `-1`. qory closes a run
with no session whose access is not read and that has no wall with `write_needs_wall`,
`failed` with exit code `-1`. A run whose last session ended `paused` with
`model_key_limit`, after the gateway's answer to a batch had `stop` because no model key
of the session's key group was left out of cooldown, closes `paused` with `model_key_limit`
after its host work. The gateway returns an error for `model_key_limit`,
`model_key_switch` and `model_key_unauthorized` in a run with no join, after a last
session that ended another way, and with a state other than the one listed beside the
reason; and for `paused` with no reason or with a reason other than `model_key_limit`
and `model_key_switch`. The gateway writes the others: `session_lost`, `failed`, the
session was silent; `batch_refused`, `failed`, the gateway refused a batch from the
run's session (see the contract's §The gateway's link); `stopped`, `cancelled`, the
starter ended the run and gave no outcome, or the starter's outcome and reason when it
gave one; and sending a record again writes `gateway_lost`, `failed`. Forager's codes
are reserved, and so are the old names `quiet`, `credential_expired`,
`credential_check_unreachable` and `credential_check_invalid`, which Forager no longer
writes: a starter's reason that equals one is dropped. When the gateway ends a session's
run, the gateway writes the open session's `dev.qory.session.exited` and then the run's
`dev.qory.run.exited`, and answers the session's next request with a `410`, a code, and
the state and the reason of that end. Sending a record again writes the open session's
`dev.qory.session.exited` the same way before its `gateway_lost`. The session records
its `dev.qory.session.exited` and its `dev.qory.run.exited` in `session.jsonl` alone,
with them and exit code -1, and posts nothing more: `stopped`, `run_closed`,
`session_lost` or `batch_refused` as the gateway ended the run. A refusal of the run
request with a code other than `wall_required` is recorded the same way: the session
records `dev.qory.run.refused` only in the session's record, since the gateway opened no
run. A code of the server's comes with its status, and is recorded as the server sent
it, `not_found` among them, and one the contract does not list yet too. A run the
gateway could not open for a reason without a code, a `5xx` `internal`, is recorded
nowhere by the session: the run returns the error the gateway's message says. When the
server had accepted the run's registration, the gateway writes and posts its own
`dev.qory.run.refused`, `wall_required` and `internal` included, so the server ends the
run. The contract describes each.

## The runtime's events

The runtime reports what happens in its session, through its hooks and its structured
output, from inside the enclosure: in an image by reference, which a repository may have
built, the image can change or forge these events, while Forager's `dev.qory.run.*`
records come from outside. A **descriptor** maps those reports to events:

| Type                                 | When                                  |
| ------------------------------------ | ------------------------------------- |
| `dev.qory.runtime.started`           | The runtime opened its session        |
| `dev.qory.runtime.prompt_submitted`  | A prompt reached the runtime          |
| `dev.qory.runtime.tool_started`      | The runtime is about to run a tool    |
| `dev.qory.runtime.tool_finished`     | A tool ran and returned               |
| `dev.qory.runtime.tool_failed`       | A tool ran and failed                 |
| `dev.qory.runtime.tool_result`       | The model got a tool's result         |
| `dev.qory.runtime.tool_denied`       | The runtime denied a tool call        |
| `dev.qory.runtime.turn_finished`     | The runtime finished responding       |
| `dev.qory.runtime.turn_failed`       | A turn ended on an API error          |
| `dev.qory.runtime.subagent_started`  | A subagent was spawned                |
| `dev.qory.runtime.subagent_finished` | A subagent finished                   |
| `dev.qory.runtime.text`              | The runtime wrote a text block        |
| `dev.qory.runtime.notification`      | The runtime notified its user         |
| `dev.qory.runtime.ended`             | The runtime closed its session        |
| `dev.qory.runtime.result`            | A headless session printed its result, or a launch of a runtime with `result: exit` ended |

Codex reports its prompts, tool calls and subagents through hooks, which the session adds
only behind a wall; its start, its turns and the main agent's texts come from its output,
with a wall or without one. Behind a wall, the session reads two more things from Codex's
session files: each text of a subagent, without its reasoning, and the `tool_failed` of a
failed shell command, a failed MCP call and a patch that could not be written. A command
that ends with exit code 1 and prints nothing, as a search that finds nothing does, has a
`tool_finished`. A call that a guard of Qory refuses has a `tool_denied` with the reason,
before its `tool_started` or after it, and two when two guards refuse it. These calls have
a `tool_started` and no end: a call that Codex refuses, or a hook that does not report it,
a patch that does not fit its file, a missing image, and a command that still ran when its
turn ended. A shell command that runs `apply_patch` has no end when the patch was written,
and a `tool_failed` when it could not be written. Codex 0.180.0 reports the patch as a
call beside the command: then the patch that was written has an end, and the one that
could not be written has none.

Forager ships descriptors for Claude Code and Codex. A runtime that nothing describes
still runs: its run, its log and its egress are recorded, with no runtime events. See
[the runtime](go.md#the-runtime).

## Following a run

`gateway.Config.Events` is any stream that gets every numbered event of every run as
well, the lines `events.jsonl` contains. A run with no receiver is followed on
standard output this way.

## The details

The whole sequence, every event type and every file are in the
[contract](../contracts/forager/v1/README.md#the-events).
