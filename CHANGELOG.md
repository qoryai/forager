# Changelog

Every release of Forager, newest first, in the shape of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0 a minor
release may change what an existing document does, and says so under Upgrading.

## [Unreleased]

### Core and contract

#### Upgrading

- Put a `hooks.json` in the folder that you mount read-only at `/etc/codex` for a walled
  run of Codex, `{"hooks": {}}` when there are no hooks. Without it the session does not
  start: it adds its hooks to that file.
- Expect `wall.Nest` to take `--dir` and the working folder before `--user` when it
  starts the daemon, or `--no-daemon` when it does not: `wall.Docker` passes `Launch.Dir`
  there, and `wall.Nest` refuses its arguments without either. A binary that runs
  `wall.Nest` passes its arguments as they are and as the last of its command line,
  since `wall.Nest` starts the filter on the inner daemon's socket by running the same
  command line with `--filter`, `--dir` and `--owner` in place of them.
- Expect a container the agent starts with nested Docker to be refused when it is
  privileged, joins a namespace of the enclosure's, adds a capability, device or security
  option other than `no-new-privileges`, names a runtime other than `runc`, or binds a path outside the working folder,
  and a network driver other than `bridge`; see Security. A `-v` bind's missing source in
  the working folder is created as the agent's user and group, as Docker creates it; a
  `--mount` bind of a missing source is refused, as Docker refuses it. The inner daemon
  no longer reads the image's `/etc/docker/daemon.json`.
- Set `SessionSpec.Docker` on each join that needs a Docker daemon, the build join
  included. Before this change every session in a run whose image has Docker got one;
  now a session without `Docker` gets none, also in such a run, and its agent has no
  capability. Under `sysbox-runc`, with or without Docker, the agent's container of a
  session without `Docker`, After's, the setup container and each setup command start
  as the enclosure's root, and the helper's nest, with the new `--no-daemon`, drops
  every capability, the bounding set included, and becomes the wall's user:
  `sysbox-runc` ignores `--cap-drop ALL` and gives a container the full bounding set.
  A Docker wall under `sysbox-runc` now needs `NestArgs`, also without Docker. `Join` refuses `Docker` in a
  run whose image has no Docker before the join request, `image_without_docker` with
  the image as its name, and writes nothing. `dev.qory.session.started` has `docker:
  true` only for a session with `Docker`.
- Stop closing a read run with `read_needs_no_nested_docker`: a read session without
  `SessionSpec.Docker` gets no daemon. The close and the gateway now take the code as any
  starter's reason, `failed` before or after a join. `event.ReasonReadNeedsNoNestedDocker`
  stays for callers that still name it.
- Give a wall's `ExecSetup` and `RemoveSetup` the setup's name, `""` for the first setup.
- Send `push_refs` in place of `push_ref` on an `apply` item: 1 to 64 full branch refs,
  none twice, each in the form `push_ref` had. A git push passes when each of its ref
  commands names a listed ref; one other ref gets the whole push `403`, whose first line
  is now `qory: push only the refs of the push credential.` `push_ref` is gone: the run
  configuration and the sealed plaintext refuse it, and an adapter's answer that has it
  fails `credential.schema.json`, so the run does not start. A gateway built before this
  change refuses `push_refs` with `run_configuration_invalid`. In Go,
  `server.Apply.PushRefs` and `sealed.Apply.PushRefs` replace `PushRef`.
- Expect `methods` on an `apply` item of an adapter's answer to take effect: the
  gateway sets the item's token only on the methods it lists. Before this change the
  gateway ignored `methods`. A list that is empty, has a method twice, or has a method
  in lower case or outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and
  `OPTIONS` now fails `credential.schema.json`, and the run does not start.

- Read `session` in the query of each run API request that Qory Apiary gets,
  `?session=<n>`: the number of the session that sent it, `0` for none, which the
  signature covers as part of the target. The run's forwarder sets `Qory-Session` on
  each run API request when it reads the head, in place of any the program sent, so a
  push that waits while the next session starts keeps the session that sent it. Host
  work sends the run's last session whose join the gateway answered `200`. The gateway
  answers `400` `bad_request` to a request without one `Qory-Session` of `0` or of such a
  session, and signs nothing. `server.Client.RunAPI` takes the session. Behind a wall,
  every session of a run with a run API gets a proxy password, apart from a build
  session (`session.SessionSpec.Build`), and the forwarder reads
  one request per connection. Behind a wall a request that no running session sent
  reaches neither the gateway nor Qory Apiary: the forwarder answers it `403`
  `run_api_no_session`, so `0` comes only from host work before the first session. A
  plain request to the run API through `Run.HostProxy`, the push proxy, the stack proxy
  or the engine proxy gets the same `403` from that forwarder, recorded as a refused
  `dev.qory.run.egress`: host work sends run API requests through `Run.RunAPI`'s client.
  As in a run with a check, this touches only plain HTTP
  through the forwarder: keep-alive ends, the head limits apply, and a sender that ends
  its side of the connection before the reply gets no reply. HTTPS goes through
  `CONNECT` and does not change. `fixtures/known-answers/signatures.json` has a new
  known answer, a run API `POST` that session 3 sent.
- Read `mask.Shape.Name` as the shape's id, such as `github-personal-access-token`, and
  `mask.Shape.Alphabet` as ranges and single characters, such as `A-Za-z0-9`: before,
  `Name` was a phrase and `Alphabet` listed each character. `Shape` has the JSON tags of
  `key-shapes.json`.
- Pass `mask.Masker.Scan` the last bytes of the stream right before the bytes it scans,
  at most 6 of them read, and none for the first bytes: `Scan(dst, b, covered, before,
  final)`. A shape with `word_start` checks whether they end in a byte or an escape
  that a find may follow.
- Write the member names of Qory Apiary's attach, registration, model-keys and
  run-outcome answers, and of the configuration, in the case their schemas have them.
  Forager reads them by exact case: at the root of one, a member in another case, such
  as `WORKSPACES` in a configuration, sets nothing. In an object whose schema allows no
  other member, such as a configuration's `events`, it fails the document, as before.
  The reference receiver reads the events of a batch by exact case too: `SUBJECT` does
  not set `subject`, and an event without `subject` is `400` `invalid_request`.
- Rename a variable to `AGENT_<name>` for the agent: walled agents get no other server,
  `--env` or `wall.env` value. The agent's container gets `AGENT_X` as `X`; the setup
  container gets each name without the prefix under that name and each `AGENT_X` as
  `X`, not as `AGENT_X`, and a value of `X` wins there. The server's `QORY_RUN_SYSTEM`
  and `QORY_RUN_REPOSITORIES` reach both containers as they are. Fill `SetupSpec.Env`
  from the new `(*session.Run).SetupEnv`; `AgentEnv` returns the agent's set.
  `dev.qory.run.policy_applied` records the name as passed in `given` and the loss
  reason `not_agent`. Unwalled runs are unchanged.
- Allow in the policy each host that a Node program reaches in a run with no wall: its
  fetch and https requests go through the run's proxy, where before they connected
  directly. In enforce mode, a host that the policy does not list now gets `403`.
- Rename `model_credential`: in a run configuration and in the run answer it is
  `default_model_provider_credential_name`, and in a join request and a join answer it
  is `model_provider_credential_name`. The Go fields follow:
  `server.RunConfiguration` and `server.LinkRunAnswer` have
  `DefaultModelProviderCredentialName`, and `server.LinkJoinRequest`,
  `server.LinkJoinAnswer` and `session.SessionSpec` have `ModelProviderCredentialName`.
  The gateway writes `model_provider_credential_name` to `joins.jsonl`. The old name is
  not read: a join request with `model_credential` is `invalid_request`, and a run
  configuration with it has no default model provider credential, so one with two or
  more model keys is `run_configuration_invalid`.
- Remove `chosen` from a run configuration's API credentials: the schema refuses a key
  with it, `run_configuration_invalid`, and `server.RunCredential` has no `Chosen`.
  When the active key goes into cooldown, the gateway makes active a key with no known
  reset first, then the key with the closest reset, and among equals the first by the
  order.
- Read "default model provider credential" where the docs and texts said "start key",
  and "local model provider credential" where they said "a model key of the machine's",
  a model key written in `forager.yaml`.
- Read an agent place in `runtimes.json` as one of `frontmatter` and `toml`: a
  composer that reads `frontmatter` alone finds no agent place in Codex's entry,
  `{toml: model}` for an agent's model id and `{toml: model_reasoning_effort}` for an
  agent's effort value.
- Give each API credential of a run configuration `group`, the public id of the provider
  of the run's model choice (its `con_` id): an API credential without it, and a host
  credential with it, fail the schema. The API credentials with one `group` value are
  one key group, and a run can have several. Give the keys of one group one `format`,
  `endpoint` and `auth`: for others, `server.CheckCredentials` returns
  `run_configuration_invalid`, such as `Give all keys of a key group the same format,
  endpoint and auth.` with the two credentials and the group on a second line.
  `server.KeyGroupDiffers` returns the member in which two keys differ. The run answer's
  `credential_hosts` entries of an API credential from the server have `group`
  (`server.LinkCredentialHosts.Group`), and `link.GroupPlaceholder` returns a key's
  placeholder: that of its group's first key in that list. A session sets the runtime's
  key variable to it. A run configuration still has at most 6 API credentials, across
  every group, and a seventh in a document built in Go fails `server.CheckCredentials`
  too: `Remove API credentials until the run has 6 at most.` A separate gateway's
  `model-key-limit` lists each key group that passed, by its `group` value, with the
  stop's reason, as JSON.
- Read `model.endpoint` of a runtime in `runtimes.json` as one of `variable` and
  `setting`: a descriptor's endpoint may be a setting, such as
  `model_providers.qory.base_url`, and then has no `variable`. Read `resume` of a
  runtime, `{prefix, path}`, where `path` may have `*`, which matches inside one path
  name; it is absent for a runtime with no resume. A `prefix` may be absolute, or start
  with `${<home_var>}/`, such as Codex's `${CODEX_HOME}/sessions/`, which stands for any
  absolute path with no `.` or `..` name: a transcript's `path` is then absolute. Read
  `config` of a runtime, `{flag, fixed}`, the flag and the keys of the settings the
  session passes, and refuse a run whose arguments set one of them; it is absent for a
  runtime with no config.
- Write each path of an API credential's `paths`, and of a host credential's `apply`
  items, without a part the proxy denies in a request's path: a `.` or `..` segment,
  such as `/a/../b`, an empty segment, a backslash, or an encoded slash, backslash, dot
  or percent sign. A segment counts by its part before its first `;` or `%3B`, so
  `/a/..;/b` and `/a/;x/b` are refused. `server.CheckCredentials` refuses such a path
  with `run_configuration_invalid`, and `policy.UnclearPath` reports it, since the
  proxy denies every request path with one. In a run configuration not read from
  bytes, it also refuses what the schema refuses in one that is: an `account_header`
  without `account_claim`, the reverse, either without `oauth`, and an
  `account_header` that `server.ReservedHeader` reports or that is `Authorization`.
- Expect `model_key_switch` and `model_key_unauthorized` to be reserved codes of
  `dev.qory.run.exited`. A run's starter's outcome reason that is either code is
  dropped, its outcome kept, as for every reserved code. Close a run whose last session
  ended with `model_key_switch` `paused`, and one whose last session ended with
  `model_key_unauthorized` `failed`: `(*session.Run).Close` returns an error, and the
  gateway returns `400` `invalid_request` to a batch, for either code with another
  state, in a run with no join, or after a last session that ended otherwise.
- Read `mount_target_conflict` as a code of `dev.qory.run.refused` and of a refused
  join's `dev.qory.session.exited`: two mounts at one place inside, a mount's `Target`
  that overlaps the workspace or the session's directory, or a symbolic link on the
  way to a place inside another.
- A Qory Apiary built before this change returns `400` `invalid_request` for
  `unauthorized` in the secrets request and in the model keys report, a member its
  schema does not define: the renewal of a model key after a `401` then fails, so the
  key stays out of use, and the gateway's model keys reports are dropped while a key is
  out.
- A session built before this change keeps only `model_key_limit` from `stop`, so under
  a gateway of this change its runtime keeps running after `model_key_switch` or
  `model_key_unauthorized`.
- A gateway built before this change ends a run `batch_refused` for a join refused with
  `mount_target_conflict`, and fails a run with `run_configuration_invalid` when the run
  configuration's API credential has `paths`, `account_header` or `account_claim`.
- A gateway built before this change returns `405` to the link's host calls, `POST
  <run.url>/<run_id>/next-session`, `POST <run.url>/<run_id>/pushed-commits` and `POST
  <run.url>/<run_id>/findings`, and `400` to `GET <run.url>/<run_id>/findings`,
  `invalid_request` on the local link and `run_key_invalid` on the one address: run
  `Run.NextSession`, `Run.PushedCommits`, `Run.PostFindings` and `Run.Findings` against a
  gateway of this change.
- A gateway built before this change fails a run whose run configuration has a
  credential with `purpose: push` with `run_configuration_invalid`, and reads a
  `QORY-PUSH` connection on its one address as a request of the link's HTTP. A schema
  built before this change fails `channel: push` in `dev.qory.run.egress` and `purpose:
  push` in `dev.qory.run.policy_applied`; its link-run-answer schema accepts
  `push_proxy_secret`.
- Send `push_ref` on the apply item of a credential that pushes, such as
  `refs/heads/qory/wi_01`: from this change the gateway returns `403` for every git push
  through an item without it, and through a credential the machine defines with `env` or
  `file`, which has none; an adapter may answer `push_ref` on an item. A gateway built
  before this change fails a run whose run configuration has `push_ref` with
  `run_configuration_invalid`, and reads a `{}` segment as the characters `{}`, so a
  path with one matches no request.
- Read `after` as a step kind, and `reason` on `dev.qory.run.step_exited`: a gateway
  built before this change answers a batch that has them with `400`.
- Update a separate gateway before the sessions: a container step stopped for disk space
  ends with the new `reason` `out_of_disk` on `dev.qory.run.step_exited`, where before it
  was `timeout`. An older gateway answers that batch with `400` and ends the run `failed`
  with `batch_refused`. Then copy the updated
  `contracts/forager/v1/events/run.step_exited.schema.json`. In Go, read
  `StepResult.OutOfDisk` for such a stop: `StepResult.TimedOut` is now false there.
- Read `merge` as a step kind: a gateway built before this change answers a batch that
  has a `merge` step with `400` and ends the run `failed` with `batch_refused`, so
  update a separate gateway first.
- Update a separate gateway before a run sends a `commit` step: an older gateway answers
  that batch with `400` and ends the run `failed` with `batch_refused`. Then copy the
  updated `contracts/forager/v1/events/run.step_started.schema.json`.
- Update a separate gateway before a run sends `started_at` on
  `dev.qory.run.step_started`: an older gateway answers that batch with `400` and ends
  the run `failed` with `batch_refused`. Then copy the updated
  `contracts/forager/v1/events/run.step_started.schema.json`.
- Update a separate gateway before a run sends `qory_version` on
  `dev.qory.run.started`: an older gateway answers that batch with `400` and ends the
  run `failed` with `batch_refused`. Then copy the updated
  `contracts/forager/v1/events/run.started.schema.json` and
  `contracts/forager/v1/events/run.registered.schema.json`.
- Remove a stray `{` or `}` from the paths of `egress.paths`, of a credential's `paths`,
  of an apply item's `paths` and of an API credential's `paths`: a `{` or `}` outside a
  segment written exactly `{}` fails validation from this change, where before it was a
  character of the path.
- Delete `runtime_version` from each runtime descriptor of yours: the descriptor schema
  now fails on it, so `descriptor.Parse` returns an error for a descriptor that has it.
  The version comes from `SessionSpec.RuntimeInstall.Version`.
- A gateway built before this change fails a run with `run_configuration_invalid` when
  the run configuration's API credential has `resets_at`, `schedule_resets_at` or
  `pause_for_s`, and ignores the run configuration's `resume`. It also ends a run `batch_refused` for a batch with
  `dev.qory.session.transcript`, or with `model_key_limit` as the reason of
  `dev.qory.session.exited` or `dev.qory.run.exited`. When Qory Apiary sends
  no `pause_for_s`, each key has the default cooldown in the next entry.
- Send `pause_for_s` on a key of a key group to set its cooldown after a limit refusal
  with no reset. A key without it has a cooldown of 60 seconds for an API key, and of
  3600 seconds for a subscription, a key whose `auth` has `oauth`. A `pause_for_s` of 0
  fails the run with `run_configuration_invalid`. A run configuration has at most 6 API
  credentials.
- A gateway built before this change fails a run whose API credential has
  `use_up_to_percent` and `use_up_to_windows` with `run_configuration_invalid`, because
  the API credential has `additionalProperties: false`. Send both or neither: a `use_up_to_percent` outside 1
  to 99, or one of the two without the other, is `run_configuration_invalid` too. Send
  the windows of the provider's catalogue entry, and `cooldown_until`, the window's
  reset, for a key whose stored use is at or above its percentage at the claim.
- Send the key group in the order that breaks ties: the keys out of cooldown at the
  claim, then the keys in cooldown, each with `cooldown_until`; in each part the
  provider's default key in Qory Apiary first, then the others by when they were
  added. The run starts on the key in `default_model_provider_credential_name`, which
  can be another key than the provider's default key in Qory Apiary. When the
  active key goes into cooldown, the gateway makes active a key with no known reset
  first, ties broken by the order the server sent, then the key with the closest reset.
  A default model provider credential in cooldown is `run_configuration_invalid`.
- Read `paused`, a state of `dev.qory.run.exited` and `dev.qory.session.exited`, always
  with `model_key_limit`, as a pause of the run, not as a person's cancel: the run's work
  is kept, and a continuation of the run can resume its runtime session.
- Deploy the gateway before the sessions that use it: a session's batch may contain
  `image_access_denied`, `image_rate_limited` and `image_registry_unreachable` as the
  `code` of `dev.qory.run.refused` and the `reason` of `dev.qory.session.exited` and
  `dev.qory.run.exited`. A gateway built before this change returns 400 to such a batch
  and ends the run `batch_refused`. A gateway with this change accepts the batches
  of older sessions. Qory Apiary reads the three codes in `reason` of
  `dev.qory.run.exited` as it reads `image_missing`.
- Accept `dev.qory.run.egress_ended` where you check event types against a list: the
  gateway writes it in every run with a connection.
- Remove `session`, `line`, `truncated` and `summary` from the `data` of a descriptor's
  rules: the descriptor schema refuses a rule that maps one, since the session sets them.
- Read `runtime_version` of `dev.qory.session.started` as the version of the runtime the
  caller installed, `SessionSpec.RuntimeInstall.Version`, such as `2.1.320`. It is
  absent for a session without `RuntimeInstall`: a session with no runtime, and one of
  a runtime without `install_required`, such as Codex, that starts from the image.
  Before, it was the version the runtime's descriptor expected, and absent for a bare
  runtime.
- Expect `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` in every Claude Code launch,
  walled or not: the Claude Code descriptor's `fixed` sets it. A value of it from the
  server, `--env`, `wall.env`, a harness default or the environment the run inherits
  no longer applies. `dev.qory.run.policy_applied` lists the values that lost,
  and why, by the rules in the contract's README, §Variables, The record of the
  variables. In a launch with a forwarder, the run's copy of the `--settings` file sets
  the variable in its `env` too, and Claude Code applies that `env` over a workspace's
  `.claude/settings.json` and `.claude/settings.local.json`, so neither can set it
  empty. A launch without a forwarder gets no `--settings` copy.
  With it, Claude Code 2.1.316 sends no log lines to Datadog, does not call
  `/api/claude_cli/bootstrap`, and makes no other request that its
  environment-variable reference lists as nonessential. A run of 2.1.316 without it,
  behind a wall in observe mode, connected to `http-intake.logs.us5.datadoghq.com`.
- Expect `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1` in every Claude Code
  launch as well: the Claude Code descriptor's `fixed` sets it, in the launch and in the
  `--settings` copy, as it sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`. With it, an
  interactive Claude Code 2.1.316 does not auto-install the official plugin marketplace,
  so it makes neither request of the install: the fetch from `downloads.claude.ai` and
  the clone from `github.com` when that fetch fails. A marketplace already installed in
  the home still refreshes from `downloads.claude.ai`. With
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` set and `FORCE_AUTOUPDATE_PLUGINS` unset,
  it refreshes only when a command asks for it, run by the agent or by a person:
  `claude plugin marketplace update`, `claude plugin update`, or **Update** in the
  `/plugin` menu. `FORCE_AUTOUPDATE_PLUGINS` turns on the background refresh again, and
  the refreshes for a plugin missing from the marketplace's cached catalog: when that
  plugin is installed, and at start when it is enabled. An interactive run of 2.1.316
  without `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL`, behind a wall in
  observe mode, connected to `downloads.claude.ai`.
- Expect `CLAUDE_CODE_MAX_RETRIES=15` in every Claude Code launch, walled or not: the
  Claude Code descriptor's `fixed` sets it, in the launch and in the `--settings` copy,
  as it sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, and `runtimes.json` lists it. A
  value of it from the server, `--env`, `wall.env`, a harness default or the
  environment the run inherits no longer applies. Claude Code retries a failed API
  request up to 15 times, up from its default of 10, so a run goes on through a longer
  outage of its proxy, such as a separate gateway's restart: in a direct test, Claude
  Code with 15 went on through an outage of 300 s.
- Set the model or effort of a walled run another way than `CLAUDE_CODE_SUBAGENT_EFFORT`
  or `CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL`: the Claude Code descriptor's `overrides` list
  both, so a run behind a wall leaves out their values and records each as `denied`, like
  the other overrides. Without a wall nothing changes.
- Move a model key or forge token from `wall.env`, `--env`, a harness default or the
  `env` of a `--settings` file to `gateway.credentials` in forager.yaml: a run now leaves
  its value out. The built-in deny list, `denied-variables.json`, has `model_keys`, the
  model keys' variables `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and
  `CLAUDE_CODE_OAUTH_TOKEN`, and `forge_tokens`, the forge tokens' `GH_TOKEN`,
  `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GITLAB_TOKEN`,
  `GL_TOKEN` and `BITBUCKET_TOKEN`. A run leaves out a value of one that the server,
  `--env`, `wall.env` or the harness passes, as for any denied name, and Claude Code's
  copy of the `--settings` file leaves the names out of its `env`. For a value of the
  server's the run reports `Define <NAME> as a credential in the run configuration, not
  as a variable: the run leaves out the value that the server passes, since
  denied-variables.json lists it as a forge token.` (or `a model key`), and for the
  node's sources `Remove <NAME> from <SOURCES>: the gateway gives the agent its forge
  token.`, then `Without a run key, define the token under gateway.credentials in
  forager.yaml.`; `<SOURCES>` is `wall.env`, `--env`, `the harness's defaults`, `the
  harness` or `the env of --settings`, joined with ` and `. A credential's
  placeholder may still take one, and the session still sets a model key's variable to
  its placeholder. `Run.Setup` refuses one with `Remove <NAME> from the setup's
  variables: the gateway gives the agent its forge token.`, then `Without a run key,
  define the token under gateway.credentials in forager.yaml.` (for a model key, `model
  key` and `the key`).
  `contracts.ForgeTokenNames()` and `contracts.ModelKeyNames()` return the two lists, and
  `contracts.DeniedVariables()` the whole file. In 0.7.0, a model key or a forge token
  listed in `wall.env`, `--env` or the `env` of `--settings` reached the agent.
- `receiver.Handler.Secrets` returns `[]receiver.Value` in place of `[][]byte`: make
  each with `receiver.NewValue(b)`, and set its `ExpiresAt` and `Apply`. A Value prints
  none of its bytes, also as a field of a struct printed by reflection. The hook is
  handed the names the request lists: at a renewal, the entries that are due. Before,
  it returned the bytes alone, for every entry.
- Write a run configuration's host credential with `apply` items, each `{hosts, scheme,
  username, header, paths}`, in place of its `hosts`, `paths` and `auth`.
  `server.RunCredential` has `Apply`, a list of `server.Apply`, in place of `Hosts` and
  `Paths`. Before, a host credential had one set of hosts with one `auth`; Forager
  refuses that shape.
- `accesskey.ContainsSecret` catches a run code, `qecr_` in any case, as it catches an
  access key secret, `qak_`, and a run key, `qrk_`. Forager refuses a run code where it
  refuses the other two, such as in a pin, a name or a built image, and sends and prints
  `(a name that contains a run code)` or `(a value that contains a run code)` in place
  of a name or a value that contains one. `accesskey.SecretInDocument` returns
  `accesskey.ErrRunCodeInDocument` for a document that contains a run code and neither
  of the others; `errors.Is` reports it as `accesskey.ErrSecretInDocument`. The event
  schemas accept both phrases. Before, a run code passed as any other value.
- `accesskey.ContainsSecret` catches an enrolment code, `qecn_`, `qecp_`, `qecg_`,
  `qeci_` or `qecd_` in any case, as it catches `qak_`, `qrk_` and `qecr_`. Forager refuses an
  enrolment code where it refuses the other three, such as in a pin, a name or a built
  image, and sends and prints `(a name that contains an enrolment code)` or `(a value
  that contains an enrolment code)` in place of a name or a value that contains one.
  `accesskey.SecretInDocument` returns `accesskey.ErrEnrolmentCodeInDocument` for a
  document that contains an enrolment code and none of the others; `errors.Is` reports
  it as `accesskey.ErrSecretInDocument`. The event schemas accept both phrases. The
  errors of a malformed enrolment code and of a `run.url` with a secret start with
  their fix, and the error of a built image with a secret's prefix lists `qak_, qrk_ or
  qec[npgidr]_`. Before, an enrolment code passed as any other value.
- A configuration document whose `run.url` contains `qak_` or `qrk_` in any case is
  refused: `server.Client.Discover` returns a `*server.DocumentError`, and no run
  starts. Before, the document was read and `run.policy_applied` sent `run.url` as it
  was.
- Set `HOME` in the image, as `ENV HOME`, if a run set it through the server's
  variables, `--env`, `wall.env` or the harness's defaults: the session now leaves that
  value out. A run that set `NODE_OPTIONS`, `LD_PRELOAD` or `BASH_ENV` that way gets
  no value for them from those sources either, and a sealed credential needs another
  placeholder than one of the four.
- Return an empty digest from a `receiver.Handler.RunConfiguration` hook, or `sha256=`
  and the lower-case hex SHA-256 of the document's bytes. The reference receiver
  computes the digest itself. For any other digest from the hook, it answers a signed
  `500` in place of the registration's, the attach's or the reload's answer, and no
  digest on a batch's answer. Before, the receiver served the hook's digest as it was.
- A walled run whose gateway holds credentials for it, and whose runtime's descriptor
  lists model keys in `model.keys`, needs a model key: without a model key from
  Qory Apiary or forager.yaml, and without a value of a model key's variable from the
  run, the machine, the harness, the runtime's preparation or what the run inherits, it
  is `model_key_missing`. A setup whose walled Claude Code run has only a forge
  credential and finds its model key in a mount, the image, its settings or a login
  inside the run now stops: pass the key in the machine's variables, or define a model
  key in forager.yaml. A run whose run answer has no `credential_hosts` starts as
  before.
- Rewrite a forager.yaml model credential as a model key: replace `hosts`, `paths` and
  `placeholders` with `format` and `endpoint`, such as `{env: MODEL_API_KEY, format:
  anthropic-messages, endpoint: https://api.anthropic.com, auth: {scheme: bearer,
  oauth: true}}`. A credential without `format` whose `placeholders` list a variable the
  runtime reads a model key from, such as `ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN`, now stops the run, `run_configuration_invalid`.
- A placeholder of the machine's credentials or tools that the runtime's descriptor
  denies, lists in its model `overrides` or reads its model endpoint from, such as
  `CLAUDE_CONFIG_DIR` or `ANTHROPIC_MODEL` for Claude Code, now stops the run,
  `run_configuration_invalid`, and so does a tool's placeholder in a variable the
  runtime reads a model key from, such as `ANTHROPIC_API_KEY`. Remove the placeholder
  from forager.yaml.
- `runtimes.json`: the claude runtime's `reserves`, `declares` and `one_of` are `[]`,
  and its `model` has `keys`, the three variables Claude Code reads a model key from:
  `ANTHROPIC_API_KEY` for the header `x-api-key`, `ANTHROPIC_AUTH_TOKEN` for a bearer,
  and `CLAUDE_CODE_OAUTH_TOKEN` for a bearer with `oauth`. A server that offered a
  runtime's declarations to choose a model key reads `model.keys` instead.
- `dev.qory.run.refused` and the link's batches take the code `model_key_missing`, and
  the session's `dev.qory.run.policy_applied` may have `credential_variables`. A
  separate gateway older than the session refuses both: upgrade the gateway first.
- A run without a wall whose policy selects credentials now starts, and the gateway
  sets the credentials: before, it was `wall_required`. The agent's environment gets
  each credential's placeholder, and the run trusts the gateway through `ca-bundle.pem`
  in the run directory (Session, Added). A run without a wall on a machine with none of
  `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
  `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem` now stops when the gateway gives it
  an authority: install a CA bundle at one of those paths. Without a wall, the agent
  can read every credential the machine already holds; run a brokered run on a machine
  that holds none.
- A run without a wall whose gateway holds credentials for it now gets the rules a
  walled run gets: the default model provider credential's variable and endpoint, the
  endpoint rule and `credential_variables` in `dev.qory.run.policy_applied`. A Claude
  Code run without a wall and without a model key starts, and Claude Code can use the
  machine's Claude login.
- The runtime hook's events are `dev.qory.runtime.*`, such as
  `dev.qory.runtime.tool_started`, with their schemas at
  `events/runtime.*.schema.json`; before, they were `dev.qory.session.*`, at
  `events/session.*.schema.json`. Rename the types a receiver, a configuration's
  `events.types` or a descriptor of yours lists; an event with an old name fails
  validation against the schemas. The data of each event is unchanged.
- Take a session's runtime members from `dev.qory.session.started`, not
  `dev.qory.run.started`: `runtime`, `runtime_version`, `command`, `args`, `dir`,
  `interactive`, `terminal`, `image`, `image_name`, `container_runtime`, `docker` and
  `setup_commands`, which replaces `preparation`. `dev.qory.run.started` keeps `opened_by`,
  `forager_version`, `host`, `wall`, `labels` and `about`, and requires only the first
  two. Its `opened_by` is `run`; a `dev.qory.run.started` with `opened_by: "session"`
  fails validation, and a link batch with one is `400` `invalid_request`.
- Send `passes` in each join request, not in the run request: a run request with
  `passes` fails validation against `link-run-request.schema.json`, and the gateway
  answers it `400` `invalid_request`. The gateway checks a join's `passes` against the
  run's placeholders: a conflict fails that join, `403` `placeholder_conflict`, and the
  run stays open. A reload is checked against the union of the `passes` of the open
  joins, those the gateway answered `200` and has no `dev.qory.session.exited` of.
- Read how a session ended from its `dev.qory.session.exited`, and how the run ended
  from `dev.qory.run.exited`, which the close writes once, with the caller's outcome.
  The run's `exit_code` is the last session's, `124` at the run's time limit, or `-1`
  when no session ran, and its `duration_ms` counts from `dev.qory.run.started`, the
  host work included. A link batch's `dev.qory.run.exited` with `timeout` and an exit
  code other than `124` is `400` `invalid_request`.
- Show the reason `no_session` of a `dev.qory.run.exited`, `failed` with `exit_code`
  `-1`: a run closed with no session and no reason after its host work failed. A
  starter's reason `no_session` is dropped, as any reserved code is.
- Expect several `dev.qory.run.policy_applied` per run: one at the open with an empty
  `variables`, one per session with that session's `variables`,
  `credential_variables` and `harness_hosts`, and one per reload.
- Expect `dev.qory.run.log` with `stream: stderr` and `dev.qory.run.egress` before the
  first `dev.qory.session.started`: the run's host work, such as a fetch or a compose.
- Read `elapsed_seconds` of `dev.qory.run.heartbeat` as seconds since the open's
  discovery of its gateway's link.
- Set the URL of each gateway that a run key goes to, such as `receiver.Gateway.URL`,
  to `https://`, a host and an optional port, such as `https://gateway.example:8443`.
  `runkey.Parse`, `runkey.Verify` and `Key.Sign` refuse a run key whose `gateway_url`
  has a path, a query, user information, an underscore, a trailing dot or port 0, so
  Sign makes no run key and a run with such a run key does not start. Before, they
  accepted an underscore, a trailing dot and port 0.
- On a machine with `OpenSpec.EngineProxy`, pull each image the machine defines, the
  relay's and every entry of `OpenSpec.Images`, before you set the engine's proxy
  setting. The session sets `wall.Request.NeverPull`, and the Docker wall then creates
  the relay and every container of the run's image with `--pull=never`, so the Docker
  wall starts no pull outside the run's `image` step, where another run's forwarder and
  token could carry the pull. A run whose image the engine does not have fails with "Pull the
  image on this machine before you set the engine proxy: …". Before, the engine pulled a
  missing image the machine defines when the wall created its container.
- Read the wall's relay token as a hop token on one machine too: the relay opens each
  connection to the run's forwarder with a token that the forwarder checks and replaces
  with the run's proxy secret, so the proxy secret no longer reaches the relay's
  environment file. A wall adapter reads `wall.Launch.ProxyToken` as before.

#### Added

- `Run.AppEnded`: whether the app of `Run.StartApp` ended after its port opened, and
  how. It returns nil while the app runs, else an `AppEnd` with `ExitCode`, `Signal` and
  `OOMKilled`. Call it between steps. An app that is still ending counts as running:
  after a step that failed, run the step again, then call `AppEnded` again.
- The run's certificate in the image's trust stores: behind `docker`, for a run with an
  authority, the wall binds a copy of each trust store's file in the image, with the
  run's certificate added, read-only over the file, in the agent's, After's, the setup,
  the step and the app containers. `contracts/forager/v1/trust-stores.json` lists the stores
  as data, a `path` or a `variable` with the encoding `pem`: the four files that
  `wall.BundleFiles()` returns, in the same order, and the variables of
  `wall.DefaultCAEnv`. `wall.Docker.CATrust` adds a deployment's entries, of type
  `wall.TrustStore`; `qory` is to set it from `wall.ca_trust`. The wall leaves a store
  as the image has it when the wall's user cannot read the file, can write it or can
  rename a folder on the way to it, and when a mount of the container is at the file,
  above it or below it; see the contract README, §The wall, for every rule.
  `/qory/ca-bundle.pem` is the image's bundle, then the run's certificate, which is
  always its last PEM block.
- `fault` on `dev.qory.run.exited`: the harness module that wrote the fault on which
  qory closed the run, `module`, 1 to 64 characters, and `from`, `qory` or `workspace`,
  as integrations' `contracts/run/v1/outcome.schema.json` has it. The close writes it
  when its caller closes the run with `(*session.Run).CloseWithFault` and a
  `session.Fault`, and refuses a fault the schema refuses. `fault`, `fault/module` and
  `fault/from` are in its `must_understand` pattern.
- Session secrets: a run configuration's `session_secrets` lists the names of values
  the agent's process reads from its environment, such as a signing key; the server
  stores the values. The secrets request carries `session_secrets` beside
  `credentials`, or alone, when the run starts; the sealed plaintext has the pair
  `session_secrets` and `session_values`, whose values may have line breaks; the run
  answer has `session_secrets`, and the reload answer never does. A walled run's agent
  and setup container get each value under its name, with no `AGENT_` rule, above
  every source but the fixed names; the build session gets none. The run's masker
  masks each value of 8 characters or more, and `policy_applied` records the name with
  `from: "secret"`. Variables and session secrets together have 128 names at most.
  In Go: `server.RunConfiguration.SessionSecrets`, `server.CheckSessionSecrets`,
  `server.MaxRunNames`, `server.SecretsRequest.SessionSecrets`,
  `server.LinkRunAnswer.SessionSecrets` and `SessionValues`, `sealed.OpenSession`,
  `sealed.PlaintextSession`, `sealed.MaxSessionSecrets`, `sealed.Sealing.SessionValues`,
  `sealed.Values.Session` and `SessionSecrets`, `receiver.Handler.SessionSecrets`, and
  `session.Run.SessionSecrets`, the names alone, sorted.
- `mask.MaxShapeSize`, 4096: the most `Min` and `Max` of a key shape, which
  `mask.MaxSecretSize` was.
- The Docker wall passes a value with a line break, such as a key or a certificate, to
  the agent's container, After's, the setup container's commands and the app container.
  Such values go to a second file, mode `0600`, beside the `--env-file`, bound read-only
  at `/qory/env-lines`, and `wall.Nest` with `--env-lines` sets them before the command
  starts. Such a value needs `NestArgs` and the wall's user as Forager's uid; with
  another uid, given in numbers, the wall refuses it before the container starts, and a
  user given by name is not checked. Before, the wall refused it.
- Enrolment: an access key can be a member key, `node_kind` `member` with an `mb_` id,
  enrolled with a `qecm_` code, `accesskey.CodePrefixMember`. Forager catches and
  phrases `qecm_` as it does the other enrolment codes, and the error of a malformed
  code or of a built image with a secret's prefix lists `qec[npgidmr]_`.
- `StepSpec.Env`: the values of `Run.SetupEnv` that a step's command gets, `NAME=value`.
  Before the step starts, `RunStep` refuses them as `Setup` refuses `SetupSpec.Env`, and
  also refuses an entry that is not `NAME=value`, a value with a line break, a value that
  is not UTF-8 text, and a value it cannot mask: more than 16384 bytes, or past
  `mask.MaxSecrets` values. It masks each value that is not empty in the step's lines,
  `StepResult.Output` and the error of `RunStep`, with the run's secrets, so a value
  that contains one is masked whole.
- `mask.Masker.Clone`: a copy of a masker's finds and shapes, to which values can be
  added without changing the masker.
- `mask.Masker.HasSecret`: whether a text contains a secret of the masker, in any form it
  looks for. `mask.Masker.AddVariable` adds a variable's value, masked as `AddSecret` masks
  it, which `HasSecret` finds only when the variable's name has a word such as `KEY`,
  `TOKEN`, `SECRET` or `PASSWORD`, or when the value was added as a secret too. The run adds
  the server's variables with it; what the run masks stays the same.
- `Run.StartApp` and `Run.RemoveApp`, experimental: the app container, which runs the
  app of a pass in a run whose image has Docker, between sessions, at `qory-app:<port>`
  for the steps. Before the app's files are copied in, its daemon pulls the images of
  `AppSpec.Pull` on the hosts of the run's credentials with those credentials, then
  starts again; the relay starts again too, and the daemon pulls the other images with
  the unprivileged mark, as a step does. The start is one step of the new kind `app`. A join,
  a setup without `Unprivileged` and a switch of the image are refused while the app
  container runs, and `StartApp` is refused while a setup container runs. `wall.Nest`
  takes `--hold`, `--own` and `--pull` in place of `--dir` or `--no-daemon`, for the app
  container, whose daemon has no filter, and `--wait`, `--dial` and `--pull` alone for
  the wall's `docker exec`.
- `SessionSpec.AfterResultExit`: an exit status of After that ends the after step
  `succeeded`, such as the status of a test suite whose tests fail. `exit_code` keeps
  the status. It is 1 to 255 but 125, 126 and 127, and only with After; 0 means none.
- `OpenSpec.ImagePrefixes` and the run request's `images.prefixes`: allowed prefixes
  of images by reference, each with the runtime and nested Docker an image under it
  starts with, such as `{prefix: registry.example/org/, runtime: sysbox-runc, docker:
  true}`. `ImagesAllow` and `images.allow` keep their type. The longest entry of either
  list that covers a reference decides; an entry with no runtime starts its images under
  the default's runtime with no nested Docker, as before. Open refuses `docker` without a
  runtime, a prefix of `ImagePrefixes` that is in `ImagesAllow` or twice in
  `ImagePrefixes`, and a list without a default.
- `Run.SessionEnvPath()`: each join writes the runtime's environment to one JSON
  file of strings, mode `0600`, before the runtime starts. Behind a wall it is
  `/qory/session-env.json`, read-only, with the image's `ENV`. Without a wall it is
  `session-env.json` in the run directory, which the close removes.
  `wall.Launch.Unset` names the variables the helper unsets, and the file leaves them
  out.
- Start a further setup after a join with `session.SetupSpec.Name`, join it with `SessionSpec.SetupName` and remove it with `Run.RemoveFurtherSetup`; limit any setup with `SetupSpec.Timeout`.
- `outputs` on `dev.qory.run.exited`, only with the reason `outputs_invalid`: the names
  of the outputs that failed qory's check, 1 to 32. The close writes them when its
  caller closes the run with `(*session.Run).CloseWithOutputs`. The run outcome
  (`server.Outcome.Outputs`), the batch answer's `end` (`server.ServerEnd.Outputs`) and
  the `410` `stopped` carry them too, and the gateway writes them in the
  `dev.qory.run.exited` of a run that its starter's outcome ended.
- `session.OpenSpec.StartImage` and the run request's `images.start`: the name of one
  of the machine's images that a run starts in when its policy selects none, in place
  of the default. qory sets it for a building run to its machine's build image, so the
  build join has nested Docker while the image of the switch starts under the runtime
  of the machine's normal default, `OpenSpec.Image`. A policy that selects an image
  wins. The session and the gateway refuse a start image that names none of the
  machine's images, `image_unknown`. The session also refuses a start image without a
  wall. A reopened run starts in the same image: `request.json` keeps `images.start`.
- `Result.Duration`: how long the session ran, on every session that returns a result,
  the same time as `duration_ms` of its `dev.qory.session.exited`.
- `SessionSpec.Inactivity` and `Result.Inactive`: the session stops the runtime as at
  `Timeout` once nothing shows progress for that long, and sets `Inactive`. Progress is
  a transcript of the session that grows, the main one or a subagent's, any bytes of
  the runtime's output, a line of a setup command's output, and a record on the run
  socket other than the measure, such as a hook's. Zero
  means no limit. Nothing on the wire changes: the runtime's exit decides
  `dev.qory.session.exited`, with no reason, and `TimedOut` and `Cancelled` stay false.
- `resume.subagent_path` in a runtime descriptor: where the runtime writes each
  subagent's transcript, which a session with no wall measures for
  `SessionSpec.Inactivity`. Claude Code's descriptor sets
  `~/.claude/projects/{cwd_slug}/{session_id}/subagents/agent-*.jsonl`, and Codex's
  `${CODEX_HOME}/sessions/*/*/*/rollout-*.jsonl`, the rollouts of its child agents.
  Without `{session_id}`, a file created before the runtime's start does not count, and
  one that another session creates after the start counts too.
- `dev.qory.session.resume`: whether a session restored the conversation of the paused
  run its run continues, at most one per session, right before the launch starts, with
  `session` and `state`, `restored`, `not_restored` or `not_asked`. `not_restored` has
  `fix` and `cause`, the two parts of the stderr line of a failed resume, masked, at
  most 2048 characters each. `not_asked` is every session of a run whose run
  configuration has no `resume`. In a run with `resume`, a session after the one that
  tried, and a session whose join fails, write none. A session
  whose runtime has no `resume` gets `not_restored` and the two stderr lines, the
  second `Use a runtime that can resume a conversation: the runtime <name> has no
  resume`, and the next session whose runtime has `resume` tries. `event.SessionResume`,
  `event.ResumeRestored`, `event.ResumeNotRestored` and `event.ResumeNotAsked` follow.
- In `dev.qory.run.policy_applied`, a `lost` entry with `why` `not_agent` has an
  optional `with_prefix` for a value of the server, `--env` or `wall.env` whose name
  does not start with `AGENT_`: `applies`, or a value of `why`, what would happen to the
  value if the same source passed it as `AGENT_` and the name. It is absent when the
  same source passed `AGENT_` and the name too. `session.Loss.WithPrefix` and
  `session.WithPrefixApplies` follow. The revision stays 1.
- Add `steps: "read"` to a host credential so a step can download from a private
  package source, such as `npm ci` or `pip install` in a check. Without it a step gets
  no credential and the source answers `401`. On a step's connection, and an
  unprivileged setup container's, the run's proxy sets the credential only on an exact
  `GET` or `HEAD` to its hosts and paths, with no `X-HTTP-Method-Override`,
  `X-HTTP-Method` or `X-Method-Override` header. Any other method from a step to its
  hosts but `TRACE` and `TRACK`, which get `405` as on every credential's host, and a
  request with one of those headers, gets `403` with the rule
  `wall:steps-read`, first line `qory: run this from the
  session: steps send only GET or HEAD here, with no method-override header.` Every
  `apply` item needs `paths`. Store a token that can only read packages: a step can do
  everything the token allows with a `GET`. `steps` on a harness or push credential,
  on a model key, a value other than `read`, and an item without `paths` are
  `run_configuration_invalid`. A machine's credential takes `steps: read`
  (`gateway.Credential.Steps`) and needs `paths`. `dev.qory.run.policy_applied` lists
  `steps: "read"` on each use. Sessions get the credential as before. A gateway built
  before this change refuses a run configuration with `steps`
  (`run_configuration_invalid`).
- Add `methods` to an `apply` item, of a host credential or of an adapter's answer, to
  set the value on those HTTP methods alone: 1 to 7 of `GET`, `HEAD`, `POST`, `PUT`,
  `PATCH`, `DELETE` and `OPTIONS`, in upper case, none twice. Absent means every
  method, as before. The proxy compares a request's method with the list exactly. A
  request to the item's hosts and paths with another method, `get` or `PROPFIND`
  among them, gets no value from the item, and the gateway decides it as a request to
  a path that no apply item covers. The push proxy, which returns `403` for a path
  that no push item covers, sends such a request on a covered path with no value. A
  git push among them gets the branch guard's `403`, as on a path that no item
  covers. `TRACE` and `TRACK` keep their `405`. A request with an
  `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` header gets no
  value from an item with `methods`. A host that reads the method from the body, such
  as a `_method` form field, can still get another method with the value. Two items
  of one credential with the same scheme, username, header and `push_ref` that differ
  only in `methods`, as sets, may share paths, and the proxy sets the first of them
  whose methods and paths match a request; an item without `methods` and an item with
  all seven differ. Each item of an answer to the secrets request lies within one
  entry item, with its `methods` among that item's, and an item without `methods` only
  within an entry item without them. Any other answer stops the run,
  `run_configuration_invalid`, with `Tell whoever runs Qory Apiary: credential
  "forge" sets git.example on other methods`. An adapter's renewal that answers other
  methods is reported and not taken, as for other paths. `server.Apply.Methods`,
  `sealed.Apply.Methods` and `policy.SameMethods` follow. A gateway built before this
  change refuses a run configuration with `methods` (`run_configuration_invalid`), and
  an adapter's answer whose `must_understand` lists them.
- `key-shapes.json` and `key-shapes.schema.json`: the default key shapes that a masker
  replaces with `***` are a data file, which `mask.Shapes()` reads. Each shape has a
  `name`, a `prefix`, `any_case`, `blank`, an `alphabet` of ranges and single
  characters, such as `A-Za-z0-9_-`, and `min` and `max`. Beside the ten shapes of
  before, the default adds OpenAI's project, service account and admin keys (`sk-proj-`,
  `sk-svcacct-`, `sk-admin-`), Google API keys (`AIza` and 35 characters), GitLab
  personal access tokens (`glpat-`), Slack tokens (`xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`,
  `xoxs-`) and any other key that starts with `sk-` and 20 characters of
  `A-Z a-z 0-9 _ -`. A shape with `word_start` counts a find only when the prefix
  starts the text, or the byte before it is not an ASCII letter, digit or `_`, or the
  prefix follows an escape: `\` and one letter, `\` and one to four octal digits,
  `\u` and four hex digits, `\x` and two hex digits, or `%` and two hex digits. The
  shape `sk-` has it, so `task-runner-configuration` stays as it is, and `\nsk-…`,
  `\42sk-…` and `api_key%3Dsk-…` are masked. A shape's `max` is at most 256 unless
  `blank` is true or a byte of the prefix is outside the alphabet, in both cases when
  `any_case` is true, so a stream of a repeated prefix stays fast to mask.
  `docs/go.md` lists the sources. `mask.Merge(extra)` returns the default shapes and
  then a deployment's, refusing a value outside the schema's bounds, a name of a
  default shape or a name twice, and more than `mask.MaxShapes` (64) shapes. `Merge`
  reads `mask.Shape` values, so when you decode a deployment's list, refuse unknown
  members, such as with `json.Decoder.DisallowUnknownFields`, and check the list
  against the schema for a missing member. `mask.NewWith(shapes)` makes a
  masker with that list; `mask.ShapesJSON(shapes)` writes the file's form; and
  `contracts.KeyShapesFile` is the file's name. The contract stays at revision 1.
- `(*session.Run).RunStep` and `session.StepSpec`: one command of the caller's in a step
  container, a new container of the run's image on the wall's inside network, with no
  run secret, no `QORY_RUN_API`, no nested Docker daemon and no hook socket. It writes a
  step of the new kind `container` and returns a `session.StepResult` with the exit
  status, the signal, for an exit status from 129 to 192, which may also be a plain
  exit, `TimedOut`, `OOMKilled`, the first 1 MiB of the masked output and the times.
  `Close` during a step stops it. The Docker wall implements it with
  `wall.StepWrapper`, whose `Kept` lists each container whose removal failed as a
  `wall.KeptContainer` with the command that removes it, from the run's engine. A step
  container gets no helper: a program the image lacks comes in a read-only mount of
  `StepSpec.Mounts`. A mount with no `Target` below `StepSpec.Dir` is bound over the
  working folder's bind at its path, so a check's files stay read-only in a clone the
  step otherwise writes; a read-only one lies one name below `Dir`, or each folder
  between them is a mount too, else `mount_mode_conflict`. `Dir` must not lie inside
  another writable mount or be listed as one. A read-only file with more than one hard
  link is `mount_mode_conflict`; the files inside a read-only folder mount are not
  checked. Each writable mount below `Dir`, a file too, is a mount point that the step
  cannot rename, delete or replace (`EBUSY`), so a `git clean` or a checkout that
  replaces it fails. While a setup container with `Unprivileged` runs, a mount below
  `Dir` that it can write is an error: call `RemoveSetup` first. A step's `Dir` and its
  mounts below it are always shown below `/workspace`, whatever the policy sets for the
  image, so the step can rename no folder above `Dir`; a mount with a `Target` at or
  below `/workspace` is `mount_target_conflict`. `Join` returns `mount_mode_conflict`
  for such a read-only mount, as before.
- A step in a run whose policy sets its image by name sees `/workspace` too: its output
  and the paths it writes use `/workspace`, and `StepResult.Output` is not written back
  to paths of this machine. The image's files at `/workspace` are hidden during a step,
  and the Docker wall refuses an image whose `/workspace` is a symbolic link.
- `SetupSpec.Unprivileged`: a setup container with no credential and no run API, which
  steps may run beside. A join while it runs returns "Call RemoveSetup before the join:
  the setup container runs with Unprivileged."
- The unprivileged mark: while a step container or an unprivileged setup container may
  run, the run's forwarder opens the gateway's proxy with the link word
  `QORY-UNPRIVILEGED`. The proxy applies the run's allow list and records each request,
  sets no credential, and returns `403` with the rule `wall:unprivileged` for a tool's
  host and `403` `unprivileged` for the run API. The next join, or setup without
  `Unprivileged`, sets a new hop token in the forwarder and restarts the relay, so no
  connection of a step reaches the proxy unmarked.

- `QORY_SESSION`, `session.EnvSession`, in each session's environment: the number the
  gateway assigns to the session's join, counted from 1 in the run, where the gateway
  also numbers a join that it refuses; a walled run that passes it is
  `variable_reserved`.
- The agent places of an agent file of TOML, and Codex's: a descriptor's agent place,
  `model.effort.agent`, takes `toml`, a key at the top of the agent's file, in place of
  `frontmatter`, exactly one of the two; and `model.agent`, optional, is where an
  agent's model id goes, `{frontmatter}` or `{toml}` with no `values`. Codex's
  descriptor places an agent's model id in `{toml: model}` and an agent's effort value
  in `{toml: model_reasoning_effort}`, with the run's seven values, `none` to `ultra`:
  a Codex 0.167.2 agent file, such as `$CODEX_HOME/agents/reviewer.toml`, takes the
  keys of `config.toml` at its top. `runtimes.json` lists both, `runtimes.ModelPlaces`
  has `Agent`, a `*runtimes.AgentKey`, and `runtimes.AgentPlace` has `TOML`.
- `retry_after` in a link refusal, and `RetryAfter` in `accesskey.Refusal`: when Qory
  Apiary's refusal of a host call has `Retry-After` in whole seconds, such as a `429`
  `rate_limited` or a `503` `unavailable` with `Retry-After: 7`, the gateway passes
  that wait on, and `Run.NextSession`, `Run.PushedCommits`, `Run.Findings` and
  `Run.PostFindings` return a refusal whose `RetryAfter` is 7 seconds. A run that did not
  open has the same from the last answer of Qory Apiary as the run opens: to its
  registration or attach, the reload after the attach, or its secrets request.
  `server.Link.OpenRun`, and so `session.Open`, return it. The gateway's tries as a run
  opens still ignore `Retry-After`. The gateway passes a wait over 31 days,
  `server.MaxRetryAfter`, as 31 days, and passes none for `Retry-After: 0`, an HTTP date
  or any other form; `server.ReadRetryAfter` reads it.
- The findings host calls of the gateway's link, `GET <run.url>/<run_id>/findings` and
  `POST <run.url>/<run_id>/findings`, and `Run.Findings` and `Run.PostFindings`, which
  send them: a run's host work reads and writes the findings of its work item, forwarded
  unread to Qory Apiary's run endpoint, signed with the gateway's access key. A POST's
  body is at most 8 MiB and its answer 64 KiB, and a GET's answer 16 MiB. The gateway
  matches a host call's method and its path, and sends a `GET` with no body and no
  `Content-Type`. A GET findings with a body gets `400` `invalid_request`, and every
  refusal of a GET findings with a body closes the connection right after it, with none
  of the body read, on both links. A POST
  findings whose `Content-Length` is over 8 MiB gets `413` `payload_too_large` with none
  of the body counted. On the local link the gateway reads none of it; behind a separate
  gateway it reads up to 8 MiB and one byte, only to sign the `413`. Past 1 MiB, a body
  and an answer count in the gateway's 512 MiB:
  a POST findings body from its arrival, within 60 seconds, to the end of the call to Qory
  Apiary, and a GET findings answer from its arrival to the end of its write, which has 60
  seconds; behind a separate gateway, the copy of the answer that the gateway signs counts
  too. Behind a separate gateway, the body of a run that the gateway reopens is read only
  after the reopen, so it counts nothing during it. Over the 512 MiB, the gateway's refusal is `429` `rate_limited`. A run has at
  most one of each in flight, and a second one gets the same code. The gateway reads no
  body until it checks the run id, the run's end, the request's head, and whether the run
  has one in flight. Behind a separate gateway, it also checks first whether the gateway's
  close began. The body of a request that fails one of these checks counts nothing.
  Behind a separate gateway, the gateway signs its answer to a POST findings that fails
  one of these checks, such as the `413` and the `429`, over the body: the body, up to
  8 MiB and one byte, has 10 seconds to arrive, or the connection closes with no answer.
  On the one address, the signature of an answer to a POST findings covers a body up to
  8 MiB and one byte, and to any other request up to 2 MiB and one byte, as before.
  `Run.Findings` and `Run.PostFindings` return the errors of `Run.NextSession`, and for a
  body over 8 MiB `Run.PostFindings` returns an error that starts with the fix, with
  nothing sent. Read the findings before you send a POST findings again: Qory Apiary has
  no key for a repeated one, so the same raises make new findings.
  The session waits at most 6 minutes for a host call: behind a separate gateway, that
  is the time for the request's head, a reopen of the run, the body, Qory Apiary's answer
  and the answer's write, with 50 seconds for the connection.
  `server.Client.HostCall` takes the method, and a func that it reads the answer through,
  so the gateway counts the answer as it arrives. No container reaches either call: they go
  over the link alone, and the run API's route returns `404` for both (§The gateway's
  link, The host calls).
- Two host calls of the gateway's link, `POST <run.url>/<run_id>/next-session` and
  `POST <run.url>/<run_id>/pushed-commits`, and `Run.NextSession` and
  `Run.PushedCommits`, which send them: the gateway forwards the body unread to Qory
  Apiary's run endpoint, signed with its access key, and returns the answer unread.
  The bodies are at most 4 KiB and 64 KiB, and the answers 1 MiB and 64 KiB. A signed
  coded refusal of Qory Apiary's passes with its status and `from: apiary`; the
  gateway's refusals are `413` `payload_too_large` for a body over the limit and `502`
  `apiary_unavailable` when no valid answer came. No container reaches either
  call: they go over the link alone, and the run API's route returns `404` for both
  paths (§The gateway's link, The host calls).
- A host credential may have `purpose: push`, for qory's push of the work item's branch
  through the run's push proxy (§Credentials, Push credentials). Qory Apiary lists only
  the repository's git paths, such as `/example-org/app.git/*`, in a push credential's
  items: the forge's adapter opens the pull request. Forager does not check which paths
  the items list; the push proxy sets the push value on every path an item covers. The
  run answer has `push_proxy_secret` on the local link for such a run, `QORY-PUSH` and
  the run key open the push proxy on a separate gateway's one address,
  `dev.qory.run.egress` has `channel: push`, and `dev.qory.run.policy_applied` lists
  each push credential's items with `purpose: push`. A push credential with
  `placeholders`, on a host the policy in force does not allow or a path rule of the
  node's covers, or whose items overlap on a host is `run_configuration_invalid`; a
  reload that does not allow a push host fails.
- An apply item of a host credential, in the run configuration, the secrets answer and
  an adapter's output, may have `push_ref`, the one branch a git push through it may
  change (§Credentials, The push branch). A renewal keeps it.
- The path grammar of `egress.paths`, of a credential's `paths` and of an API
  credential's `paths` has a `{}` segment, which matches one non-empty segment:
  `/repos/example-org/app/pulls/{}` matches `/repos/example-org/app/pulls/12` and not
  `/repos/example-org/app/pulls/12/merge`. A `{` or `}` anywhere else fails validation.
- `dev.qory.run.step_started` has the kind `after`, the session's after step, and
  `dev.qory.run.step_exited` an optional `reason`, `timeout` or `out_of_memory`, which
  an after step alone has. `record.schema.json` has the source `after`.
- The route to the caller: a session's program sends plain `http://` requests to
  `http://host.qory.invalid`, read from `QORY_HOST_URL`, and the caller's handler
  answers. `QORY_HOST_URL` is a `fixed` name in every run, with a route or not: behind a
  wall a value from the caller is `variable_reserved`. `dev.qory.run.egress` has the
  channel `qory_host`; its `path` for that channel is decoded and escaped again per
  segment, with the run's secrets masked, and of the route's refusals with 400, 429 and
  503 at most one each a second is recorded. A link batch may have a session's
  `dev.qory.run.egress` with `channel: qory_host`, `rule: wall:qory-host`,
  `host: host.qory.invalid`, `port: 80` and `method: HTTP`, and no `credential`, `tool`
  or `path_rule`; the gateway checks these, so `link-batch.schema.json` no longer
  refuses the type. Fixtures:
  `fixtures/link/link-batch-qory-host.json`, and
  `fixtures/invalid/link-batch-beyond-schema-run-egress-{gateway,channel,rule,host,port}.json`,
  the first renamed from `link-batch-run-egress.json`. See the contract's README, §The
  route to the caller.
- `dev.qory.runtime.result` has `usage`, the tokens of the runtime's launch so far,
  subagents included: `input`, `output` (thinking included), `cache_read` and
  `cache_write`, each an optional integer of at least 0; absent is unknown. A launch can
  write several result lines, each with the launch's total up to it. Claude Code's rule
  sums `modelUsage` over the models; a line with no `modelUsage` has no `usage`. Fixture:
  `runtimes/claude/fixtures/background-result/`, three result lines of one launch with
  a subagent in the background.
- The descriptor member `result: exit`, for a runtime that prints no result line: the
  session writes the `dev.qory.runtime.result` of each launch at its end, with the
  usage that the runtime's module reads. `runtimes.Results` is
  `{Baseline(Files) (Baseline, string); Usage(Files, Baseline, thread string)
  (map[string]any, string)}`, and reads the files below `resume.prefix` only through
  `runtimes.Files`, which keeps the session's checks of links and sizes; a runtime with
  `result: exit` implements `runtimes.WritesResult`. Added with them:
  `runtimes.Baseline`, `runtimes.File`, `runtimes.FileState`, `runtimes.LinksError`,
  `runtimes.StatError`, `runtimes.ErrTooManyEntries`, `runtimes.ErrLinked`,
  `runtimes.ErrNotRegular`, `runtimes.ErrTooLarge`, `runtimes.MaxEntries`,
  `runtimes.MaxFileSize` and `runtimes.MaxSessionID`. The Codex descriptor has
  `result: exit`, and `codex.Module`'s `Results` reads the rollouts. Codex's result
  and its lines stay as they were. A machine's `codex.yaml` needs `result: exit` for
  a result: the session no longer writes one for every runtime named `codex`.
- The hook installer `settings-file`, which any descriptor may name with no module of
  Forager's: `hooks.file`, the runtime's hook file, as `home`, `~/` or
  `${<resume.home_var>}/` and a path, or as `system`, an absolute path in a folder of
  `system_config`; `hooks.format: json`; `hooks.at`, the dotted path
  of one event's list of hooks with `{event}` as one name, such as `hooks.{event}`; and
  `hooks.entry`, the hook to add, an object whose string `{command}` becomes the
  forwarder's command line and whose string `{timeout}` becomes 5. Behind a wall the
  session reads the file at that place, the image's or, for `system`, that of the
  read-only mount with a target that holds it, adds the hook at the end of each listed
  event's list, keeps every other member, writes the result in the session's directory
  and has the wall bind it read-only there. A file that it cannot merge stops the launch.
  Without a wall it changes no file and adds no hook. Added with it:
  `runtimes.SettingsFileInstaller`, `runtimes.HookTimeout`, `runtimes.ShellLine`,
  `runtimes.HomeFile` and `runtimes.Launch.HomeFiles`. The
  schema refuses `file`, `format`, `at` and `entry` for `claude-settings`, and needs
  them for `settings-file`. Claude Code is unchanged.
- The steps of a Codex run. Behind a wall, `dev.qory.runtime.prompt_submitted`,
  `tool_started`, `tool_finished`, `subagent_started` and `subagent_finished` come from
  Codex's hooks, for its subagents too: the session adds its hooks to
  `/etc/codex/hooks.json`, after the harness's. `dev.qory.runtime.text` comes from the
  output, for the main agent's texts, and from Codex's session files, for each text of a
  subagent. A failed shell command, a failed MCP call and a
  patch that could not be written have a `tool_failed`, from Codex's session file; a
  command with exit code 1 and no output has a `tool_finished`. A call that a guard
  of Qory refuses has a `tool_denied`. A call that Codex refuses, or a hook that does not
  report it, a patch that does not fit its file, a missing image, and a command that still
  ran when its turn ended have no end. A shell command that runs `apply_patch` has no end
  when the patch was written; when it could not be written, the command has a
  `tool_failed`, and the patch, which Codex 0.180.0 reports as a call beside it, has no
  end.
  Without a wall the session has the main agent's texts and no event of a hook or of the
  session file.
- `session_file` under a descriptor's `sources`, and `except` and `text` in its rules: the
  session reads failed calls and subagents' texts from the file each agent of the runtime
  writes its session in. Added with it: `runtimes.SessionFile`, `runtimes.SessionFiles` and
  `runtimes.SourceSessionFile`. Claude Code is unchanged.
- A hook that refuses a tool call can report it: a record of the `hooks` source with
  `hook_event_name` `ToolDenied` on `QORY_RUN_SOCKET`, which Codex's descriptor maps to
  `dev.qory.runtime.tool_denied`, its `reason` as `message`.
- `drop_prefixes` under a descriptor's `tools`: prefixes that the `tool` of an event does
  not have. A Codex run shows `wait_agent` and `sleep`, not `collaborationwait_agent`,
  `multi_agent_v1wait_agent` and `clocksleep`.
- A launch of Codex has a `dev.qory.runtime.result`, which the session writes right
  before `dev.qory.session.exited`, since Codex 0.167.2 prints no result line:
  `success` with `is_error` false for a session that ended `succeeded`,
  `error_during_execution` with `is_error` false for a pause with `model_key_limit` or
  `model_key_switch`, and `error_during_execution` with `is_error` true for any other
  end. Its `usage` is the launch's tokens from Codex's rollouts, its child agents
  included, with `input` less the cached and cache-write tokens; it has no `line`,
  `turns`, `duration_ms`, `cost_usd` or `result`. A launch with no `dev.qory.runtime.started` has none. See the
  contract's README, §The events, Codex's result.
- A descriptor rule can have `sum`: more fields of the event's data, each the sum of a
  named number over the members of one object of the record, `over`. A field of `data`
  or `sum` with dots, such as `usage.input`, is a member of a nested object. The
  session refuses a rule that sets a field twice, or a field and a member of it. A
  member of `session`, `line`, `truncated` or `summary` is refused like the name
  itself.
- The model keys report has `session`, an optional integer of at least 1: the number of
  the session that was open when the gateway made the report, as in
  `dev.qory.session.started`. A report made while no session is open has none.
  `version` stays 1. Fixtures: `fixtures/model-keys-report/report-session.json`, and
  `fixtures/invalid/model-keys-report-session-0.json`.
- `policy.ImageWithoutUserInfo` returns an image reference without the user
  information it may start with: everything up to and with the last `@` before a
  trailing `@sha256:`, `@sha512:` or `@blake3:` digest, a scheme in front of it too.
  The gateway uses it for `request.json`, the reload answer and the reload's refusal of
  another image; the server package for a run answer that `fmt` or `encoding/json`
  prints and for the refusal of a run configuration's image that is not pinned; the
  session for `dev.qory.session.started`, the image step's name and the manifest
  check; and the wall for its errors and refusals.
- The contract for model keys of OpenAI, which the gateway and the session act on
  (Gateway, Added; Session, Added; README §Credentials, Paths and an account header of
  a model key, and Keys out after a 401):
  - An API credential's `paths`, 1 to 32 paths of its endpoint's host in a host
    credential's grammar, `credential_paths` of `run-configuration.schema.json`.
  - `account_header` and `account_claim` in `auth.schema.json`, both or neither and only
    with `oauth`: the header the proxy is to set beside an OAuth token, such as
    `chatgpt-account-id`, and the JSON pointer (RFC 6901) of its value in the token's
    JWT payload, such as `/https:~1~1api.openai.com~1auth/chatgpt_account_id`.
  - `unauthorized` in the secrets request, 1 to 6 names of model keys whose renewal
    follows a model provider's `401`, and in the model keys report, 1 to 6
    `{credential, at}`, the keys out of the run after such a `401`.
  - The reasons `model_key_switch`, `paused`, and `model_key_unauthorized`, `failed`, in
    `link-batch-answer.schema.json`'s `stop`, `dev.qory.session.exited` and
    `dev.qory.run.exited`, with the pairing rules `model_key_limit` has with `paused`.
  - In the runtime descriptor: `model.endpoint` as `variable` or `setting`; `config`,
    `{flag, fixed}`, for a runtime that reads its settings as TOML from a flag such as
    `--config`; `resume.path_from` optional; `*` in `resume.path`, which matches inside
    one path name; and `resume.after`, the argument `resume.args` follow.
  - `resume`, `{prefix, path}`, for each runtime of `runtimes.json` with a resume.
- The runtime descriptor of Codex, checked on 0.167.2, `runtimes/codex/descriptor.yaml`,
  and its entry in `runtimes.json`: `codex exec --json`, read from its standard output and
  stopped with `SIGINT`, with the format `openai-responses` and a key in
  `OPENAI_API_KEY`, as a bearer or a subscription login's OAuth token. Its `config`
  passes `--config` pairs that send every request through the provider `qory`, with
  the default model provider credential's endpoint as `model_providers.qory.base_url`,
  and turn off plugins, apps, analytics, feedback, the update check, metrics, telemetry
  export and web search. Its `denies` list the variables that move requests, give Codex
  another key, change its trust of TLS or move its home, and `denied-variables.json`'s
  `model_keys` lists `CODEX_API_KEY`. `thread.started` maps to
  `dev.qory.runtime.started` with `source: startup`, `turn.completed` to
  `dev.qory.runtime.turn_finished` and `turn.failed` to `dev.qory.runtime.turn_failed`.
  Its `resume` reads the rollout below `${CODEX_HOME}/sessions/` and resumes as `codex
  exec resume <session id>`. It sets no `install_required`: a session of Codex without
  `RuntimeInstall` starts it from the run's image, and its `dev.qory.session.started`
  has no `runtime_version`; with `RuntimeInstall` it starts from that folder and reports
  that version.
- In the runtime descriptor:
  - a rule's `set`, fields with a value of the descriptor's, a string, a number or a
    boolean, and `from_started`, `[session_id]`, copied from the session's last
    `dev.qory.runtime.started` of the main agent. A rule needs at least one of `data`,
    `set` and `from_started`, and a field in two of `data`, `sum`, `set` and
    `from_started`, or a field and a member of it in two of them, is refused;
  - `resume.home_var`, the variable of the launch's environment that contains the
    runtime's home, `CODEX_HOME` for Codex: `resume.prefix` and `resume.path` then
    start with `${<home_var>}/`, and a `$` anywhere else fails the schema;
  - `resume.place`, `before_last`, with `resume.after`: the resume arguments go right
    before the first `--` after `after`, or else right before the last argument, the
    prompt.
- `source: resume` on the first `dev.qory.runtime.started` of a runtime started with the
  descriptor's `resume.args`, when its rule sets `startup` and its `session_id` is the
  restored one.
- `mount_target_conflict`, a code of `refusal.Decides` (Wall, Added).
- `dev.qory.run.target_write`, with `system`, `path`, `state` and `request_id`: one
  write the run sent to a place in another system, and whether it took effect. The
  gateway writes `started` when the write begins and `changed`, `refused` or `cut` when
  it ends, before `dev.qory.run.exited`. `request_id` is that of the request's
  `dev.qory.run.egress`. A link batch with the type is refused, as one with
  `dev.qory.run.egress` is. README §The events, Writes to a target.
- `dev.qory.run.egress_ended`, with `request_id`, `sent_bytes`, `received_bytes`,
  `duration_ms` and `state`, `closed` or `cut`: the end of a connection or a request
  whose `dev.qory.run.egress` is `connected`, one each, after it and before
  `dev.qory.run.exited`. The bytes are counted from the session's side. A connection
  still open at the run's end or at the gateway's stop is `cut`, with the bytes so far.
  A `CONNECT`'s `dev.qory.run.egress` has a `request_id` too. A link batch with the type
  is refused. `event.RunEgressEnded` is the type. README §The events, Ends of connections.
- Several model keys per run. The API credentials with one `group` value are one key
  group, in the order of `credentials`. The keys of a group share the placeholder of the
  group's first key, and the proxy sets one of them, the group's active key. The proxy keeps a copy of each request body
  to the model endpoint, up to 8 MiB, until the answer's status arrives. On a `429` from
  the provider it puts the key in cooldown, makes the next key of the group the active
  key, and sends the request again from the copy, so the session does not see the
  refusal. A cooldown ends at the reset in the refusal, at most 31 days after it, at the
  key's `schedule_resets_at` (plus 7 days once it has passed), or `pause_for_s` seconds
  after the refusal: without it, 60 seconds for an API key and 3600 for a subscription.
  An `error` event of the type `rate_limit_error` in the streamed `200` of a `POST` to
  the model API's messages path, `/v1/messages` under the endpoint, puts the key in
  cooldown and switches the active key too. A group's active key stays across sessions,
  and a join request without `model_provider_credential_name` gets the active key of the
  default model provider credential's group. The run configuration's API credential has
  `resets_at`, `schedule_resets_at` and `pause_for_s`. README §Credentials, Several
  model keys.
- A key's Use up to percentage: the run configuration's API credential has
  `use_up_to_percent`, 1 to 99, and `use_up_to_windows`, the limit windows it applies
  to, such as `five_hour` and `seven_day`. Runs use the key while every listed window's
  `utilization` is below the percentage; at or above it, the key is in cooldown until
  that window's `resets_at`, whether the `utilization` came from the run's responses or
  from another run's report. The model keys report and its answer do not change.
  README §Credentials, Several model keys.
- The model keys report: the gateway posts the state of each limit window of the run's
  keys, `POST <run.url>/<run_id>/model-keys`, signed by its access key, at most once a
  second, and takes the newest state of every gateway from the answer, so a run sets no
  key that another run found at its limit. `model-keys-report.schema.json` and
  `model-keys-answer.schema.json` define the body and the answer. When Qory Apiary
  returns `404`, the cooldowns stay within the run. A report has at most 32 KiB
  and 66 entries, 6 keys of 11 windows, and Qory Apiary stores only those windows. For
  a report whose `observed_at` is more than 300 seconds ahead of its clock, Qory Apiary
  returns `400` `invalid_request`. README §The server, The model keys.
- `model_key_limit`, a reserved reason, `event.ReasonModelKeyLimit`. When no key of the
  group is left, or the refused body was over 8 MiB, the proxy passes the refusal to the
  session; while every key is in cooldown, the proxy returns its `429` and sends nothing
  to the provider. In both cases the gateway's `2xx` to the session's next batch has
  `{"stop": {"reason": "model_key_limit"}}`, `link-batch-answer.schema.json`. The session
  stops the runtime, reports `the runtime was stopped and the run pauses: every model
  key of the run is at its provider's limit or at its Use up to percentage, or the
  gateway could not send a refused request again with the next key (a request over 8
  MiB, or a key whose credential does not cover the path)`, and writes
  `dev.qory.session.exited` `paused` with
  `model_key_limit`. The run stays open for its host work, and its caller closes it
  `paused` with `model_key_limit` and the last session's exit code.
- `paused`, a state of `dev.qory.run.exited` and `dev.qory.session.exited`,
  `event.StatePaused`, only with the reason `model_key_limit`. `event.IsState` accepts
  the four states, and `event.IsStepState` the three of `dev.qory.run.step_exited`,
  which never ends `paused`. A 410's `state`, `link-refusal.schema.json`, and a
  starter's outcome stay `succeeded`, `failed` or `cancelled`.
- `dev.qory.session.transcript`, `event.SessionTranscript`: the transcript of a runtime's
  session, masked as `dev.qory.run.log` is, in chunks of at most 32 KiB, each run's from
  offset 0. The descriptor's `resume` sets where the runtime writes the transcript and the
  arguments that resume it; the Claude Code descriptor reads `transcript_path`, falls back
  to `~/.claude/projects/{cwd_slug}/{session_id}.jsonl`, and resumes with
  `--resume {session_id}`.
- `GET /resume/transcript`, a sixth request of the run API, and `resume` in the run
  configuration, which the gateway copies to `resume` of the run answer: before the
  runtime of the run's first session whose runtime has `resume` starts, the session
  reads the paused run's transcript over the gateway's link, `GET
  <run.url>/<run_id>/transcript`, writes it at `resume.path` and adds the descriptor's
  `resume.args`. The gateway reads the transcript from Qory Apiary with `GET
  /resume/transcript` of the run API. A program behind the wall, or on `QORY_RUN_API`,
  gets `404` for that path. When the read or the write fails, the session starts the
  runtime without a resume.
- `resume.runs` in the run configuration, `server.LinkResume.Runs`: optional, the paused
  runs the run continues, oldest first, at most the newest 256, each a lower-case UUID
  once; the last is `resume.run_id`. A document whose `runs` ends in another run is
  `run_configuration_invalid`. The gateway copies `runs` to the run answer's `resume`.
  Fixtures: `fixtures/run-configuration/resume-runs.json` and five in
  `fixtures/invalid/`.
- The contract stays at revision 1. Fixtures: `fixtures/run-configuration/model-keys.json`
  and `resume.json`, `fixtures/model-keys-report/`, `fixtures/model-keys-answer/`,
  `fixtures/link/link-batch-answer-stop.json`,
  `link-batch-exited-model-key-limit.json`, `link-batch-session-transcript.json` and
  `link-run-answer-resume.json`, and `fixtures/descriptor/resume.yaml`.
- `image_access_denied`, `image_rate_limited` and `image_registry_unreachable`,
  refusal codes of `refusal.Decides`, from the session's check of an image's manifest
  before its pull. Each refusal has the reference as its name and in its detail, and
  the detail starts with what to fix and contains the status or the cause.
  `image_access_denied` is a 401 from the registry after the realm's token, a 401 with
  no Bearer challenge, a 403 to the HEAD, and a 401 or 403 from the token realm. Docker
  Hub returns 401 for a repository that does not exist, so on Docker Hub the code also
  covers a missing repository; and a 403 from the run's proxy at a HEAD gives the same
  result as the registry's. `image_rate_limited` is a 429 from the registry, the token
  realm or the run's proxy, which returns it at `gateway.run_limits`, with the
  `Retry-After` seconds in the detail when set. `image_registry_unreachable` is the
  run's proxy's 502 to a CONNECT, a TLS handshake or certificate that fails, a reset of
  the tunnel after the proxy returned 200 to the CONNECT, and a check longer than 30
  seconds, each read from the error's type. A host the run's proxy denies, a failure on
  the connection to the run's proxy itself (a dial that fails or hangs, or a reset
  before the tunnel opened), any other status, such as a 500, and any other failure stay
  errors with no code. In a join, `dev.qory.session.exited` is `failed` with
  `exit_code` `-1` and the code as `reason`; `(*session.Run).FetchImage` returns the
  refusal, and `Close` takes the code `failed` with `-1` in a run with no join, as for
  `image_missing`. The image step still fails and its line is written. The contract
  stays at revision 1. `fixtures/link/link-batch-session-image-access-denied.json`,
  `link-batch-session-image-rate-limited.json` and
  `link-batch-session-image-registry-unreachable.json` are batches with each code.
- `peak_memory_bytes` and `cpu_time_ms` on `dev.qory.session.exited`: behind a wall,
  the enclosure's peak memory in bytes and its CPU time in milliseconds when the
  runtime exited, as measured inside the enclosure, to size machine types; not for
  limits or billing. Each is an integer from 0 to 2^53-1, and absent when it could not
  be read, never 0. They include the setup commands that run inside the enclosure
  before the runtime; only the setup container and the host steps are outside. With
  nested Docker they cover the daemon and the containers the agent starts too. A run without a wall, a refused join, a failure before the runtime starts
  and a session open when the run ended have neither: an event with `exit_code` `-1`
  and no `signal` that has either fails the schema. The README's §The events, The measure
  of the enclosure, states which record counts.
- The record source `measure` in `record.schema.json`: the record the helper's exec
  sends to the session's socket, with `peak_memory_bytes` and `cpu_time_ms`.
- The run API's route in the contract: the run answer's `run_api`, the base URL of a run
  with Qory Apiary; `QORY_RUN_API`, one of Forager's names; and the `channel`
  `run_api` of `dev.qory.run.egress`, with the rule `wall:run-api`. The README's §The run
  API lists the five requests, each status and the limits.
- `accesskey.Answer.Digest`, which signs a file's answer over the digest of its bytes,
  and `(*server.Client).RunAPI`, which signs one request of the run API and verifies its
  answer, a file's at the end of its stream. An answer over the bound the gateway reads
  is `server.ErrRunAPITooLarge`.
- `fixed` in a runtime descriptor: variables the session sets for the runtime in every
  launch, by name, such as `{CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1"}`. The
  session counts each among the run's fixed names, so no value of the server, the run,
  the machine, the harness or the environment the run inherits applies to one, and
  `claude-settings` sets each in the `env` of the `--settings` copy, in place of the
  file's value of the name. The
  session refuses a descriptor whose `fixed` has a name that `denied-variables.json`
  lists, `fixed: remove PATH: denied-variables.json lists it, and a descriptor sets no
  such variable`, or a name of the descriptor's other lists, `fixed: remove AMP_MODEL
  from fixed or from model.overrides: a variable that fixed sets is in no other list of
  the descriptor`. `runtimes.json` lists `fixed` for every runtime, an empty object when
  the descriptor has none.
- `egress_hosts` in a runtime descriptor: the hosts the runtime needs to reach, 1 to 16
  exact DNS names, with no wildcard and no IP literal. `runtimes.json` lists
  `egress_hosts` for every runtime, `[]` when the descriptor has none, for a server to
  allow for a run, and a machine's policy can still block them. No Forager code applies
  the list to a run's policy. The Claude Code descriptor lists `api.anthropic.com`.
- `agent_variables` in a runtime descriptor: the variables the runtime sets in the
  processes it starts to mark them as run by an agent, 0 to 32 names, each once.
  `runtimes.json` lists them for every runtime, `[]` when the descriptor has none, so
  that a composer can remove them from commands that must run as they would outside an
  agent, such as a project's tests. The Claude Code descriptor lists `AI_AGENT`,
  `CLAUDECODE`, `CLAUDE_CODE_CHILD_SESSION` and `CLAUDE_CODE_ENTRYPOINT`, the Codex
  descriptor `CODEX_CI`, `CODEX_SANDBOX`, `CODEX_SESSION_ID`, `CODEX_THREAD_ID` and
  `CODEX_VERSION`.
- `install_required` in a runtime descriptor: `true` when the session starts the
  runtime only from a folder the caller installed it in, `SessionSpec.RuntimeInstall`.
  `Run.Join` returns an error for a session of such a runtime without one.
  `runtimes.json` lists `install_required` for every runtime, `false` when the
  descriptor has none. The Claude Code descriptor sets it; a runtime without it, such
  as Codex, still starts from the image when the caller passes no folder.
- Runtime facts that other programs read, in a runtime descriptor and in
  `runtimes.json`. No Forager code uses them.
  - `install`: the runtime's npm package and dist-tag, the package of each platform's
    build, the Linux ones first and in the registry's order, and where the program is in
    a build. Claude Code: `@anthropic-ai/claude-code-linux-x64`, `-linux-arm64`,
    `-darwin-arm64` and `-darwin-x64`, program `package/claude`. Codex: `@openai/codex`
    with suffix `-linux-x64`, `-linux-arm64`, `-darwin-arm64` and `-darwin-x64`, the
    folder `package/vendor/<target>/`, program `bin/codex`. `layout.platform_files` lists
    the files of a platform whose folder has other files than `layout.files`: Codex's Mac
    builds have no `codex-resources/bwrap`.
  - `system_config`, `protected_folders` and `env_prefixes`: `/etc/claude-code`,
    `.claude`, `CLAUDE_` and `ANTHROPIC_` for Claude Code; `/etc/codex`, `.codex` and
    `CODEX_` for Codex. In Go, `runtimes.SystemConfigPaths`, `runtimes.ProtectedFolders`
    and `runtimes.EnvPrefixes` return them.
  - `limits`: `shell_call_max_ms`, `shell_call_setting` and `background_calls`. Claude
    Code: 3600000 under `BASH_MAX_TIMEOUT_MS`, background calls `true`. Codex: background
    calls `true`, no cap.
  - `sources` in `runtimes.json`: the descriptor's sources, `["output","hooks"]` for
    Claude Code, `["output"]` for Codex.

  The Codex descriptor has no `model.overrides`: Codex 0.167.2 reads no variable for its
  model or effort value.
- `parent_agent_id` in `dev.qory.runtime.subagent_started`: the subagent that started
  this one, when the runtime reports it. Claude Code 2.1.292 and later reports it in a
  session on pipes with `--output-format stream-json --verbose`. A descriptor sets where
  in the member `parent`.
- `dev.qory.runtime.text`: one text or thinking block of the main conversation or of a
  subagent, with `text`, `kind` (`text` or `thinking`), `role`, `message_id`, and
  `agent_id` and `agent_type` for a subagent's, from a session on pipes. Claude Code
  prints them with `--output-format stream-json --verbose`, and a subagent's, 2.1.292
  and later, with `--forward-subagent-text` as well. The Claude Code descriptor maps no
  user message of the main conversation, so a skill's expanded prompt is no text event.
- `dev.qory.runtime.tool_result`: what the runtime gave the model as a tool call's
  result, with `tool_use_id`, `content` as the runtime printed it, a string or an array
  of blocks, `is_error` and `agent_id`, from a session on pipes.
- `dev.qory.runtime.tool_denied`: a tool call the runtime denied, with `tool`,
  `tool_use_id`, `message`, `agent_id` and `agent_type`, from a session on pipes. No
  `tool_finished` or `tool_failed` follows it. The Claude Code descriptor makes one for
  each denied call, whatever denied it: a PreToolUse hook, a deny rule, the permission
  mode or the allowed tools. It reads the element of the user line's `tool_result_meta`
  whose `permission_decision.decision` is `reject`, and takes `tool` and `message` from
  the call. The event comes right after the call's
  `dev.qory.runtime.tool_result`, and its `line` is that `tool_result` line. The system
  line `permission_denied` maps to nothing.
- `line` in every runtime event mapped from the runtime's standard output: the number of
  the stdout line the record was read from, from 1, counting every line, a JSON object
  or not. An event from a hook has none.
- `truncated` in `dev.qory.runtime.text` and `dev.qory.runtime.tool_result`: the session
  cuts `text` and a string `content` at 64 KiB of UTF-8, at a character boundary, and an
  array `content` to a JSON encoding of at most 64 KiB, and sets `truncated: true`.
- `summary` in `dev.qory.runtime.tool_started`, `tool_finished` and `tool_failed`: one
  member of `input`, copied as the descriptor's `tools.summary` selects it. The
  session cuts each summary at 1 KiB of UTF-8, at a character boundary. The Claude Code
  descriptor lists `Bash`, `Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`,
  `WebSearch`, `Skill`, `Agent` and `Task`.
- A descriptor rule may have `each`, a path to an array: each element that a rule with
  that `each` matches then produces one event, of the first such rule it matches, and an
  element that no such rule matches produces none. One record produces the events of each
  `each` path that a rule matches, in the order of the rules.
- In the runtime descriptor, `calls` and a rule's `from_call`. `calls` lists where the
  runtime reports fields of a tool call, by the call's id: the first entry opens the
  call, the last ends it, and the session keeps a field that is a string, a number or a
  boolean. `from_call` copies fields of the open call with the event's `tool_use_id`;
  the session writes no event of the rule when no such call is open. The Claude Code
  descriptor's `calls` reads `tool` from the `tool_use` block and `message` from the
  `tool_result` block. `runtimes.Calls` is the optional interface of
  a runtime with `calls`.
- `runtimes.Event`, the type and data of one event, and `runtimes.Parents`, the optional
  interface of a runtime that reports which tool call started a subagent: the session
  reads it to set `parent_agent_id`.
- `stack_proxy_secret` in `link-run-answer.schema.json`, on the local link.
- `qory_version` in `dev.qory.run.started` and in the gateway's
  `dev.qory.run.registered`, optional, in the format of `forager_version`: qory's
  version, so a reader shows which qory ran the run. `session.OpenSpec.QoryVersion` and
  `gateway.Config.QoryVersion` set it, and empty leaves it out. The contract stays at
  revision 1.
- `machine` and `setup` in `dev.qory.run.started`, both optional, so a reader shows
  where the run and its setup ran. `machine` is the adapter that made the run's
  machine, such as `aws-ec2`, or `none`: 1 to 64 of `a-z`, `0-9` and `-`, the first a
  letter. `setup` is where the run's setup commands run, or would run if it had any:
  `outside`, in a container apart from the agent's, or `inside`, in the agent's
  container before the runtime starts. A run that has nowhere to run setup commands
  has no `setup`. `session.OpenSpec.Machine` and `session.OpenSpec.Setup` set them, and
  empty leaves them out. `session.Open` refuses any other value before it contacts the
  gateway, with an error that starts with the fix. `event.MachineNone`,
  `event.SetupOutside` and `event.SetupInside` are the values in Go.
  `fixtures/link/link-batch-setup-outside.json` is a batch with both members, and two
  invalid fixtures have a `machine` in upper case and an unknown `setup`.
- A run code, `qecr_`: the code a provisioner puts in a machine's start data in place
  of the run key, since a cloud such as AWS EC2 keeps start data readable for the
  machine's life. qory redeems it once at boot with a key pair made in memory, through
  the gateway's relay, at `POST /.well-known/qory-enrolment`. The signed `201` is
  `$defs/run_answer` of `enrolment.schema.json`: `version`, `run_id`, `run_key` and
  `apiary_public_key`. The code is valid for 15 minutes and is used once; a retry by
  the same public key within the 15 minutes, while the run's dispatch lives, gets the
  same members, the same run key included, and another key gets `401`. The run key's
  `issued` is the time of the first redemption, and its `attach_by` 600 seconds after
  it. `accesskey.EnrolmentRequest.PostRunVia` and `VerifyRunAnswer` return an
  `accesskey.RunAnswer`, after they verify the answer
  under the server key the code selects and the run key as the gateway does, for the
  answer's `run_id`. fmt writes a `RunAnswer` as `run <run id>`, and slog and
  encoding/json write its `run_id` alone, except: fmt, and slog's text handler, which
  prints a struct through fmt, can print the run key of a `RunAnswer` in a struct
  field that is not exported.
  `accesskey.CodePrefixRun` is `qecr_`, and `accesskey.CodeKind` returns `run` for it.
  `PostVia`, `Post` and `VerifyAnswer` refuse a run code, and the run methods refuse an
  access key's code, before they send anything. The known answers are `run_enrolment`
  in `fixtures/known-answers/through-gateway.json`.
- `documents` in the `201` to a run code, `$defs/run_answer` of `enrolment.schema.json`:
  the run's documents, a required JSON object, so the start data contains only the
  code. Its schema is `documents.schema.json` of `qoryai/integrations`,
  `https://qory.dev/contracts/run/v1/documents.schema.json`.
  `VerifyRunAnswer` checks that `documents` is an object, reads none of its members,
  and returns it as `accesskey.RunAnswer.Documents`, a `json.RawMessage` byte for byte
  as the answer contains it. An answer without `documents`, or with `documents` that is
  not an object, is an error that starts with the fix. The signature covers
  `documents`, and a retry by the same key within the 15 minutes, while the run's
  dispatch lives, gets the same `documents`. Where fmt calls
  `Format`, slog `LogValue` and encoding/json `MarshalJSON`, a `RunAnswer` shows
  `run_id` alone. Pass fmt a `RunAnswer`, a pointer to one, or its `RunID` alone.
  Never pass a value that contains a `RunAnswer`, and never pass a `RunAnswer` or a
  pointer to one under `%w`; under `%p`, pass only a pointer. In any other case fmt may
  call no method of `RunAnswer` and print every field, the run key and the documents
  included. slog's text handler prints such a value through fmt too.
- A run code's answer of up to 1 MiB, `accesskey.MaxRunAnswer`, the most the gateway's
  relay passes back: `PostRunVia` reads at most 1 MiB of its body, and
  `VerifyRunAnswer` counts a longer body as `answer_unsigned`.
- `dev.qory.run.step_started`, `events/run.step_started.schema.json`, and
  `dev.qory.run.step_exited`, `events/run.step_exited.schema.json`: one step of the
  run's host work, such as a fetch or a compose, with a start, an end, an outcome and
  its log lines, so a reader shows each step and the step that failed.
  `dev.qory.run.step_started` has `step`, the step's number from 1, `name` and `kind`:
  `fetch`, `compose`, `image`, `setup`, `join`, `wall`, `build`, `push`, `machine` or
  `copy`. `dev.qory.run.step_exited` has `step`, `state` (`succeeded`, `failed` or
  `cancelled`), `exit_code`, -1 when no process exit status exists, and
  `duration_ms`. Steps come after
  `dev.qory.run.started`, one at a time, and each ends before `dev.qory.run.exited`.
  A run the gateway ends during a step has no `dev.qory.run.step_exited` for it in the
  run's stream. `setup` is the kind of a setup command.
  A step's `name` has `qory-proxy-password` in place of a forwarder's password, and a
  phrase in place of a name that contains `qak_` or `qrk_`. `event.StepStarted`,
  `event.StepExited` and the ten kinds, `event.StepFetch` to `event.StepCopy`, are
  the names in Go. `image` is a fetch of the run's image, and `build` a build of an
  image.
- `push`, a kind of `dev.qory.run.step_started`, `event.StepPush`: host work that sends
  the run's commits. `(*session.Run).StartStep` accepts it as it accepts `fetch`,
  `compose` and `build`. A host step runs before the first join, between joins, or
  after the last join and before the close, and the run's host proxy and credentials
  apply at each of these times.
- `machine`, a kind of `dev.qory.run.step_started`, `event.StepMachine`: the start of
  the machine the run runs on. `(*session.Run).StartStep` accepts it as it accepts
  `fetch`, `compose`, `build` and `push`. The caller writes the step's lines from a
  file the machine wrote, one line per entry of that file, such as
  `start Docker  3.2 s`.
  The step's events have the times at which Forager writes them, as every other step's
  events do. `fixtures/link/link-batch-machine-step.json` is a batch with a `machine`
  step right after `dev.qory.run.started`.
- `copy`, a kind of `dev.qory.run.step_started`, `event.StepCopy`: host work that
  copies the session's work out of the wall. The record contains the copy as a separate
  step, also in a write run with no push. `(*session.Run).StartStep` accepts it as it
  accepts `fetch`, `compose`, `build`, `push` and `machine`.
  `fixtures/link/link-batch-copy-step.json` is a batch with a `copy` step after a
  `dev.qory.session.exited`, before the `dev.qory.run.exited`. A session with no
  runtime, `bare: true` in its `dev.qory.session.started`, may join during a `copy`
  step, such as qory's copy of the work out of the wall: the steps of that join take
  the next numbers and start and end inside the `copy` step, the one exception to one
  step at a time. A session with a runtime does not join during a `copy` step, and no
  session joins during a step of another kind. The host proxy and the engine proxy do
  not open during a `copy` step, because that join closes them. The contract stays at
  revision 1. `fixtures/run/0197f506-c172-7384-9f50-ab1c2d3e4f50/` is a recorded run with
  such a join, and the recorded-run check requires one step open at a time, apart from
  a `join`, `image`, `wall` or `setup` step inside an open `copy` step. It also requires
  `bare: true` on a session inside a `copy` step, and no session running when a `copy`
  step exits.
- `merge`, a kind of `dev.qory.run.step_started`, `event.StepMerge`: host work that
  brings the change up to date with its base. For a repository, it merges the base into
  the change's branch. A merge that stops on a conflict and leaves it for a session to
  resolve ends with `exit_code` `0`. `(*session.Run).StartStep` accepts it as it accepts
  `fetch`, and the host proxy opens during it.
  `fixtures/link/link-batch-merge-step.json` is a batch with a `merge` step right after
  `dev.qory.run.started`. The contract stays at revision 1.
- `commit`, a kind of `dev.qory.run.step_started`, `event.StepCommit`: host work,
  outside every session, that records what a session left in the workspace and checks
  it. For a repository, it commits the files the session left uncommitted, and qory
  checks that commit. A `commit` step with nothing to record ends with `exit_code` `0`.
  A commit that cannot be made fails as other host steps do. A check that refuses the
  work also fails the step, and the run ends, and its `dev.qory.run.exited` has the
  check's `reason`. A fault that the harness reported in the session also fails the
  `commit` step, before anything is recorded. When the step fails with a merge left
  open, it also undoes that merge. No `merge` or `push` step follows a failed `commit`
  step. After a session that resolves a base conflict, the `commit` step's commit can
  close the merge (two parents) or leave it open. It is a `commit` step either way.
  After each session the order is `commit`, then `merge`, then `push`.
  `(*session.Run).StartStep` accepts it as it accepts `fetch` and `merge`, and the host
  proxy opens during it. `fixtures/link/link-batch-commit-step.json` is a batch with a
  `commit`, a `merge` and a `push` step after a `dev.qory.session.exited`, before the
  `dev.qory.run.exited`. The contract stays at revision 1.
- `host`, a kind of `dev.qory.run.step_started`, `event.StepHost`: other host work of
  the caller's, outside every session, that no other kind covers; the step's name
  describes the work. `(*session.Run).StartStep` accepts it as it accepts `fetch`.
  `fixtures/link/link-batch-host-step.json` is a batch with a `host` step right after
  `dev.qory.run.started`. The contract stays at revision 1.
- `started_at` in `dev.qory.run.step_started`, optional: the step's start, RFC 3339 in
  UTC with milliseconds, for a step that started before its event was written, such as
  the start of the machine. `(*session.Run).StartStepAt(kind, name, at)` writes it, and
  `(*session.Step).ExitAt(state, exitCode, at)` ends a step at `at`; `duration_ms`
  counts from `started_at`. Before this change a `machine` step that the caller wrote
  after the fact had a `duration_ms` near 0. Only the run's first step may start before
  the run opened. `StartStepAt` and `ExitAt` return an error and write nothing for a
  zero `at`, an `at` after this machine's clock, an end before the step's start, or a
  start or an end before the end of a step that ended, such as a join's step inside a
  `copy` step. `fixtures/link/link-batch-machine-step-started-at.json`
  is a batch with a `machine` step whose `started_at` is before the time of
  `dev.qory.run.started`. The contract stays at revision 1.
- `step` in `dev.qory.run.log`: the number of the step whose line the chunk is,
  between that step's `dev.qory.run.step_started` and `dev.qory.run.step_exited`. The
  member is optional, and a line outside every step has none. A session's chunk has
  `step` only during its image or wall step.
- Each join's steps: a `join` step, `join session <n>`, around the join request and the
  session's checks, before `dev.qory.session.started`, `failed` with `-1` for a refused
  join, before its `dev.qory.session.exited`; and behind a wall, after
  `dev.qory.session.started`, an `image` step when the policy's image is a
  reference, with the reference as its name, around the fetch and the check of the
  image's user, and a `wall` step, `start the wall`, around the rest of the wall's
  start. A failure with no code in either step has its text as a line of the session
  and of the step. The runtime runs in no step. The command of a session with no
  runtime that joins during a `copy` step runs while that step is open.
- `fixtures/run/0195d3e4-af50-7162-9d3e-8f9a0b1c2d3e/`, a recorded run with a `fetch`
  step, a `compose` step and a `join` step before its session; the recorded run in an
  image by reference has its `join`, `image` and `wall` steps; and
  `fixtures/link/link-batch-step-failed.json`, a run closed with `no_session` after a
  `fetch` step that failed. The recorded-run check requires steps numbered from 1
  after `dev.qory.run.started`, each `dev.qory.run.step_exited` once after its
  `dev.qory.run.step_started`, and each `dev.qory.run.log` with `step` between the two.
  It also requires every step to end before `dev.qory.run.exited` when the close wrote
  it, a `join` step outside every session, no session to start during a `join` step,
  an `image` or `wall` step inside a session, and a session's `dev.qory.run.log` with
  `step` in an `image` or `wall` step only.
- `dev.qory.run.built`, `events/run.built.schema.json`: the result of a build of an
  image of an environment, which the run's caller writes with `(*session.Run).Built`,
  at most once per run. Each member is required: `image`, the image by its
  digest, `NAME@sha256:` and 64 lower-case hexadecimal digits, with no tag; `size`,
  its size in bytes, 1 or more; `commit`, the full commit id the image was built from,
  40 or 64 lower-case hexadecimal characters; and `environment_ref`, the caller's
  reference to the environment, 1 character or more. The run's masker replaces each
  forwarder's password in `environment_ref`, and a reference that contains `qak_` or
  `qrk_` is a phrase in its place, as in a step's `name`. `event.RunBuilt` is the name
  in Go. `fixtures/link/link-batch-built.json` is a batch with a `build` step and the
  event, `fixtures/batch/built-sha256-commit.json` is the event with a commit of 64
  characters, and seven invalid fixtures have an image with a tag, a size of 0, a
  commit in upper case or of 39 characters, an empty or a missing `environment_ref`,
  and a member the schema does not define.
- `environment_image` and `base` in `dev.qory.run.built`, optional: the environment
  image the build pushed or started from, and the base image the build pulled, each
  by its digest, of the form of `image`. `session.Built.EnvironmentImage` and
  `session.Built.Base` set them; `Built` writes each one only when it is set, and
  returns an error for one with a tag, in upper case, or with `qak_` or `qrk_` in any
  case. `fixtures/batch/built-environment-image-base.json` is the event with both,
  `fixtures/link/link-batch-built.json` has both, and three invalid fixtures have an
  environment image with a tag, a base with a tag and an empty environment image.
- `session` in `dev.qory.run.log`, `dev.qory.run.resized` and every
  `dev.qory.runtime.*` event of a session: the session's number, from 1, so a reader
  shows each session's terminal and events apart. The member is optional, and an event
  without it validates. A line of the run's host work has no `session`.
- `dev.qory.session.started`, `events/session.started.schema.json`: one per session
  that joins a run, before its runtime starts, with `session`, its number from 1, and
  the runtime members that `dev.qory.run.started` contained before, from `runtime` to
  `docker`, and `setup_commands` in place of `preparation`.
- `harness` in `dev.qory.session.started`: the harness sources the session's compose
  used, one `{source, commit}` per source, `source` as it is configured and `commit`
  the full commit id, 40 or 64 hexadecimal characters. Optional; never empty. A
  `source` that contains `qak_` or `qrk_` in any case is a phrase in its place, as
  `dir` is.
- `dev.qory.session.exited`, `events/session.exited.schema.json`: one per join, with
  `session`, `state`, `exit_code`, `signal`, `reason` and `duration_ms`. The runtime's
  exit decides the state, as it decided the state of `dev.qory.run.exited` before. A
  refused join is `failed` with `exit_code` `-1`, `duration_ms` `0` and the refusal's
  code as `reason`, and has no `dev.qory.session.started`; the run stays open. A
  failure at the join after `dev.qory.session.started` and before the runtime starts,
  such as an image fetch or a wall's start that fails, is `failed` with `exit_code`
  `-1` and no `reason`, or the refusal's code as `reason` when the wall refused with
  one, such as `image_user_root`. When the gateway ends the run while a join with a
  `dev.qory.session.started` is open, the gateway writes that session's
  `dev.qory.session.exited` first, with the `state`, the `reason` and the `exit_code`
  `-1` of its `dev.qory.run.exited`; the resend of a record that ends with
  `gateway_lost`, `failed`, and the session in its record of the gateway's `410`, do
  the same.
  Such an event's `reason` is an open code, as a `dev.qory.run.exited`'s is; a session's
  batch on the link contains only `timeout`, `interrupted` and the codes of
  `refusal.Decides`.
- The reason `no_session` of `dev.qory.run.exited`, reserved: the run was closed with no
  join and no reason, `failed` with `exit_code` `-1`.
- The join request on the gateway's link, `POST <run.url>/<run_id>/sessions` on both
  transports, `link-join-request.schema.json`, with `version`, `passes`, `model_key`
  and an optional `model_provider_credential_name`, and its answer,
  `link-join-answer.schema.json`, with `version`, `session` and
  `model_provider_credential_name`. The gateway answers a join it does not accept with
  `400` `invalid_request`, a join while another join of the run is open among them,
  `403` `placeholder_conflict` or a `410` for a run that has ended, and with no new
  code.
- `ca-bundle.pem` in the run directory for every run with a certificate authority,
  walled or not, for the run's host work: the machine's bundle and the run's
  certificate, never a key.
- `security_policy.egress.allow_first` in `policy.schema.json`: up to 64 hosts, each a
  lower-case host name or an IPv4 address in canonical form, with no `*.` pattern. In
  either mode, a host an entry matches exactly is allowed before `deny` and `allow` are
  checked, and recorded with the entry as its rule. A host below an entry is not
  matched. The guard, `wall:host-form`, `wall:plain-request`, the run limits and `paths`
  still apply, so behind a wall or a separate gateway a private network address still
  needs a host listed by name in the node's allow list. When the node's policy narrows a
  server's, or a session's narrowing narrows the gateway's, an entry lifts only the
  `deny` and `allow` of the policy that lists it: a node's `deny` still denies a
  server's entry, and under the node's `enforce` the node's `allow` must cover it. Under
  `enforce`, an entry covers a credential's host or a tool's host in the checks at the
  start and at a reload. A reload carries the list. `dev.qory.run.policy_applied` and
  the link's `applied` report the list in force as `allow_first` when it has an entry.
  `policy.Egress.AllowFirst` and `gateway.PolicyEgress.AllowFirst` contain it in Go.
- `dev.qory.run.egress` takes the rules `wall:connection-limit` and `wall:rate-limit`:
  a refusal by one of the run's limits, with `decision: denied` and `outcome: refused`,
  at most one per limit per second for a run. `rule` has no enum, so only its
  description in `events/run.egress.schema.json` changes.
- A descriptor's `model` may list `keys`, 1 to 32 variables the runtime reads a model
  key from, each `{format, auth, variable}`. The session refuses a descriptor whose key
  is read from `HOME`, `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV` in any letter case,
  whose format is not in `formats`, whose pair of format and auth appears twice, whose
  variable is in `denies` or `overrides` or is the endpoint's variable, or whose
  variable has another auth in `secrets.declares`. A `secrets.declares` name may not be one of those four
  variables either. The Claude Code descriptor lists `ANTHROPIC_API_KEY`,
  `ANTHROPIC_AUTH_TOKEN` and `CLAUDE_CODE_OAUTH_TOKEN`, and `runtimes.json` lists them.
- `auth.schema.json` has `oauth`, `true` and beside `bearer` alone: the value is an
  OAuth token, such as a Claude subscription login's. The proxy sets it as any bearer,
  and the session reads it to pick the runtime's variable.
- The session gives the default model provider credential, the model key the runtime
  starts with, to the runtime: of the descriptor's `model.keys`, the key whose format is
  the default model provider credential's and whose auth has its scheme, its header's
  name, case ignored, and its `oauth`. The key's variable is set to the default model
  provider credential's placeholder and joins the default model provider credential's
  placeholders and the run's, so a value the run passes for it is
  `placeholder_conflict`. The session sets the runtime's model endpoint variable,
  `ANTHROPIC_BASE_URL` for Claude Code, to the default model provider credential's
  endpoint, and leaves out every other value of it as `fixed`. The runtime's other
  model-key variables get no value in the runtime's process environment: one from any
  source, the inherited environment included, is left out as `fixed`, one the runtime's
  preparation sets is left out too but not recorded as `fixed`, and behind a wall the
  name is unset inside. When the run has an authority, a variable that points at the CA
  bundle is still set to the bundle's path, even one of `model.keys`: one of
  `Spec.CAEnv` without a wall, one of `CAEnv` of `wall.Docker` behind one. The session
  drops every variable of `model.keys` and the endpoint variable from the `env` object
  of the `--settings` file, which Claude Code applies, and the file's top-level
  `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh` and
  `modelOverrides`, which set a key, cloud credentials or model ids in place of the
  default model provider credential; a value in Claude Code's other settings files can
  still reach it. A descriptor without a `model` section, a format it lists no key for,
  and an auth no key of that format has are `run_configuration_invalid`. A session whose
  spec has no runtime has no default model provider credential: the session chooses
  none, and its program gets no model key's variable, placeholder or endpoint. Its join
  request has `model_key` false, and the gateway's proxy sets no model key from the
  join's `200` until the session's `dev.qory.session.exited`; the join answer has no
  `model_provider_credential_name`. `Join` and `AgentEnv` refuse such a spec with a
  `ModelProviderCredentialName` before any request.
- A model key's placeholder contains its name: `qory-`, the name and
  `-sets-the-credential-outside-the-enclosure`, such as
  `qory-model-sets-the-credential-outside-the-enclosure`, `link.KeyPlaceholder` in Go.
  It ends as the stand-in does, so Claude Code's approval script covers it.
- A placeholder goes only into a variable for a credential. The session refuses,
  `run_configuration_invalid`, a placeholder of a host credential from the server that
  the runtime's descriptor denies, lists in its model `overrides` or `reserves`, reads
  its model `endpoint` from or reads a model key from; a host credential of the
  machine's with a model key's variable among its placeholders; and one of the run
  answer's `placeholders` that the descriptor denies, overrides or reads its endpoint
  or a model key from, or that the runtime declares or reserves and no credential has.
  A tool's placeholder, such as `GITHUB_TOKEN`, passes.
- The link's run answer's `credential_hosts` has `auth` for a credential from the
  server and for a local model provider credential, and `format` and `endpoint` for a
  model key from either. The run answer has `default_model_provider_credential_name`,
  the default model provider credential's name. `server.LinkCredentialHosts` has `Auth`,
  `Format` and `Endpoint`, and `server.LinkRunAnswer` has
  `DefaultModelProviderCredentialName`.
- `dev.qory.run.policy_applied`: behind a wall `credential_variables` lists the
  variable each credential's placeholder is in, `{credential, name}`, with a name's
  phrase in place of a credential's name or a variable that contains `qak_` or `qrk_`.
  The gateway leaves `credential_variables`
  out of the members it matches.
- The refusal `model_key_missing`, in `refusal.Decides`: a run whose run answer has
  `credential_hosts`, behind a wall or, without one, with a credential whose placeholder
  is a model key's variable, whose runtime's `model` section has `keys`, and that has
  no model key, as the contract's §Variables, A model key, says. Its names are the
  model keys' variables.

- The link's run answer has `credential_hosts`: the hosts and placeholders of each
  credential the gateway holds for the run, so the session can tell which hosts the run's
  credentials cover. `server.LinkRunAnswer.CredentialHosts` contains it, and is empty for
  a gateway that sends none.
- `api-format.schema.json`, the fixed list of model API formats: `anthropic-messages`,
  `openai-responses`, `openai-chat` and `gemini`. A schema that uses the list refers to
  the whole file with `$ref`.
- A runtime descriptor may have `model`: the API formats the runtime sends, and where a
  composer writes a run's model id, effort value and model endpoint, each in a flag, a
  setting or a variable, the endpoint in a variable only. The Claude Code descriptor
  has one, and `runtimes.json` lists it. In Go, a described runtime implements
  `runtimes.Model`, whose `Model` method returns the section.
- A descriptor's `model` may list `overrides`, the variables that would override the
  model id or effort value a composer writes. Behind a wall the session leaves out the
  server's, the run's, the machine's and the harness's value of each, the harness's
  computed value included, records it as `denied`, and unsets the name inside when
  nothing else sets it; without a wall nothing changes. The Claude Code descriptor
  lists 14, among them `ANTHROPIC_MODEL` and `CLAUDE_CODE_EFFORT_LEVEL`.
- `server.ShownLabels` and `server.ShownAbout`: a run's labels and what it is about as
  Forager sends them to Qory Apiary. A label's key or value, and `about`'s `kind`,
  `title` and a subject's `title`, that contains `qak_` or `qrk_` in any case is `(a
  name that contains an access key secret)`, or `(a name that contains a run key)` when
  it contains `qrk_` and no `qak_`. Of two labels whose keys become the same phrase, the
  one whose key sorts first is kept. A subject whose `type` or `ref` contains a prefix
  is left out, and so is a subject's `url` that contains one. In `details`, a string is
  `(a value that contains …)` and a member name the name's phrase; of two members whose
  names become the same, the first is kept, and details that grow past 8192 bytes are
  left out. `accesskey.ShownError` takes nil and returns it.

- `dev.qory.run.started` has `preparation`, the run's preparation as the caller gave it,
  when the run has one.
- The server's variables may set `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES`, the
  system and the repositories a session's setup commands may use: the built-in `QORY_*` deny
  entry leaves the server's values of these two names in, by these names exactly. Set
  by any other source, they stay reserved as any `QORY_` name.
- `dev.qory.run.policy_applied` has `ceiling_paths`: the path rules of each ceiling a
  run's policy file was put under with `gateway.Policy.Under`, by host, one object per
  ceiling that has any. The link's `applied` carries it too.
- A policy's `image` may name an image by its reference pinned by digest,
  `NAME@sha256:` and 64 lower-case hexadecimal digits, as well as select one of the
  machine's by name. A reference with a tag, without a digest or in upper case is
  `run_configuration_invalid`, in a node's policy file and in a run configuration alike.
  `policy.CheckImage`, `policy.CheckImagePrefix` and `policy.ImageAllowed` hold the
  grammar and the prefix rule.
- `policy.EndpointHost` reads the host of an `https` base URL, such as
  `ANTHROPIC_BASE_URL`'s value, in the form `policy.Host` gives. `policy.CredentialFor`
  reports whether a credential's hosts are for a host, by the rule the gateway's proxy
  picks a request's credential by.
- A run configuration's `image`: the image a run starts in, named by digest beside its
  `security_policy` and run only under the machine's `images.allow`.
- The refusals `image_not_allowed`, a reference under none of the machine's
  `images.allow` prefixes, and `image_user_root`, an image whose user is root, both in
  `refusal.Decides`.
- The link's run request has `images.allow`; its answer has `relay_image`, the image the
  relay starts from, and `reference: true` on an `image` the policy names by reference.
- A run configuration's `credentials`: at most 16 credentials whose values the server
  stores for the run, with no value. An API credential, a model key, is `{name,
  format, endpoint, auth, key_prefixes}`: the gateway sets its value on every path of
  the endpoint's host alone. `endpoint` is `https`, with a host, an optional port and
  path, and no user, query or fragment. A host credential is `{name, apply,
  placeholders}`, with 1 to 16 `apply` items of `{hosts, scheme, username, header,
  paths}` and exact hosts. Forager checks the member against
  `run-configuration.schema.json`, and refuses a name twice, an `auth.header` that
  frames the request or that the proxy sets, the same for an item's `header`, a
  placeholder that
  `denied-variables.json` covers, and an endpoint from which `policy.EndpointHost`
  reads no host, each `run_configuration_invalid`. `server.RunCredential` has `Format`,
  `Endpoint`, `KeyPrefixes` and `Apply`, and `Applies` returns the items a value is set
  on.
- `key_prefixes`, on an API credential, optional: 1 to 4 literal prefixes, each 1 to 32
  characters of printable ASCII without a space. The gateway refuses a stored value
  that starts with none of them, `run_configuration_invalid`, without printing the
  value.
- A run configuration's `default_model_provider_credential_name`: the name of the
  default model provider credential, the model key the runtime starts with, an API
  credential of `credentials` or a local model provider credential. A run with two or
  more model keys, the server's and the local ones together, needs it; with one, that
  one is the default model provider credential. A name of a host credential, of no model
  key of the run, and none beside two or more model keys are
  `run_configuration_invalid`. A reload that changes the field fails with the fix on the
  first line, `Start a new run to change default_model_provider_credential_name.`, and a
  second line such as `run configuration <url>: the run started with
  default_model_provider_credential_name unset, and this run configuration sets it to
  "first"; the policy in force stays` or `run configuration <url>: the run started with
  default_model_provider_credential_name "first", and this run configuration leaves it
  unset; the policy in force stays`. A reload whose default model provider credential
  differs from the run's fails too, without `default_model_provider_credential_name`:
  `Start a new run to change the default model provider credential.`, and a second line
  such as `run configuration <url>: the run started with the model key "first"; this run
  configuration has one model key, "second", and no
  default_model_provider_credential_name; the policy in force stays`. A reload whose
  credentials differ fails with `Start a new run to use other credentials.` on the first
  line. The gateway reports each of the three with `the reload failed: ` at the start of
  the second line. `server.RunConfiguration` has `DefaultModelProviderCredentialName`,
  and `server.CheckCredentials` takes it.
- The gateway sets a run configuration's `credentials`, with or without a wall. When the run
  starts it sends a secrets request under the access key, for the digest it computes of
  the document's bytes, opens the answer with `sealed.Open`, and the proxy sets each value
  in place of a credential of the machine's that claims one of its hosts, of the same
  name or another. Without `secrets` in discovery, with a fixture pin or access
  key, or with a value a header cannot hold, it is `run_configuration_invalid`. A reload with other `credentials` fails, and the policy
  in force stays. A `TRACE` or `TRACK` through `CONNECT` to a host that gets one is
  denied with the rule `wall:echo-method`. A run configuration without `credentials`
  runs as before.
- `expires_at` and `apply` in a sealed plaintext's value: the gateway fetches the value
  again 5 minutes before it expires and on a 401, at most every 30 s. A request lists
  the entries that are due, with entries due within 30 s of each other in one request,
  under the digest of the run configuration in force. The answer's value takes the old
  one's place, whose bytes the gateway overwrites with zeros; a failed renewal keeps the
  old value and reports `run <run id>: If this repeats, check Qory Apiary:
  credential "forge" was not renewed: <cause>`, also for an `expires_at` that has
  passed. At `expires_at` with no renewal, the gateway writes
  `Start another run once Qory Apiary answers: credential "forge" expired at
  2026-10-24T13:00:00Z` to the run's record as `dev.qory.run.log` and sets the value no
  more. `apply` may narrow the entry's items and never widen them, and a renewal keeps
  the start's; a value that expired before the run started, or an item outside its
  entry, is `run_configuration_invalid`. A value without `expires_at`, such as a model
  key, is never renewed. `sealed.Values` has `ExpiresAt`, `Apply` and `Replace`, and
  `sealed.Value` has `ExpiresAt` and `Apply`. The run answer's `credential_hosts` has
  one entry per `apply` item of a host credential from the server, each with the
  item's hosts and auth, and the credential's placeholders on the first.
- `purpose` on a run configuration's host credential, `harness` or `work`, absent
  meaning `work`: the stack proxy sets a harness credential, for qory's fetch of the
  harness definition, and the run's proxy never does. An API credential with `purpose`
  is refused by the schema. `server.RunCredential` has `Purpose` and `Harness`, and
  `server.PurposeHarness` and `server.PurposeWork` are the two values.
- `harness_hidden` in a run configuration, a boolean, fixed when the run starts: the
  open's `dev.qory.run.policy_applied` lists each harness credential by `name` and
  `purpose` alone, and the stack proxy's `dev.qory.run.egress` records have no `path`
  and no `path_rule`. `server.RunConfiguration` has `HarnessHidden`.
- `dev.qory.run.egress` has `channel: stack` on a record of the stack proxy's.
  `dev.qory.run.policy_applied`'s `credentials` entry has `purpose: harness` for a
  harness credential, and, under `harness_hidden`, `name` and `purpose` alone.
- The secrets request, `secrets-request.schema.json`, a signed `POST` to discovery's
  `secrets.url` for the values of a run configuration's `credentials`; its answer, the
  envelope of `secrets-answer.schema.json`, sealed with HPKE base mode, X25519,
  HKDF-SHA256 and AES-256-GCM, to the access key and signed under the server's key; and
  the plaintext it opens to, `sealed-plaintext.schema.json`. `fixtures/sealed/` contains a
  sealed answer with its vectors and an envelope refused at each step.
- The reference receiver serves the secrets endpoint, at `receiver.DefaultSecretsPath`,
  `/v1/secrets`, or `Handler.SecretsPath`, when the hook `Handler.Secrets` is set:
  `func(run receiver.Run, credentials []string) (values []receiver.Value, refusal
  *receiver.Refusal)`, one value for each credential the request lists.
  It seals the values to the access key the request verified under with `sealed.Seal`,
  signs the answer under the receiver's key and overwrites the values with zeros; it
  logs and stores none. `receiver.AccessKey.StoredSecrets` allows a key stored secrets,
  and discovery lists the configuration's `secrets` for such a key alone. A request is
  refused in the contract's order, then as a reload of the run would be; a digest that
  is not the one in force, or not one the run was answered with, is a signed `410`
  `run_configuration_superseded`, and a `credentials` list that is not some of the run
  configuration's names, in its order, a signed `409` `credentials_differ`.
  `receiver.MaxSecretsBody` is the bound of a request's body, 32 KiB.
- Package `sealed`: `sealed.Open` checks a secrets answer in the contract's order and
  opens it with an access key, returning the values by credential name as bytes that
  `Values.Clear` overwrites. A `Values`, a `Value` or a `Sealing` prints no value with
  any format verb, also as a field of a struct printed by reflection; `sealed.Seal`
  seals and signs an answer, for a receiver and the tests. Each refusal is one of the
  package's errors, and no error contains a value.
- `dev.qory.session.started` contains `bare`, `true`, when `SessionSpec.Runtime` is nil,
  so a reader can leave a session with no runtime out of what it records as the run's
  runtime. A session whose runtime the caller sets has no `bare`, even a bare runtime.
  The command may still be an agent, because Forager does not inspect it.
- In a run with no wall, the session writes a paused run's transcript itself before the
  runtime starts, as behind a wall, and starts the runtime with the resume arguments.
  It writes below `HOME` of the launch's environment, or below the user's home when
  that is empty, where it reads the transcript, makes each missing directory mode
  `0700` and replaces the file mode `0600`. A write that fails is known before the
  launch: the stderr lines stay, and the session's `dev.qory.session.resume` is
  `not_restored`, such as `Check that HOME of the runtime is writable: the write to
  <resume.path> failed: not a directory`.
- `RunStep` stops a step that writes more than 10 GiB into its writable places and its
  container's writable layer, as its time limit stops it. It checks every 2 seconds,
  from the disk space that the places took before the step started, so files already
  there, such as a clone, do not count. A file counts its blocks, once for all its
  names. The step ends `cancelled` with reason `out_of_disk`, `StepResult.OutOfDisk` is
  true, and `RunStep` returns `Make the step write less: it wrote more than 10 GiB.` with the
  step's time and folder on a second line, also written as the step's last line. The
  same check stops a step when the file system of a writable place has under 1 GiB free
  (`Free disk space on the machine, or make the step write less: under 1 GiB was
  left.`), which also covers files the step deleted but keeps open and folders that
  Forager cannot read. The free space is read apart from the count of bytes, and also
  on the disk of the engine's folder of writable layers when it is on this machine.
  `wall.StepWrapper` has two new methods: `StepSize`, which the Docker wall answers
  with `docker inspect --size`, and `StepDataDir`, Docker's `DockerRootDir` from the
  engine check's `docker info`, or `""` when that folder is missing here, as on Docker
  Desktop or with a remote daemon.
- A step runs under the engine's default runtime, never under the run's, also in a run
  with nested Docker: a runtime such as `sysbox-runc` lets a process mount, so a step
  could mount over its read-only places. `RunStep` refuses a step in a run whose image
  sets a runtime that `wall.StepRunRuntimes()` does not list, such as `runsc`, with
  `Run steps in an image with a runtime that steps support.` and the image, its runtime
  and the listed runtimes on the second line. `wall.StepRunRuntimes()` returns
  `default_runtimes` and `run_runtimes` (`sysbox-runc`) of `wall/step-runtimes.json`.
- `HostProxy` returns `Call RemoveSetup before HostProxy: the setup container with
  Unprivileged can write the run's binds.` while a setup container started with
  `SetupSpec.Unprivileged` runs, so host work with the run's credentials does not read
  the binds while commands with no credential can still change them. `PushProxy` waits
  for every setup container. `StackProxy` returns `Call RemoveSetup before StackProxy:
  the setup container with Unprivileged can write the run's binds.` in the same case,
  since it sets the harness credentials.
- `Setup` with `Unprivileged` and `RunStep` close every open host proxy and stack proxy
  before the container starts, as they close the push proxies, so no host proxy takes
  connections while that container can write the run's binds.

#### Changed

- Behind a wall, a runtime's session id is 1 to 128 ASCII letters, digits, `-` or `_`,
  starting with a letter or digit, in place of a UUID in lower case: the session reads,
  restores and reads the usage of a transcript under such an id. An id with `/`, `.`,
  `*`, NUL or a newline, or over 128 bytes, still gets none. The fix line is now `Use a
  runtime whose session ids are 1 to 128 letters, digits, - or _, starting with a letter
  or digit`. An id that equals, in all but case, another session id of the run or the id
  of a file below `resume.prefix` gets none either, with the line `Use session ids that
  differ by more than letter case. Id "<id>" matches transcript "<path>" in all but
  case.`: on a case-insensitive folder both map to one file. Without a wall, a
  `resume.subagent_path` with `{session_id}` matches nothing for an id of another shape.
  The descriptor member `resume.session_id_from`, default `session_id`, is the member of
  a hook's input that contains the session id; it and `resume.path_from` are dotted
  paths, so `sessionId` and `transcriptPath` pass. `runtimes.Resume` adds
  `SessionIDFrom`, `PathIn` and `SessionIDIn`. Claude Code and Codex run as before.
- The enum of `events/run.refused.schema.json` adds `wall_required`, `internal` and
  `credential_conflict`: the gateway writes the first two in its own
  `dev.qory.run.refused`, and a session still cannot post them on the link.
  `link-batch.schema.json` adds only `credential_conflict`, a code of
  `refusal.Decides`, to the codes of a run.refused and the reasons of a
  session.exited.
- Two credentials, or two apply items of one credential, that claim one host where one
  has no paths or their paths overlap are `credential_conflict`, a `403` from `gateway`
  whose names are the credentials' names, one name for two items of one credential. The
  message is the same text as before. Before, the run failed with a `500` `internal`.
- `mask.MaxSecretSize` is 16384, the largest sealed value, so a session secret can be
  masked; key shapes keep 4096 under `mask.MaxShapeSize`.
- `mask.Masker.AddSecret` also looks for a value with a line break as a terminal writes
  it, each `\n` as `\r\n`. A setup command's output is masked as one text before it
  is cut into lines, so a value with a line break, or over 4096 bytes, is masked too.
- A secrets request's `credentials` is optional: a request has `credentials`,
  `session_secrets` or both. The sealed plaintext's `credentials` and `values` are
  optional the same way, present together.
- With nested Docker, a container the agent starts with `--security-opt
  no-new-privileges`, `no-new-privileges=true` or `no-new-privileges:true` now starts.
  Before, the filter on the inner daemon's socket refused every security option, so a
  build that starts its containers with `no-new-privileges` failed. Every other security
  option, `no-new-privileges=false` included, is still refused.
- `Run.SwitchImage` now takes a switched image with nested Docker, when its entry of
  `ImagePrefixes` sets `Docker`. Before, a switched image never had nested Docker.
- A failed resume prints two lines: `This run starts without its earlier conversation,
  which could not be restored.`, then the fix, a colon and the cause.
- For a forge token or a model key passed as a variable, such as `GH_TOKEN` in
  `wall.env`, the fix is now to remove it, as the agent gets the credential from the
  gateway, and to define it under `gateway.credentials` in `forager.yaml` only on a run
  with no run key. Before, the fix was to move it to the gateway section of
  `forager.yaml`, which qory refuses on a run with a run key.
- Every session, with or without a wall, and every container the wall starts get
  NODE_USE_ENV_PROXY=1, so Node's fetch and https use the run's proxy (Node 24.0 and
  later, 22.21 and later). `link.ProxyEnv` returns it last, and
  `denied-variables.json` lists it in `names`. The limits are in
  [docs/wall.md](docs/wall.md#the-proxy-variables).
- An `auth` (`auth.schema.json`), an adapter's answer (`credential.schema.json`) with
  its `apply` items, and the data of a `dev.qory.run.exited` accept a member that their
  schema does not define. The member is ignored and the rest is read. Each has an
  optional `must_understand`, a list of JSON Pointers counted from the object, such as
  `["/account_header"]`; an adapter's answer and each of its `apply` items can have
  one. An object whose list contains a pointer to a member that Forager does not define
  is refused, and so is the document that contains it. List a new `auth` member that
  changes how or where the key is sent in `must_understand`, and so a new member of an
  adapter's answer or of an `apply` item that narrows where, when or with which token
  the secret is set. An unknown `scheme` or `format` is still refused, and the other
  objects keep their rule. A reader of `runtimes.json` follows the same rule for each
  runtime. README §Versions, Members a reader does not define, has the rule.
- A configuration whose `version` is `1.0` or `1e0` fails with `Write /version as a whole
  number, such as 1, with no fraction or exponent`. Before, it failed with the decoder's
  error.
- A run with a run key writes neutral values in its events: `dev.qory.run.started`
  has no `host`, `dir` of `dev.qory.session.started` is `/workspace`, `command` and
  `args` have `<run>`, `<home>` and `<inputs>` at each occurrence of the run
  directory, the harness home and the inputs directory, wherever the path is not
  part of a longer name, in one pass, and `harness` is left out. `cwd` of
  `dev.qory.runtime.started`, `prompt` of `dev.qory.runtime.prompt_submitted`, and
  Forager's stderr lines for a failure after `dev.qory.session.started`, the
  session's and the setup runner's inside the wall, have the same placeholders, with
  `/workspace` for the working directory in `cwd` and `prompt`. A tool's input and output, every other member of a runtime event and
  a setup command's output keep their paths as the agent wrote them. `Join` refuses
  `/` as the harness home or the inputs directory of such a run. The session reports
  the host name, the directories on the machine, the command and the arguments as
  the session starts them, and the harness sources to `OpenSpec.Report` in one line
  per session, `session <n> starts on this machine: ...`. A run without a run key
  writes the values of the machine, as before.
- A setup record of the `line` event has `runner: true` on a line the runner writes
  when it cannot start or wait for the command.
- `dev.qory.run.step_started` of kind `setup`: Forager writes one per setup command, in
  a separate container or inside the wall. Before, Forager wrote no `setup` step.
- `dev.qory.session.started` contains `setup_commands`, the names of the session's
  setup commands, in place of `preparation`.
- `dev.qory.run.started` is written at the open of a run, before its host work and
  before any session, with `opened_by: "run"`. It requires only `opened_by` and
  `forager_version`, and keeps `host`, `wall`, `labels` and `about`.
- `dev.qory.run.exited` is written once, at the close, with the caller's outcome:
  `state` any of the four, `paused` only with `model_key_limit`, `reason` none,
  `timeout`, `interrupted`, `no_session` or `model_key_limit`, and `exit_code` the run's
  exit code, no longer the runtime's exit status.
- `dev.qory.run.policy_applied` is written at the open with an empty `variables`, at
  each join with that session's `variables`, `credential_variables` and
  `harness_hosts`, and at each reload, as before.
- `dev.qory.run.log` is one chunk of a session's output, with the session's number as
  `session`, or of the run's host work before the first join, between joins, or after
  the last join and before the close, which the caller writes with `stream: stderr`
  and no `session`.
- The run answer's `default_model_provider_credential_name` is the run's default model
  provider credential, the key a session starts with when its join request contains
  none; the join answer's `model_provider_credential_name` is the key each session
  starts with.
- Several host credentials may claim one host when each has `paths` and no path of one
  overlaps a path of another: the proxy sets the credential whose paths match the
  request, and a request no credential's paths match gets none. A credential without
  `paths` stays alone on its hosts. Two credentials whose paths overlap are no run:
  "give the credentials <a> and <b> paths that do not overlap on <host>, or claim it in
  only one of them: their paths <p> and <q> overlap".
- A request on a host with a credential passes with no credential set when the run
  policy's `egress.paths` for the host match it and no credential's paths do, under
  `enforce` too. Every other list of path rules that lists the host, the node's or a
  ceiling's, must match it as well.
- `wall_required` has the names `tools`, `paths` and `image=<name>`, never
  `credentials`. Its message for tools and path rules reads "run it with a wall: the
  policy selects tools or has path rules, and without a wall a program that ignores
  the proxy is bound by neither". The run answer's `certificate_authority` is present
  with or without a wall, whenever the gateway reads inside HTTPS for the run, and
  always with a server. The `wall:` rules of `dev.qory.run.egress` keep their names,
  and `wall:echo-method` and `wall:ambiguous-path` now appear in the records of runs
  without a wall too.
- The built-in deny list, `denied-variables.json`, has `NODE_OPTIONS`, `LD_PRELOAD`,
  `BASH_ENV` and `HOME`. A value of one of them from the server, the run, the machine,
  the harness's defaults or the harness's computed values is left out and recorded as
  `denied`; the value the run inherits applies. A run configuration's credential with
  one of them as a placeholder is `run_configuration_invalid`.
- Behind a wall, the session keeps a value of the runtime's model endpoint variable,
  `ANTHROPIC_BASE_URL` for Claude Code, of the server, the run, the machine or the
  harness's defaults, when its host is a host of the run's model credential in the
  run answer's `credential_hosts`, and leaves any other value out in place of the
  runtime's `denies`. The harness's computed value of it, which reached the runtime
  whatever its host, is left out too when uncovered. The value the run inherits is not
  checked. `dev.qory.run.policy_applied`'s `variables` records a kept value with
  `kept`, and a value left out as `endpoint_uncovered` or `endpoint_unreadable`.
  Without a wall nothing changes. In a run with a default model provider credential, the
  session sets the variable to the default model provider credential's endpoint instead,
  and the endpoint rule does not apply.
- A run configuration's digest, `X-Qory-Run-Configuration`, is `sha256=` and the
  lower-case hex SHA-256 of the exact bytes of the document as the server sends it; the
  contract called it opaque before.
- The registration bodies, `server.Registration.Body` and
  `server.GatewayRegistration.Body`, send the labels and about as `server.ShownLabels`
  and `server.ShownAbout` give them, and so do `run.started` and the gateway's
  `run.registered`. `run.started.schema.json` admits the two name phrases as a
  label's key, and `server.CheckLabels` takes them. The reference receiver keeps a
  registration's labels and about as the two functions give them, and answers an
  attach with that copy. `server.ShownAbout` keeps `details` byte for byte when no
  string or member name in them contains a prefix, and the receiver keeps an about
  without a prefix as the body has it.

- `server.Client.Discover` refuses a configuration document whose `run.url` contains
  `qak_` or `qrk_` in any case, as a document the schema refuses: `run.policy_applied`
  sends `run.url` as a URI, and no phrase is one.

- The Claude Code descriptor declares no secret and requires none: its `secrets` have
  no `declares` and no `one_of` group, and in `runtimes.json` its `declares` and
  `one_of` are `[]`, no longer `api_key` and `oauth_token` and the required group
  `model_key` of both. Its model keys are in `model.keys`, and the run's model key is a
  model key from the server or a local model provider credential. A descriptor may still
  define `declares` and `one_of` groups.
- Enrolment: an access key can belong to an adapter, `node_kind` `adapter` with an
  `na_` id.
- Enrolment: an access key can be a diagnostics key, `node_kind` `diagnostics` with a
  `dg_` id, enrolled with a `qecd_` code. Forager catches and phrases `qecd_` as it
  does the other enrolment codes, and the error of a malformed code or of a built image
  with a secret's prefix lists `qec[npgidr]_`.
- Enrolment: an enrolment code's prefix names the kind of key it enrols, `qecn_` a
  node's, `qecp_` a node pool's, `qecg_` a gateway's and `qeci_` an integration's
  (node_kind `adapter`), in place of `qec_`, which is refused. `accesskey.CodeKind`
  reads the kind, and `EnrolmentRequest.VerifyAnswer` refuses a `201` of another kind
  with an `accesskey.KindError`.
- A new instance id is `i_` and 26 lower-case Crockford base32 characters, no longer 22
  base64url characters, so it can no longer contain an access key's or a run key's
  prefix by chance.
- The `credentials` merge row: behind a separate gateway, a walled run gets the
  gateway's selection when the server's selects none.
- `wall:echo-method` covers a host of every credential, the machine's included, and
  its denial is a `405`. `dev.qory.run.egress` takes the rule `wall:plain-request`, a
  plain request to a host that gets a credential and that the policy allows, denied in
  either mode. The contract's §Credentials has The answer: what the proxy replaces in
  an answer from a host that gets a credential, and what it does not.
- A run key's `gateway_url` is at most 300 characters: `https://`, a host of DNS
  labels joined by dots or an IPv6 address in brackets, and an optional port from 1 to
  65535 with no leading zero. `runkey.Parse`, `runkey.Verify` and `Key.Sign` refuse
  any other URL, such as `https://:443`, `https://host:`, port 0 or a host with an
  underscore or a trailing dot, which they accepted before.
- The contract's README, §Enrolment, states the enrolment limit per source address:
  which requests it counts, that a request past it gets the unsigned `429`
  `rate_limited` before any `401`, Qory Apiary's defaults of 1 request a second, in
  bursts of at most 10, per source address, and 1 a second, in bursts of at most 5, per
  code, and the `Retry-After` of each `429` of the server. Before, it stated no rate and
  no `Retry-After`. `enrolment.schema.json` describes the `Retry-After` too. The
  revision stays 1.

#### Removed

- `runtime_version` of a runtime descriptor: a descriptor pins no version, since the
  session starts the runtime the caller installed. The descriptor schema refuses a
  descriptor that sets it, so remove it from a descriptor of yours. The Claude Code
  descriptor had `2.1.316`.

#### Fixed

- The contract says that a retry of a run code's redemption by the same public key needs
  a newer `timestamp` than the last accepted redemption's, else it is `401`.
- A subagent's `dev.qory.runtime.text` from Claude Code has `agent_type`: the descriptor's
  text rules read `subagent_type`, the member Claude Code writes on a subagent's output
  line. Before, they read `agent_type`, which that line does not have.
- A step container in a run with `HarnessHidden` masks the harness's text when the new
  `StepSpec.HarnessHome` is set: in its lines, `StepResult.Output` and the error of
  `RunStep`, as a session does. Before, a step that read the harness home, such as an
  image resolver, showed the harness's text in all three.
- `fmt` and `encoding/json` print `server.LinkRunAnswer` with the image's `ref` and
  `relay_image` without their user information. Before, a log of the run answer printed
  a registry's credentials in either.
- The refusal of `server.CheckConfigurationImage` shows a run configuration's image
  that is not pinned without its user information: `user:pw@registry.example/agent:1` is
  `registry.example/agent:1` in the refusal. The gateway's log of a failed reopen and
  the session's report of a failed reload print that refusal. Before, they printed the
  registry's credentials.
- The server package printed a value as written in these messages, and now prints `(a
  value that contains an access key secret)` or `(a value that contains a run key)` in
  place of a value that contains `qak_` or `qrk_` in any case: a server document's name
  and error; a URL in a request's or an answer's error, and the transport's error; the
  decoder's and the schema's error of a document Qory Apiary answered; a pointer or a
  member name in an answer's refusal; the gateway's proxy address, its certificate
  authorities' file and its URL behind a separate gateway; the text of a gateway's
  refusal; and an outcome's state. A variable's name, an image and a label's key print
  the name's phrase. `accesskey.Refusal.Error` prints its names as
  `accesskey.ShownNames` gives them. A run answer and a local link, as `fmt`,
  `encoding/json` and `log/slog` print them, show the phrases in place of labels,
  variables, documents, placeholders, reserved names, images, the socket and the files'
  paths. An outcome's `reason` is sent as the name's phrase. `policy.Error`,
  `internal/jcs`'s number error and the sink's reports print the value's phrase. A fixed
  reason that names a prefix, such as a run key's "it does not start with qrk_", prints
  as it is.

- `json.Marshal` of a run answer whose `policy` or `applied` contains `qak_` or `qrk_`
  failed, and a prefix written with an escape, such as `q\u0061k_`, printed as it was.
  A string or member name in either document is now read decoded, and the document
  prints as the value's phrase, a JSON string. A delivery's transport error, to the
  server and over the link, a via's errors, the dial of a separate gateway and the
  reference receiver's store file errors print the value's phrase in place of one that
  quotes a URL, an address or a path with a prefix. They still wrap the error, so
  `errors.Is` and `errors.As` find it. So do `link.Local.DialContext`'s error and the
  reference receiver's `File.Close`.

- A pin whose key contains `qak_` or `qrk_` in any case, about one key in 27,000, is
  read: `server.Parse` and `accesskey.ParsePin` leave each entry's `public_key` that is
  one valid key out of the secret check, written in a form
  `accesskey.SecretInPinDocument` lists; the check still covers `alg`, the entry's
  other members, a key that starts with `qak_` or `qrk_` in any case, and the rest of
  the document. `accesskey.SecretInPinDocument` and `accesskey.SecretInPinEntry` hold
  the rule.
- The contract's texts for `read_needs_wall`, `read_needs_setup_outside`,
  `read_needs_no_nested_docker` and `read_needs_setup_removed` use the term read run, a
  run whose workspace qory binds read-only for the agent. Before, they said the run's
  workflow is read-only, which is false for a run of a `write` workflow that qory binds
  read-only. The codes stay.

#### Security

- `mask.Masker` masks a secret of several lines whole and by its lines, such as a line of a
  private key.
- `golang.org/x/text` is 0.45.0. Versions before 0.41.0 could hang or crash on invalid input.
- With nested Docker the agent reaches the inner daemon only through a filter on
  `/var/run/docker.sock`; `dockerd` listens on `/run/qory/dockerd/docker.sock`, which only
  the enclosure's root reaches. Before this change the agent reached the daemon
  unfiltered, and a container it started could undo the wall's read-only places. The
  filter refuses, with `403` and a one-line `message` the docker command prints, such as
  `qory: --privileged is not allowed in this session`: a privileged container or exec;
  the host's PID, network, IPC, UTS, user or cgroup namespace; added capabilities,
  devices, GPUs, device cgroup rules and security options other than
  `no-new-privileges`; a runtime other than `runc`;
  `MaskedPaths` and `ReadonlyPaths`; a bind outside the working folder, with
  `bind-recursive=disabled`, or read-write over a read-only path; a mount type other
  than bind, volume and tmpfs; a volume driver other than `local` and any volume option;
  a network driver other than `bridge`, such as `macvlan`; a build with
  `--network=host` or a form body; a body on a container's start; a body with an object
  key that is not ASCII or a key twice in one object, also in another case, at any depth;
  and the plugin, swarm, service, node, task, secret and config endpoints. It checks
  HostConfig's fields at the top level of a create's body too, where a daemon older
  than Engine 25 reads them, and passes on each body it checks encoded again. BuildKit
  grants no build the host's network. The filter opens each bind's source in the
  working folder without following a link and gives the daemon a bind of what it
  opened, so a link put in the source's place after the check changes nothing, and
  removes that bind with the container. When a container the agent started ends, and
  again when it is removed, the filter gives the agent's user and group every entry in
  its binds that another user or group owns, a link itself and never what it points
  to, before it passes on the answer to the agent's wait for the container. It leaves
  out what a container that still runs binds or takes with `--volumes-from` until the
  last such container ends. When the launch ends, the filter stops the containers that
  still run, each with 3 seconds before the daemon kills it, and hands back their binds
  before the agent's container exits: `wall.Nest` stays the launch's parent, as the
  enclosure's root, and exits with the launch's status after the hand-back.
- `denied-variables.json` lists `IS_SANDBOX` and `CLAUDE_CODE_BUBBLEWRAP`: either one
  lets Claude Code started as root run in its `bypassPermissions` mode, which asks
  before no tool call. A value of the server's, the run's, the machine's or the
  harness's, and one passed as `AGENT_IS_SANDBOX` or `AGENT_CLAUDE_CODE_BUBBLEWRAP`, is
  left out, recorded as `denied`, and the run starts. Claude Code's copy of the env of
  a harness's `--settings` file leaves out both names in any letter case. The image's
  `ENV` is not changed. A credential placeholder of either name is
  `run_configuration_invalid`, and `Setup` refuses the variable. `Join` still passes a
  value from `SessionSpec.Env`, as it does for `PATH`.
- The Claude Code descriptor denies 10 more variables, so no value of the server's, the
  run's or the machine's reaches Claude Code, and a walled run has them unset.
  `CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD`, `ANTHROPIC_GOOGLE_CLOUD_BASE_URL`,
  `CLAUDE_CODE_USE_GATEWAY` and `CLAUDE_CODE_USE_MANTLE` switch Claude Code to Google
  Cloud's, a gateway's or Mantle's endpoint. `CLAUDE_CODE_CUSTOM_OAUTH_URL` and
  `CLAUDE_CODE_CLIENT_DATA_URL` move the host of the login and the host client data goes
  to. `CLAUDE_CODE_REMOTE` turns on the mode of a cloud session.
  `CLAUDE_CODE_API_BASE_URL` moves the API's host when `ANTHROPIC_BASE_URL` is unset, as
  it is behind a wall with no API credential. `CLAUDE_CODE_REMOTE_SETTINGS_PATH` moves
  the remote settings file. `BUN_OPTIONS` loads code into Bun, which Claude Code's
  native binary is built with, so an image's value of it is unset inside too. Each is
  in the Claude Code 2.1.325 binary.
- `denied-variables.json` lists `BUN_OPTIONS` beside `NODE_OPTIONS`: `BUN_OPTIONS`
  with `--preload` runs a file before a program built with Bun, so no value of the
  server's, the run's, the machine's or the harness's reaches any runtime.
- The Claude Code descriptor's `fixed` sets `DISABLE_AUTOUPDATER=1` in every Claude Code
  launch, walled or not, in the launch and in the `--settings` copy. With it, Claude Code
  does not update itself, so the session runs the version the caller installed. A value
  of it from the server, `--env`, `wall.env`, a harness default or the environment the
  run inherits no longer applies, and `dev.qory.run.policy_applied` lists the values
  that lost.

### Gateway

#### Upgrading

- Match `apiary_unavailable` in place of `control_plane_unavailable`, the gateway's `502`
  to a host call that got no valid answer. Forager's texts, the docs and the
  contract say Qory Apiary where they said control plane.
- Expect `model_key_switch`, `paused`, for every API format after a model provider's
  `401` for a model key, when a key of the session's key group is usable or has its
  renewal pending. Before this change the reason needed `openai-responses` and another
  usable key, and a run whose only key was a login waiting for its renewal ended
  `model_key_limit`. So a run with `anthropic-messages` keys, and a run with one key,
  can now end `model_key_switch`: continue it on a usable key, or once the renewal
  returns a value. `model_key_limit` comes after a limit refusal the proxy passed, and
  when no key is usable and one is in cooldown, also when a `401` took another key out
  of use. `model_key_unauthorized`, when every key is out, does not change, and
  `stop` has no new value or member.
- Print an adapter's answer as one JSON object in UTF-8 with each member name once,
  and member names in the case `credential.schema.json` has them: the gateway reads
  the answer with `encoding/json/v2`, so `TOKEN` never sets `token`. An answer with a
  member name twice or with invalid UTF-8 is no run, `Fix the adapter's output: one
  JSON object in UTF-8, each member name once`. Write `expires_at` with an upper-case
  `T` and `Z` and a second below 60: another is no run, `Write expires_at as RFC 3339
  with an upper-case T and Z, seconds 00 to 59`.
- Expect one key group per `group` value of a run's API credentials, each with its
  rotation, cooldowns and stop apart from the others' (contract README §Credentials,
  Several model keys). A join request with a key of a group in
  `model_provider_credential_name` gets that group's active key. For a group other than
  the default model provider credential's that no session used yet, it gets that key,
  or, when that key is in cooldown or out, the key a limit refusal switches to: a key
  with no known reset first, then the key whose reset is closest, and among equals the
  first by the order. With no key of the group usable, it gets that key: the session's
  first request gets the gateway's `429` with no `Retry-After`, and the answer to its
  next batch has `stop`: `model_key_limit`, or `model_key_unauthorized` when a 401 took
  the group's last key out. A join request with no `model_provider_credential_name` gets
  the default model provider credential's group. The proxy sets the active key of the
  session's group alone, on a request with that group's placeholder. With every key of
  the session's group in cooldown or used up, the session stops, and the run pauses at
  that session; with every key of the session's group out after a `401`, the session
  ends `model_key_unauthorized`, `failed`, with no continuation. A key of another group
  never takes the place of the session's group. The model keys reports list the keys of
  every group. A local model provider credential is in no group, as before. A run whose
  default model provider credential is a local model provider credential has key groups
  for its keys from the server, and sends model keys reports for them.
- Write each path of a machine credential's `paths` in `forager.yaml` without a `.` or
  `..` segment, an empty segment, a backslash, or an encoded slash, backslash, dot or
  percent sign, also before a segment's first `;` or `%3B`. The gateway does not start
  with such a path (`policy.UnclearPath`), as the server refuses it in a run
  configuration: the proxy denies every request path with one, so the path matches no
  request.
- Update the gateway before the sessions that write `peak_memory_bytes` and
  `cpu_time_ms` on `dev.qory.session.exited`. A gateway built with an older contract
  does not have them, and ends the run `failed` with `batch_refused` at the batch that
  contains the session's `dev.qory.session.exited`. A session behind a wall writes them
  from the first session whose runtime exits, on a machine with cgroup v2.
- Update the gateway before the sessions that write `dev.qory.runtime.text`,
  `dev.qory.runtime.tool_result` or `dev.qory.runtime.tool_denied`, or `line`,
  `truncated` and `summary`. A gateway built with an older contract does not have them,
  and ends the run `failed` with `batch_refused` at the first batch that contains one. A
  session with Claude Code writes `summary` from the first call of a tool that
  `tools.summary` lists, on pipes or on a pseudo-terminal, and `line`,
  `dev.qory.runtime.text`, `dev.qory.runtime.tool_result` and
  `dev.qory.runtime.tool_denied` from the first stdout line that a rule maps, on pipes.
- Update a separate gateway before the sessions that use it. A session with no runtime
  writes `bare` in `dev.qory.session.started`. A gateway built with an older contract
  refuses a batch with `bare`, because the event's schema has
  `additionalProperties: false`.
- Update a separate gateway before you run a caller that writes a `copy` step. A
  gateway built with an older contract ends the run `failed` with `batch_refused` at
  the batch with a `dev.qory.run.step_started` of kind `copy`, because `copy` is
  outside the schema's `kind` enum.
- List a host that resolves to a private network address by name in the node's allow
  list, or a walled run can no longer reach it.
- Each run on a gateway now has limits: at most 256 connections open at once, and 50
  requests a second with a burst of 200. A run past one gets `429 Too Many Requests`
  with `Retry-After: 1`. Set `gateway.Config.RunLimits` higher if your runs need more.
- A separate gateway refuses a run key whose instance id contains `qak_` or `qrk_` in
  any case: the attach is answered `run_key_invalid`, 400. Before, the run attached and
  `run.registered` sent the instance id as it was.
- `gateway.Start` limits core dumps of the process that calls it and debugger access to
  it, for the life of the process. On Linux it calls
  `prctl(PR_SET_DUMPABLE, 0)`, so that a process of the same user without
  `CAP_SYS_PTRACE` can no longer attach to the gateway's process or read it under
  `/proc/<pid>/`. On macOS it calls `ptrace(PT_DENY_ATTACH)`, so a gateway's process
  that a debugger traces exits at `Start` with status 45. On both it sets
  `RLIMIT_CORE` to 0, soft and hard, which the programs it starts keep. A test binary
  gets none of these settings. If a call fails, the gateway does not start, and the
  error starts with the fix. Before, `Start` set nothing on the process.
- A `TRACE` or `TRACK` through `CONNECT` to a host of a credential of the machine's is
  now denied with the rule `wall:echo-method`, as one to a host of a credential from
  Qory Apiary was. The denial is a `405` whose first line is "qory: use a method other
  than TRACE or TRACK on this host."; before, a `403`. Use another method.
- A plain request to a host that gets a credential and that the policy allows, `http://`
  or an absolute-form `https://` sent without `CONNECT`, is now denied with the rule
  `wall:plain-request` in either mode, and nothing reaches the host. The denial is a
  `403` whose first line is "qory: send requests to this host as https:// through
  CONNECT."; before, the request went on without the credential, and its answer was
  passed on as the host sent it. Send such requests as `https://` through `CONNECT`.
- A request through `CONNECT` to a host that gets a credential goes to the host with
  `Accept-Encoding: identity`, and without `Range`, `If-Range`, `Upgrade` and
  `Connection`. An answer with a body has no `Content-Length` and comes chunked; an
  empty answer may have `Content-Length: 0`. If the host compresses its answer anyway,
  the agent gets a `502` whose first line is "qory: remove this host's credential from
  the policy, or serve the host through a tool."; a `101` is a `502` too. Before, the
  answer was passed on as the host sent it.

#### Added

- The gateway asks for a walled run's session secrets with its credentials when the run
  starts, never at a renewal, a reload or a reopen, and passes the values in the run
  answer. A run without a wall whose run configuration has session secrets is
  `wall_required` with `session_secrets`, before any secrets request. A session secret
  named like a machine's credential's placeholder is `placeholder_conflict`, and one
  named like a variable a machine's credential is read from is `variable_reserved`. A
  run answer of more than 1 MiB is `run_configuration_invalid`.
- The gateway reads the run request's `images.prefixes`: a reference under an entry with
  a runtime starts, and is switched to, under that runtime with the entry's nested
  Docker. `request.json` keeps the list, so a reopened run decides as its open did.
- The gateway reads the run request's `images.start`: a run whose policy selects no
  image starts in that definition, not the default. A name no definition has is `403`
  `image_unknown`; a reference, or a `start` without `definitions`, is `400`
  `invalid_request`. An image by reference, the image of a switch included, and the
  relay still use the default. `request.json` keeps `start`, so a reopen starts in
  the same image.
- A run can build its image and then switch to it. A join request with `build: true`
  is the build join: the gateway answers it with no session number, and the agent's
  join after it is session 1. A new `POST <run.url>/<run_id>/image`, switch_image,
  switches the run once to a pinned reference under `images.allow`, after the build
  join's step (kind `build_join`) exited and before any other join. The built image
  runs under the default image's runtime with no nested Docker. A credential with
  `build_only: true` is set only while the build join runs, from the gateway's `200`
  to it until its step's `dev.qory.run.step_exited`, and a host it alone claims makes
  the gateway give new members at each edge, whose `terminated` lists the hosts the
  proxy terminates then; at the switch the gateway drops
  it, closes every terminated tunnel to its hosts, and leaves it out after every
  reload and after a reopen, also of a run whose record has a numbered join. On each
  of its hosts it may share a path with one other credential. The switch's answer has
  the run's `credential_hosts` without it, which the session uses from then on. While
  the run holds one and has not switched, the gateway takes only the build join. New codes:
  `join_in_build_phase`, `build_join_used`, `build_join_after_switch`,
  `switch_not_ready`, `switch_after_join`, `image_switched` and `image_not_pinned`.
  Behind a separate gateway the switch is kept in `image-switch.json`, and a restarted
  gateway reopens the run in the switched image.
- `gateway.Config.MaskShapes`: the key shapes a deployment adds to the default ones. The
  gateway replaces a match of either with `***` in the lines of an adapter and of a tool
  that it reports. `gateway.Start` checks them with `mask.Merge` and returns its error,
  such as `Rename key shape 1: a default shape has that name.`
- The gateway reads OpenAI's limits for a key group of the format `openai-responses`
  (contract README §Credentials, Several model keys, and §The server, The model keys):
  - A ChatGPT subscription's `x-codex-primary-*` and `x-codex-secondary-*` headers:
    `-window-minutes` 300 is `five_hour` and 10080 is `seven_day`, `-used-percent` is
    the utilization, and the reset is `-reset-at` when it is after the answer's
    arrival, else the arrival plus `-reset-after-seconds`. Another length is written
    to the log of limit responses and is no window. A `429` rejects the windows at 100
    percent or more.
  - An OpenAI API key's `x-ratelimit-{limit,remaining,reset}-{requests,tokens}`, the
    windows `requests` and `tokens`, with a reset after a duration such as `6m0s`.
  - An error body's `error.code`. The quota codes `insufficient_quota`,
    `credit_balance_exhausted`, `organization_spend_limit_exceeded`,
    `project_spend_limit_exceeded` and `organization_usage_limit_exceeded`, and the
    type `insufficient_quota` with no code, are the window `spend_limit`. The log line
    of a limit response has the error code after the error type, when there is one,
    and starts `model key <name>: limit response`, which was `limit answer`.
  - In the streamed `200` of a `POST` to the endpoint's path and `/responses`, a
    `response.failed` event with the code `rate_limit_exceeded`, `slow_down` or a quota
    code puts the key in cooldown. Each line and each event's data of the stream may be
    up to 1 MiB; an `anthropic-messages` stream keeps 4096 bytes.

  The gateway reads the `x-codex-*` and `x-ratelimit-*` headers for this format alone.
  The proxy sends no `openai-responses` request again with another key, and keeps no
  copy of its body. The active key changes only at a join the gateway accepts, and a
  gateway that starts again sets the open session's key. The provider's first `429`,
  a limit event in the stream, or a cooldown of the active key during the session, from
  a model keys report's answer or at its Use up to percentage, stops the group: a `429`
  of the provider reaches Codex, each later request with the placeholder gets the
  proxy's `429`, with no `Retry-After`, until the session's join ends, and the gateway's
  answer to the session's next batch has `stop`, `model_key_limit`. Keys of another
  format are sent again with the next key, as before. The shapes of the API key's
  headers, the `429` bodies and the stream event follow Codex's source at `17a0e6f63f`,
  and were not measured on an API key.
- A model key that the model provider returns `401` for leaves use (README §Credentials,
  Keys out after a 401). Only a `401` to a request to the model API's path counts: the
  endpoint's path and `/v1/messages` for `anthropic-messages`, and `/responses` for
  `openai-responses`; a `401` on another path reaches the session as it came. A key
  whose value has `expires_at` is renewed at once with its name in the secrets request's
  `unauthorized`: a value puts it back; the server's signed `409` takes it out for the
  run, and so do a first value the run cannot set, for a key with no value yet, and
  `expires_at` with no renewal; any other failure, including a renewed value the run
  cannot set, keeps it out of use, and the gateway tries again after 30 seconds. A key
  without `expires_at` leaves the key group at once. The gateway writes one log line for
  each such `401`, with the key's name and no value. Then `anthropic-messages` sends the
  request again with the next usable key, and `openai-responses` passes the `401` to the
  session. The answer to the session's next batch has `stop` with
  `model_key_unauthorized` when a `401` took out the last key, `model_key_switch` when
  a key is usable or has its renewal pending, and `model_key_limit` when no key is
  usable and one is in cooldown. The
  gateway accepts a session's `dev.qory.run.exited` `paused` with `model_key_switch` and
  `failed` with `model_key_unauthorized` after a last session with that reason. Each
  model keys report lists the keys out after a `401` in `unauthorized`. A separate
  gateway keeps the stop's reason and those keys in the run's record,
  `model-keys-unauthorized.json`, so a gateway that starts again puts the same stop in
  its answers, leaves those keys out of its first secrets request, and renews each key
  whose renewal was pending in a request that names it alone.
- A model key from Qory Apiary with `paths` is set on those paths alone (README
  §Credentials, Paths and an account header of a model key). Another path of its host
  gets `403` under `enforce`, unless the run policy's `egress.paths` match it; the
  request then goes with no key. Such a key may share its host with a host credential
  whose paths overlap none of the key's: a subscription login limited to
  `/backend-api/codex/*` can be the run's model key beside a host credential on other
  paths of its host. Before, the run was refused, `a credential without paths is alone
  on its hosts`.
- A model key whose `auth` has `account_header` and `account_claim` gets the header
  beside its token, set to the string at `account_claim` in the token's JWT payload,
  with no check of the signature and at most 8 KiB of payload decoded. The header the
  session sends under that name, in any letter case and with `_` for `-`, is taken off
  every request to the key's host. A key whose value has no such string when the run
  opens leaves the key group: the proxy never sets it, and the run's record has one
  line that starts with the fix and contains neither the value nor the claim. With no
  key left in a key group of the run, the default model provider credential's group or
  another, the run is refused at its start, `run_configuration_invalid`. A renewed value
  without the string is a renewal refused for its form, and the run keeps the value it
  had.
- The link's host calls, `POST <run.url>/<run_id>/next-session` and `POST
  <run.url>/<run_id>/pushed-commits`: the gateway reads the body, at most 4 KiB and
  64 KiB, before it looks up or reopens the run, and sends it unread to Qory Apiary with
  `server.Client.HostCall`, signed with its access key, once, within 60 seconds. It
  reads at most 1 MiB of a next-session `200`, 64 KiB of a pushed-commits `2xx`, and
  64 KiB of any other status, and a longer answer is a `502`
  `apiary_unavailable` without the rest of its body read. A run that ends or is
  suspended while Qory Apiary has the request gets the run's `410` or a `503`, and a
  caller that hangs up cancels the request to Qory Apiary. A `2xx` admits the
  connection on the one address.
- A run whose run configuration has a push credential gets a push proxy, which sets
  the push credentials alone, on their items' hosts and paths, with each item's branch
  guard, and returns a `403` for every other host and path, with the first line "qory:
  send only git's push through the push proxy." It stays open
  until the run closes, a reopened run on a separate gateway opens it again, and its
  decisions are `dev.qory.run.egress` with `channel: push`. The run's proxy never sets a
  push credential.
- The proxy reads every git push to a host of a credential before it sends a byte: each
  ref command must name the credential's `push_ref`. A push to another branch or a tag,
  a push through a credential with no `push_ref`, a signed push, a push with push
  options or a capability outside the guard's list, a body with anything but a pack
  after the commands' flush, and any other form of request that names `receive-pack`
  get a `403` with a one-line text, recorded as `denied` with the rule
  `wall:push-ref`.
- The proxy denies every request to `host.qory.invalid`, a `CONNECT` among them, with a
  `403` and the rule `wall:qory-host`, in either mode and whatever the policy lists. The
  `403`'s body starts with the fix. The link takes a session's `dev.qory.run.egress`
  only with `channel: qory_host`, `rule: wall:qory-host`, `host: host.qory.invalid`,
  `port: 80` and `method: HTTP`, and with no `credential`, `tool` or `path_rule`; for
  another value it ends the run `batch_refused`, and the report line contains the field
  and its value, such as `whose port is 443, not 80`.
- The gateway sends a model keys report at each session's start, the join's `200`, and
  at its end, when it numbers the session's `dev.qory.session.exited` or when the run
  ends at the gateway while the join is open, also when no window changed. Each report
  made while a session is open has the session's number in `session`. A start or end
  report keeps its session, its windows and its keys in `unauthorized` across tries,
  with a new `time` for each try, and the reports keep the gap of a second and one in
  flight.
  After the run's end, the gateway writes one line to its log with the count of the
  reports that were not sent or not accepted within 10 seconds.
  `server.ModelKeysReport` has `Session`.
- The gateway writes `dev.qory.run.target_write` for each git push over HTTP that the
  run's proxy reads, on a host it terminates or in a plain request: `started` as the
  push goes to the host, then `changed`, `refused` or `cut`. It reads the report status
  in a copy of git's answer, side-band and side-band-64k included, up to 4 MiB, and
  passes every byte on to the session unchanged. At least one ref `ok` is `changed`;
  an unpack error, every ref `ng` or a `4xx` is `refused`; a `5xx`, a fatal error, an
  answer it cannot read, a transport failure or the run's end is `cut`. A write still
  open when the run ends is `cut` before `dev.qory.run.exited`, whether the gateway
  ends the run or the session closes it. README §The events, Writes to a target.
- Several model keys of one provider per run, a key group (docs/credentials.md, Several
  keys of one provider). On a provider's `429` the proxy puts the active key in
  cooldown, sends the request again with the next key, and passes the refusal only when
  no key is left; the gateway's answer to the session's next batch then has `stop`,
  `model_key_limit`. From then until the session's join ends, each request with the
  placeholder gets the proxy's `429`, `The gateway sends no more model requests in this
  session: every model key of the session's key group is at its provider's limit, at its
  Use up to percentage, or out of use after a 401 (unauthorized) of its provider, or
  the gateway could not send a request again with the next key after a limit response
  (a request over 8 MiB, a key whose credential does not cover the path, or a request
  of a format whose session keeps one key).` The gateway reports each
  key's limit windows to Qory Apiary with a signed `POST
  <run.url>/<run_id>/model-keys`, and skips a key the answer has in cooldown. The
  gateway leaves out an answer's entry observed more than 300 seconds after the
  gateway's clock, and caps an entry's `resets_at` and `cooldown_until` at 7 days
  after that clock. A real longer cooldown from another run ends after 7 days, and the
  provider's refusal of the next request with the key puts it in cooldown again.
  When Qory Apiary has no such route, it gets one report: the
  run's record has one line, `Upgrade Qory Apiary to share model key cooldowns
  between runs`, and cooldowns stay within the run.
- A key with `use_up_to_percent` is in cooldown while a window in its
  `use_up_to_windows` is at or above the percentage, until that window's `resets_at`
  (docs/credentials.md, Several keys of one provider). The gateway reads the window's
  `utilization` from the provider's responses to the run and from the answers to its
  model keys reports, and stores no cooldown for it, so its reports do not change. The
  next request goes with the next key; when every key is in cooldown, the proxy returns
  its `429` with no call to the provider, and the run pauses with `model_key_limit`.
- The link takes a session's `dev.qory.run.exited` `paused` with `model_key_limit`
  after a last `dev.qory.session.exited` with that reason.
- `server.Client.PostModelKeys`, the signed model keys report and its answer.
- The link's transcript request, `GET <run.url>/<run_id>/transcript`, for a run whose
  run configuration has `resume`: the gateway reads the paused run's transcript from
  Qory Apiary with `server.Client.ResumeTranscript`, verifies it against the signed
  digest, and streams it as `application/x-ndjson`, at most 64 MiB. The run API's route
  keeps `404` for `GET /resume/transcript`.
- The gateway's route to the run API, on a run's proxy, for a run with Qory Apiary:
  a plain `http://` request to `run-api.qory.invalid` reaches Qory Apiary, signed with
  the gateway's access key, so no key enters the run. Only five requests pass, and each
  request writes one `dev.qory.run.egress`, with the path `outside` for any other. A
  run has 10 requests a second and 4 in flight, 1 of them a POST, and 1 request waiting
  for a token of the gateway's rate limit. A gateway signs 20 requests a second across
  its runs, sends 8 `POST /artifacts` with a body over 1 MiB at once and keeps 512 MiB of
  bodies and answers, past the first 1 MiB of each. The 512 MiB and the send slots hold
  back no verdict, and no body or answer of 1 MiB or less. The gateway's bucket applies to
  every request.
  A target over 4 KiB, or a path over 1 KiB once escaped, is a `404`. An answer over the
  bound the gateway reads is a `502` `answer_too_large`. A `CONNECT` to the host is
  denied in either mode, and the stack proxy has no route.
- The gateway accepts a session's `dev.qory.run.exited` with the reason
  `read_needs_wall`, which qory gives the close of a read run that has no wall, or
  `read_needs_setup_outside`, which qory gives the close of a read run whose setup is
  set to run inside the agent's container. It accepts both as it accepts
  `image_missing`: for a run with no join, `failed` with `exit_code` `-1`. It refuses
  them with another state or exit code, or after a join, and `(*session.Run).Close`
  refuses the same outcomes before it writes anything.
  `event.ReasonReadNeedsWall` and `event.ReasonReadNeedsSetupOutside` are the two
  codes.
  `read_needs_no_nested_docker`, which qory gives the close of a read run whose image
  runs nested Docker, follows the same rule, as
  `event.ReasonReadNeedsNoNestedDocker`.
  `read_needs_setup_removed`, which qory gives the close of a read run whose setup
  container could not be removed, follows the same rule, as
  `event.ReasonReadNeedsSetupRemoved`.
  `write_needs_wall`, which qory gives the close of a run whose access is not read and
  that has no wall, follows the same rule, as `event.ReasonWriteNeedsWall`.
- The gateway replaces text in the shape of a known key (`mask.Shapes`) with `***` in
  the line of an adapter that fails, in the error of a run's start and in a renewal's
  report, and in each line a tool writes to standard error, in its report and in the
  error of a tool that exits before it listens. A renewal's report also has `***` in
  place of the token the gateway holds for that credential. Before, these lines were
  printed as written, apart from a value with an access key secret, a run key, a run
  code or an enrolment code.
- `gateway.Config.StackHosts`, `gateway.stack_hosts` in `forager.yaml`, default
  empty. These are the hosts of a run's stack proxy until the run's first join
  request, for qory's fetch of the harness definition. The stack proxy passes a
  CONNECT or a plain HTTP request to one of them, on any port, in enforce mode, and the
  run's policy is not checked. It sets the run configuration's harness credentials
  alone, with the run's certificate authority on their hosts. Behind a wall or a
  separate gateway it is guarded as the run's proxy is: it reaches this
  machine's addresses and the private network addresses only for a host that the
  node's policy and `gateway.stack_hosts` both list by name, not by a `*.` pattern,
  and never a link-local or cloud metadata address. It counts at the run's limits,
  apart from the run's proxy. Each decision is a line of `Config.Report` and a
  `dev.qory.run.egress` with `channel: stack`, and a refusal at the run's limits is
  reported at most once a second per limit. Start accepts a lower-case host name, an
  IPv4 address or a `*.` suffix, and refuses any other entry.
- `stack_hosts` in a run configuration: the stack proxy allows these hosts beside
  `gateway.stack_hosts`, each host when the node's policy allows it and has no path
  rule for it. Behind a wall or a separate gateway they open no private address.
- A run configuration's harness credential, `purpose: harness`: the stack proxy sets it
  on its hosts and paths and passes the hosts' other paths with no value, and the run's
  proxy never sets it, so the run answer has no `credential_hosts` or `placeholders`
  entry for it. The gateway renews it as other stored credentials, and at the run's
  first join request overwrites its value with zeros and stops its renewals. The open's
  `dev.qory.run.policy_applied` lists it with `purpose: harness`, and the gateway
  accepts a join's that leaves it out. Each of these is `run_configuration_invalid`: a
  harness credential with placeholders, `Remove placeholders from the harness
  credential "harness-1": no session gets it`; a host the stack proxy does not allow,
  such as `Add git.example to a stack_hosts list: the harness credential "harness-1" is
  for it`; and two harness credentials, or two `apply` items of one, on one host when
  one has no paths or their paths overlap.
- `QORY-STACK`, `link.StackPreamble`, on a separate gateway's one address. From the
  run's first join request on, it is refused.
- A separate gateway reads a renewed certificate and key from `gateway.TLS`'s files
  without a restart. At most once a minute, a handshake checks the files, and the
  gateway reads them again when one has another identity, modification time or size,
  as after a rename. Connections already open keep their TLS session. A read that
  fails keeps the pair in force and reports one line that starts with "replace the
  gateway's certificate". The gateway reads each file only when it is a regular file
  of at most 1 MiB, at `Start` and at each check. Before, the gateway read the pair
  once, at `Start`, and a renewal needed a restart, which closed every connection of
  the runs in progress.
- `gateway.HardenProcess`, for qory to call first in `main`: it makes the calls with
  which `Start` limits core dumps of the process and debugger access to it, before the
  program reads its configuration, a key or its environment. Before, a debugger that
  attached before `Start` could read the caller's `Config`, the TLS key and the
  environment. `HardenProcess` locks no memory, and makes its calls in a test binary
  too. `Start` makes them again, and the second call succeeds.
- `gateway.Config.LockMemory`, `gateway.lock_memory` in `forager.yaml`, default
  `false`: on Linux, `true` makes `Start` call `mlockall(MCL_CURRENT|MCL_FUTURE)`, so
  that no page of the gateway's process goes to swap. It needs `RLIMIT_MEMLOCK`
  unlimited, such as `LimitMEMLOCK=infinity` in a systemd unit; else the gateway does
  not start, and the error starts with that fix. On other systems `true` stops the
  gateway.
- `gateway.Config.RunLimits`, `gateway.run_limits` in `forager.yaml`: the limits of
  each run, the same for every run on the gateway, so that one run cannot slow down the
  others. `Connections` is the most connections open at once, CONNECT tunnels and
  plain requests in flight, 1 to 65536, default 256; the next is refused at once with
  `429` and `Retry-After: 1`. `RequestsPerSecond`, 1 to 10000, default 50, and `Burst`,
  1 to 100000, default 200, are a token bucket every CONNECT, plain request and request
  inside a terminated tunnel takes from; a request waits up to 5 seconds for a token,
  then is refused with `429` and `Retry-After: 1`. While `Connections` requests of the
  run already wait, the next that needs a token is refused at once, with `429` and
  `Retry-After: 1`. Each run has counters of its own.
  Start refuses a field outside its range: `Set RunLimits.Connections to a number from
  1 to 65536, or 0 for the default of 256. It is -3.`
- A local model provider credential: a `gateway.Credential` with `Format`, `Endpoint`,
  `OAuth` and `KeyPrefixes` in place of `Hosts`, `Paths` and `Placeholders`, in
  forager.yaml `{env|file|adapter, format, endpoint, auth: {scheme, header, username,
  oauth}, key_prefixes}`. The gateway sets it on every path and on any port of the endpoint's host.
  `Check` refuses a definition that cannot be one. A token from `env` or an adapter
  that starts with none of `key_prefixes` stops the run, and a `file` token read again
  that starts with none of them is not taken. An adapter's answer for a model key sets
  it with the definition's scheme and lists no placeholders.
- The gateway holds every model key of a run and its proxy sets only the default model
  provider credential, on a request to the key's endpoint host that carries the key's
  placeholder in the key's header or scheme. Two model keys may claim one host. Under
  `enforce`, the run's allow list must cover a model key's endpoint host. Under
  `enforce`, a request to a host that only model keys other than the running session's
  cover passes with no credential set and needs no path rule: a model provider is an
  integration, so a policy cannot deny its hosts. The proxy sets no value of such a key,
  and replaces each model key's value in every answer from the key's host.
- `gateway.Config.Selects`: behind a separate gateway, when the server's policy selects
  no credential, a run, with or without a wall, gets the gateway's selection. Selects
  lists credentials that take no argument; a credential that takes an argument comes
  from the run's policy.
- The gateway decides an image a policy names by reference: refused with
  `image_not_allowed` under none of the request's `images.allow`, and otherwise the
  run's image under the default's runtime. The answer carries `relay_image`, the
  default's reference, for every walled run on a machine with a default image.
- The gateway reads a run configuration's `image`, `server.RunConfiguration.Image`, as
  the policy's image: the server's policy and the node's must name the same wherever
  they name one, else `image_unknown`, and a reload that names another, or none in its
  place, is refused. `server.CheckConfigurationImage` holds its rule.
- The proxy replaces a credential's value with its placeholder in every answer from a
  host that gets the credential: in the headers, those of a `1xx` and the trailer
  included, in their names and values in any case, and in the body as it streams, a
  copy split across two reads included. For
  `basic` it also replaces the base64 of the username and the value, with or without
  its padding, and it looks for each form percent-encoded and JSON-escaped too. See
  [credentials](docs/credentials.md#what-the-agent-gets-back) for what it does not
  replace.

#### Changed

- Each API format whose answers the gateway reads apart is one file in
  `gateway/internal/modelkey`: `format_anthropic.go` and `format_openai.go`. The file
  holds the format's limit headers, stream path, stream limit event, stream line limit,
  and whether the proxy sends a request again with another key. To add a format, add
  one such file and one entry in `api-format.schema.json`'s enum. A format with no file,
  such as `openai-chat`, keeps today's `Retry-After` handling. The proxy reads whether
  it sends a request again from the key group, `modelkey.Group.Resends`. The list of
  formats in a model key's format error comes from the schema's enum. Nothing changes
  for `anthropic-messages` and `openai-responses`.
- The link takes a second kind of `dev.qory.run.egress` from a session's batch: its
  forwarder's refusal of a run API request that no session sent, only with `channel:
  run_api`, `rule: wall:run-api`, `host: run-api.qory.invalid`, `port: 80`, `method:
  HTTP`, `decision: denied`, `outcome: refused` and `status: 403`, and no `credential`,
  `tool` or `path_rule`. Any other `run_api` egress from a session is refused as
  before, and the report line names the first field that differs.
- The gateway accepts a session's `dev.qory.run.exited` with a starter's reason when
  it is `failed`, before or after the gateway numbered a join of the run. A starter's
  reason is a code of the reason's pattern that is none of Forager's reserved codes
  and none of the eleven image, workflow, `read_needs_*` and `write_needs_wall` codes,
  which the gateway accepts only before a join. When qory knows the cause, it closes a
  failed run with one of its end codes, such as `push_refused`, listed in
  `$defs/end_codes` of integrations' `contracts/run/v1/outcome.schema.json`, whether
  or not a session joined it. The code reaches the server unchanged, as it does from
  the starter's outcome, where none of qory's end codes is a reserved code. Before,
  the gateway returned `400` `invalid_request` to every starter's reason in the close
  and ended the run `failed` with `batch_refused`. It still does so for a starter's
  reason with another state. The fixture
  `link-batch-beyond-schema-exited-starter-reason.json` has the state `succeeded`, so
  the gateway refuses it, before and after a join.
- The gateway renews each model key in a secrets request that names it alone, with or
  without a `401`; the other credentials still go together. The server returns `409` to a
  whole request when it cannot seal one of its names, so a model key it could not seal
  blocked the renewal of every credential in its request, such as a forge token.
- The gateway waits 30 seconds for the answer to a secrets request
  (`server.SecretsTimeout`), up from 10: Qory Apiary may refresh a model key's
  value before it sends its response. Every other request to the server keeps 10 seconds. A
  `server.Client` whose `HTTP` client has no `Timeout` gets the request's. A run with
  credentials behind a separate gateway may take about 170 seconds to open after a
  late attach, and 160 seconds on the local link after a late registration, past the
  140 seconds a session waits.
- A request to a host that gets a credential goes upstream with no trailer: the
  proxy drops every trailer the session sends, also on a host with a host credential
  alone. A trailer could carry a header the proxy sets, such as a model key's account
  header, beside the proxy's value. A request to a host a tool serves keeps its
  trailer.
- A run that opens while Qory Apiary restarts opens once Qory Apiary is back. The
  gateway tries the run's registration, or its attach, again 1, 2, 4, 8 and 15 seconds
  after the try before, then every 15 seconds, within 120 seconds of the run request's
  arrival. Before, it tried 3 times within 6 seconds. The session waits 140 seconds
  for its run answer, `server.OpenWait`, on the local link and behind a separate
  gateway. On both links it waits 10 seconds for every other answer. A session built
  before this change stops waiting after 10 seconds, and the gateway then stops its
  tries. A gateway that closes while a run opens stops the open at once, at any step
  before the run answer: the tries of its registration or attach, the request for its
  secrets, and the wait for its tools to listen. The run request gets a `503`, and the
  gateway keeps nothing of the run, so the same run request sent again to the gateway
  that starts again opens it. A run whose open ended before the gateway closed ends
  with `run_closed` on the local link, or is kept behind a separate gateway, as in the
  next entry.
- A separate gateway that restarts on the same directory keeps its runs, so the agent
  sessions behind it go on. From the start of `Close`, every request of a run gets a
  `503` with no body, and `Close` suspends every live run at once, in parallel: it
  flushes the run's events, writes no `dev.qory.run.exited`, and keeps the run's record.
  A reopen in flight stops as an open does, its waiting requests get a `503` at once,
  and its run keeps its record. A run whose open or reopen ends while `Close` goes on is
  suspended as soon as it opens. Within the bounds in code, `Close` takes 27 seconds at
  most, within a container's stop grace of 40 seconds. When a run's tool does not
  listen, the gateway stops it together with the run's tools that started, in at most 10
  seconds; before, it stopped that tool first, then the others. The gateway that starts
  again reopens the run at its first request whose run key verifies, a batch, a reload,
  a join, a transcript request or a proxy connection: it attaches the run again with the
  tries of an open and goes on numbering the record. Every request of the run waits for
  the reopen while its connection stays open. It gets a `503` with no body after a
  failure that may pass, and a `410` `run_closed` after a final failure; a request whose
  connection closes first, such as one of a session that stopped waiting after 10
  seconds, gets no answer, and the reopen goes on. The attach of a reopen is final at
  once on a signed `410`, `run_attached`, `wrong_gateway`, `workspace_not_served` or a
  run configuration that fails Forager's checks; any other signed `4xx`, and a `401`
  signed or not, is tried again for up to 120 seconds, and is final when that window
  ends on it; a `5xx`, no answer, a `429` `rate_limited`, and an unsigned answer other
  than a `401` give a `503`. In a reopen, the request gets a `503` when the fetch of the
  run's secrets gets no answer, a `5xx` or a `429` `rate_limited`, and a `410`
  `run_closed` on any other `4xx`. While a connection waits on a reopen, it counts
  against the bound of 4096 connections and not against its source's bounds. To reopen a
  run the gateway keeps `request.json`, `ca.pem`, `ca.key`, `given.jsonl`,
  `joins.jsonl`, `model-key-limit` and `held.jsonl` in its record, each mode `0600`.
  `request.json` contains each image reference without its user information: everything
  up to and with the last `@` before a trailing `@sha256:`, `@sha512:` or `@blake3:` digest, a scheme in front of
  it too, so no registry's credentials reach the disk. The reload answer's `image.ref`
  leaves that part out too, at every open: before, it was the run answer's reference
  whole. All seven go together: at the run's end, when its open or a reopen fails for
  good, when `qory run resend` ends the run, and in a sweep every 10 minutes of each
  record unchanged for 15 minutes. `events.jsonl`, `delivered.log`, `undelivered/` and
  `gateway.lock` stay. A join request that repeats the last join the gateway numbered,
  answered `200` or `403` `placeholder_conflict`, gets the same answer, across a restart
  too. Before, a run open at a gateway that stopped was over, and `qory run resend`
  ended it with `gateway_lost`. To deploy such a gateway:
  - keep the gateway's state directory, with the instance id it signs with and the run
    records, on a volume that outlives the gateway's container;
  - do not run `qory run resend` on a gateway's record during a deploy: it ends the run
    with `gateway_lost`;
  - expect the first deploy onto this release to end the runs that are open, because
    the gateway it replaces ends them as it stops;
  - expect a rollback to an earlier gateway to end each suspended run with a `410`
    `run_closed`. The CA keys stay in the run records until a gateway that keeps its
    runs removes them, or until you delete the run records under `Dir`.
- A run request behind a separate gateway counts against the bounds of 64 connections
  of one source and 256 of one IPv6 /48 only until its open starts, once its run key
  passes and its body is read. It counts against the bound of 4096 connections until
  its run answer, `2xx`, or until its connection closes. Before, it counted against all
  three until its run answer, which may take 140 seconds while Qory Apiary restarts: 64
  runs that opened behind one address, such as a NAT's, then made the gateway close
  each connection accepted after that from that address, the batch and proxy
  connections of its live runs among them. A run request whose run key fails counts
  against all three, as before.
- An adapter's output that fails `credential.schema.json` is refused with `Fix the
  output of the adapter <PATH> to match credential.schema.json: <LOCATIONS>`, where
  `<LOCATIONS>` lists each failing location and keyword, such as `/apply/0/header fails
  pattern`, at most 5 and then `and N more`. Before, the error had the schema's text,
  which quotes the value it refused, such as a token in the wrong field, and grew with
  the output.
- The relay signs every enrolment it passes to the server,
  `POST /.well-known/qory-enrolment`, under the gateway's access key. It deletes every
  value of `X-Qory-Access-Key-Id`, `X-Qory-Instance-Id`, `X-Qory-Instance-Name`,
  `X-Qory-Signature-Ed25519` and `X-Qory-Timestamp` that the machine sent, sets
  `X-Qory-Access-Key-Id` and `X-Qory-Instance-Id` to the gateway's, and signs the
  request as a `POST` over the body byte for byte as it came. The server redeems a run
  code, `qecr_`, only with that signature, under a live access key of the gateway the
  code is bound to. If the signing fails, the relay answers `500` with no body, and the
  gateway reports a line that starts with the fix. The relay passes every other request's
  signature on unchanged. The known answer is `run_enrolment.relay` in
  `fixtures/known-answers/through-gateway.json`. Before, the relay passed the
  enrolment on as it came.
- A certificate the proxy makes for an IP address has no common name; before, its
  common name was the address.
- A reload that brings tools, path rules or an image to a run without a wall fails, and
  the policy in force stays. Before, a reload's path rules for such a run were dropped
  from the policy, and its credentials failed it.
- Behind a wall, and behind a separate gateway, only the node's policy opens the
  gateway's machine: the guard reaches the machine's addresses only for an
  `egress.allow` entry of `gateway.Config.Policy` that names the host itself and that
  the run's policy allows, at the start and at each reload. An entry of a server's
  `security_policy`, such as `localhost` or a name that resolves to `127.0.0.1`, no
  longer opens it: list the host in the node's policy. With no server's policy the
  node's policy opens what it names, as before.
- Two messages start with the step that fixes them. The guard's `403` for a link-local
  address, the machine's address or a private network address reads "qory: egress to
  <host>:<port> denied by the gateway: to reach the gateway's machine or a private
  network address, list the host itself, not a *. pattern, in the allow list of the
  node's policy, and allow it in the run's policy; the gateway reaches either only for
  such a host, and never a link-local or cloud metadata address". A credential without
  `paths` that claims a host another credential claims, other than two model keys, is
  refused with "claim <host> in
  only one of the credentials <a> and <b>; both claim it, and a credential without
  paths is alone on its hosts".
- The proxy sets a credential on a private host only through a `hosts` entry equal to
  the host, never through a `*.` pattern. A private host is an IP literal in
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`, a name of one label,
  or a name that ends in `.local`, `.internal` or `.home.arpa`. A `forager.yaml`
  credential whose hosts are `["*.local"]` no longer sets its key on `litellm.local`:
  list `litellm.local` in the credential's hosts. `policy.CredentialFor` holds the rule.
  `dev.qory.run.policy_applied`'s `terminated` leaves out a credential's `*.` pattern
  that is for no host under the rule, such as `*.local`.
- Behind a wall or behind a separate gateway, the gateway's proxy refuses the cloud
  metadata addresses outside `169.254.0.0/16` and `fe80::/10`, as it refuses
  `169.254.169.254`: `100.100.100.200` (Alibaba Cloud), `192.0.0.192` (Oracle Cloud
  Compute Classic), `fd00:ec2::254` (AWS over IPv6), `fd20:ce::254` (Google Cloud
  over IPv6), `168.63.129.16` (Azure WireServer), `fd00:ec2::23` (AWS EKS Pod
  Identity Agent over IPv6), `fd00:a9fe:a9fe::1` (Akamai over IPv6) and `fd00:42::42`
  (Scaleway over IPv6), and an IPv6 address that contains one of these IPv4
  addresses: in its last 32 bits (`::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`,
  `64:ff9b::/96`), in bits 16 to 47 (`2002::/16`, 6to4), or at a position RFC 6052
  defines for one after a prefix of 48, 56, 64 or 96 bits (`64:ff9b:1::/48`,
  local-use NAT64). An exact `egress.allow` entry of the node's policy does not open
  them. The guard's error for one reads "Use another host: the gateway refuses the
  cloud metadata address <address>". The errors for a host that does not read as an
  address, for a link-local address and for the machine's address end "the gateway
  refuses it", where they ended "the wall refuses it", and the error for the machine's
  address reads "no allow entry lists the host by name", where it read "no allow
  entry names the host". A `403` page for a refused address ends "the gateway reaches
  either only for such a host, and never a link-local or cloud metadata address".
  Before, a request to `100.100.100.200` was dialled.
- Behind a wall, and behind a separate gateway, the gateway's proxy dials a private
  network address, in `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `0/8`,
  `198.18/15`, `240/4`, `fc00::/7` or `fec0::/10`, only for a host that an
  `egress.allow` entry of the node's policy lists by name and that the run's policy
  allows, as it dials the gateway's machine. `240/4` includes the broadcast address
  `255.255.255.255`. The same holds for an IPv6 address that contains an IPv4 address
  of those ranges: in its last 32 bits (`::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`,
  `64:ff9b::/96`), in bits 16 to 47 (`2002::/16`, 6to4), or at a position RFC 6052
  defines for one after a prefix of 48, 56, 64 or 96 bits (`64:ff9b:1::/48`, local-use
  NAT64). The same holds as well for a name that resolves to such an address. An
  address in `64:ff9b:1::/48` is refused where any of the four IPv4 addresses in it
  would be: `64:ff9b:1::808:808`, with `8.8.8.8` at the 96-bit position, is refused
  for a host not listed by name, since the other three positions contain addresses in
  `0/8`.
  A refused connection is recorded with the rule `wall:own-address` and answered with
  the guard's `403`. The guard's error reads "List the host by name in
  the allow list of the node's policy: <address> is a private network address, and
  the gateway dials one only for a host listed there by name". An address in
  `64:ff9b:1::/48` with this machine's address or a private network address at one of
  its positions, and no link-local or cloud metadata address at any position, gets
  this error too, with <address> the IPv6 address as dialled. A
  run without a wall whose gateway runs on the session's machine is not changed.
  Before, the proxy dialled these addresses for any host the policy allowed.
- A run holds a copy of the path rules `gateway.Policy.Under` adds, taken and checked
  when it starts: the proxy and `ceiling_paths` keep them for the run whatever the
  caller's `Policy` holds afterwards.
- The gateway holds a copy of its `Config`'s credentials and tools, taken at `Start`
  and checked there: every run keeps them whatever the caller's `Config` holds
  afterwards.

#### Fixed

- A run starts when Qory Apiary is away for a short time as the gateway requests the
  run's secrets. The gateway sends the request again, each time with a new `timestamp`,
  after no answer, a `5xx` or a signed `429` `rate_limited`, within the 120 seconds that
  the registration or the attach has. Before, it sent the request once and waited 30
  seconds for the answer.
- A separate gateway in `Close` closes each new connection to its one address before
  the TLS handshake, as when nothing listens. A session's forwarder then holds the
  agent's connection and dials again within its 120-second hold, so a CONNECT the agent
  sends while the gateway restarts is served by the gateway that starts next. Before,
  the gateway answered the binding and then closed the connection unanswered: the
  forwarder counted the dial as a success, and the agent read an end of stream. A link
  request on a new connection during `Close` now fails at the dial, as it does once the
  one address has closed, in place of a `503` with no body.

- A run API GET through the gateway's route waits while Qory Apiary restarts. When a
  proxy in front of Qory Apiary returns a `502`, `503` or `504` with no signature header,
  the gateway sends the GET again each second, within the first 60 seconds of the
  request, a file's GET included. If Qory Apiary does not come back in that time, the
  caller gets `503` `unavailable`. A POST gets the same `503` and is not sent again,
  since Qory Apiary may have taken it. Before, the caller got `502` `answer_unverified` at
  once, with the text to check the clock, the access key and the pin. Every other answer
  that does not verify is still `answer_unverified`, also on a later try: an unsigned
  `401` or `200`, and a `502`, `503` or `504` whose signature does not verify. The Go
  client returns the added `server.ErrRunAPIUnavailable` for these three statuses with
  no signature header, from `RunAPI`, `HostCall` and `ResumeTranscript`; a host call and
  a transcript give the same answers as before.

- A run the gateway refuses at its open after the server accepted its registration or
  attach now ends at the server too: the gateway writes a `dev.qory.run.refused` in the
  run's record and posts it, with the code and names of its answer on the link,
  `status` for a code of the server's, and `internal` for a failure without a code.
  Before, the server got nothing and marked the run lost after 600 seconds. The
  gateway writes none for a server's `410`, nor when the session's run request has
  gone. The session gets its refusal first, and the delivery then has up to 15 seconds,
  with the rest spooled.

- A refused run stays refused, even when a separate gateway restarts: its record holds
  the `dev.qory.run.refused`, so a run request with the same run key is a `409`
  `run_attached`. To run the work again, start a new run. Before, a gateway that started
  again could attach the run once more after a refusal without a code.

- On the one address, a request other than a `POST` that declares a body, such as a
  `GET`, gets its refusal at once and its connection closes right after it, with none of
  the body read: the signature covers no such body. Before, the gateway waited up to 10
  seconds for that body, and closed a refused run key's request that declared over
  64 KiB unanswered.

- The CA key sweep removed the files kept to reopen a run whose open was in flight,
  `ca.key` among them, when its record had not changed for 15 minutes. The sweep now
  skips a run from the arrival of its run request until its run answer, as it skips a
  run the gateway holds or reopens. A run request that comes while the sweep removes
  the files of a record of its run id gets a `503` with no body, as the run's other
  requests do. A run request that gives up its run id removes only the mark it set,
  not the mark of a later request of the same run id. A removal that panics clears
  the sweep's mark of the run, so the run's requests get no `503` from then on.
- The model keys reporter sent a report again after a report that succeeded, with
  nothing changed since. A change that came during the 1-second gap after a report, or
  during a backoff, woke the reporter once more after the next report already had it,
  so a burst of changes made two reports, and the run's end made a third. The reporter
  now sends one report per burst of changes: a wake for changes that the last report,
  sent or dropped, already contains sends nothing.
- A reload's refusal of another image than the run started in printed the start image
  whole, with a registry's credentials in its user information, for a run that started
  in the machine's default given as a reference. It now prints the reference without
  its user information.
- The gateway refused a batch with a session's `dev.qory.run.exited` whose reason is
  `workflow_not_in_harness` or `image_user_root`, so a run that qory closed with one of
  them ended `batch_refused`. The gateway now accepts both as it accepts
  `image_missing`: for a run with no join, `failed` with `exit_code` `-1`. It refuses
  them with another state or exit code, or after a join, and `(*session.Run).Close`
  refuses the same outcomes before it writes anything.
- `gateway.Start` and `gateway.HardenProcess` stopped at the first call that failed.
  On macOS, a failed `setrlimit(RLIMIT_CORE)` skipped `ptrace(PT_DENY_ATTACH)`, so a
  debugger could still attach to the process. On Linux, a failed
  `prctl(PR_SET_DUMPABLE, 0)` skipped `RLIMIT_CORE` 0, so the kernel could still write
  a core dump of the process. Both now make every call and return every failure, one
  line each, in the order of the calls, and each line starts with its fix. On macOS,
  `PT_DENY_ATTACH` comes first. When `gateway.lock_memory` is true and locking fails,
  `Start` makes these calls too, and its error starts with the locking failure.

- The gateway opened a run directory's `gateway.lock`, and the session's `lock` for
  `gateway.Resend`, through a symbolic link at their path, and the open made the file
  the link points at when it did not exist. Both are now opened with O_NOFOLLOW, and a
  link there fails with the fix first: "Remove the symbolic link at
  /runs/<id>/gateway.lock. The gateway does not open the run directory's lock through
  a link."

- A panic in one of the gateway's goroutines, request handlers or accept loops ends
  that goroutine, request or accepted connection alone, and closes the connection; an
  accept loop accepts the next connection, and the gateway serves its other runs on.
  `gateway.Config.Report` gets "run <id>: the gateway recovered from a panic and serves
  on; send the stack below to Forager's maintainers", without "run <id>: " where the
  panic is in no one run, and the stack after it, never the panic's value. A panic
  while a run's events are sent, by the gateway or by the session, ends that batch
  alone: the report is "the run's event sender recovered from a panic and sends the
  next batch; send the stack below to Forager's maintainers", with the stack, and the
  next batch is sent. After a panic, a run's reload starts again at the next answer
  whose digest differs, and a credential's renewal goes on after the wait a failed
  renewal gets. Before, a panic in a goroutine or an accept loop stopped the gateway
  and every run, and Go printed the panic's value to standard error; net/http printed
  a request handler's panic with its value to standard error, from the proxy, or wrote
  it nowhere.
- A `401` from a host to a request that the gateway's proxy set a credential on renews
  the credential through its adapter at once, also when the session's `Connection`
  header lists `X-Qory-Credential-Set`. Before, that header took the proxy's mark off
  the request, and the credential was renewed only before its secret expired.
- A request the gateway's proxy sets a credential on goes to its host over HTTP/1.1,
  so no HTTP/2 header table (HPACK) on the connection keeps a copy of the credential.
  A request without a credential goes on over HTTP/2 where the host offers it. Before,
  a request with a credential went over HTTP/2 to a host that offered it.
- When a run ends, the gateway's proxy closes every idle connection to a host it
  terminates, so a connection that carried the run's credential does not outlive the
  run. While the run goes on, an upstream connection idle for 90 seconds closes, and a
  plain HTTP request's upstream connection closes when the request ends. Before, these
  connections stayed open until the host closed them.
- More of the gateway's messages and event members printed or sent a value as written,
  and now print or send a phrase in place of one that contains `qak_` or `qrk_` in any
  case. The name's phrase: an image in `image_unknown` and `image_not_allowed`, their
  names included, in the refusal of an image that needs a wall, in a reload whose image
  moved, and in the machine's image definitions. The
  value's phrase: a tool's program, the lines it writes, its start's error and a host
  its definition gives; a path an adapter's answer claims, the decoder's and the
  schema's error of the answer, and a definition's scheme and hosts; the run
  configuration's URL; the proxy's answers to the run for an upstream error, a host
  outside the form, a port, and a request's method and path; the record's, the server's
  and the events' reports; the gateway's address and TLS files; a reload's failure;
  `run.egress`'s `host`, `path`, `path_rule` and `request_method`; and
  `run.policy_applied`'s `paths`, `ceiling_paths`, a credential's `hosts` and `paths`,
  and `terminated`. The server's codes are sent as the server sent them.

- More of the gateway's answers and errors sent or printed a value as written, and now
  send or print a phrase in place of one that contains `qak_` or `qrk_` in any case.
  The name's phrase: the `names` of a refusal on the link, `wall_required`'s
  `image=<name>` among them. The value's phrase: the
  errors of the gateway's address, its link socket and its directory, of a run's record
  files, locks and resend, and of an enrolment's request. A separate gateway refuses a
  run key whose instance id contains a prefix as `run_key_invalid`, as a registration's
  is refused, since `run.registered` sends the instance id as it is.

- Eight of the gateway's credential messages printed a credential's name or a
  placeholder as written, so a secret pasted in place of one reached the error: the two
  about the policy's selection, a name the machine does not define and a name selected
  twice; the token that cannot be read; the allow-list check; and `Definition.Check`'s
  name, source, argument and placeholder checks. In these eight, a name or placeholder
  that contains `qak_` in any case now prints as `(a name that contains an access key
  secret)`, and one that contains `qrk_` and no `qak_` as `(a name that contains a run
  key)`. The rest of each message prints as before, and so does a name with neither.
  This fix left the reason quoted after the name, such as an adapter's error output or
  a regular expression's error, as it was. `accesskey.ShownName` holds the rule.
- More of the gateway's and the session's messages, and three event members, printed a
  name, an argument or a label's value as written. Each now prints `(a name that
  contains an access key secret)` when it contains `qak_` in any case, and `(a name that
  contains a run key)` when it contains `qrk_` and no `qak_`: the credential messages
  about two credentials that claim one host, an adapter with a scheme, an argument for
  env or file, env or file without hosts, and an argument the credential does not take
  or the machine does not provide for, its name and the argument; the two lines a
  renewal reports; the refusals of `Config.Selects`; the link's phrases for a
  credential's program directory and file and a tool's program directory; the refusal
  of a selection the node's policy does not list; the tool messages, a tool's name,
  argument and placeholder in
  `Definition.Check`, `Choose` and `Check`, a tool that does not start, a tool that
  exits while the run goes on, and the lines a tool writes; the refusals of a server's
  tools and credentials that the node's policy does not list; the credential's name in
  the tool check of a host a credential is for; a `placeholder_conflict` refusal's
  detail and names, the gateway's for a credential's or a tool's placeholder and the
  session's; `run.policy_applied`'s `credentials` `name` and `argument` and its
  `variables` `name`; and the names of a `placeholder_conflict`'s `run.refused`. A
  refusal's names, and a list of names in a message the `tool_unknown` and
  `placeholder_conflict` refusals and the server's credentials refusal give, contain
  each phrase once. Five parts that may quote a secret print `(a value that contains an
  access key secret)` or `(a value that contains a run key)` in place of the whole part:
  in the message of an adapter that fails, its path, its error and the first line of its
  error output; the adapter's path in the other messages about its answer; the error of
  a credential's file that cannot be read; the regular expression error of a
  credential's or a tool's argument pattern; and the error of
  a server's `security_policy` that does not read as a policy. The rest of each message
  prints as before, and so does a value with neither prefix.
  `run.policy_applied.schema.json` admits the two name phrases as a variable's name.
  `accesskey.ShownValue` holds the rule for a value, `accesskey.ShownError` for an
  error's text, and `accesskey.ShownNames` for a list of names.
- More run events sent a value of the run's as written, and now send `(a name that
  contains an access key secret)` in place of one that contains `qak_` in any case, and
  `(a name that contains a run key)` in place of one that contains `qrk_` and no `qak_`:
  `run.policy_applied`'s `tools` `name` and `argument` and its `image`; `run.egress`'s
  `credential` and `tool`; the `names` of a `run.refused` of every code, each phrase
  once; and `run.started`'s `image`, `image_name`, each label's value, and `about`'s
  `kind`, `title` and each subject's `title`. `run.started`'s `dir` is the value's
  phrase, `(a value that contains …)`. `run.started.schema.json` admits
  the two phrases as `image_name`, and `run.policy_applied.schema.json` as `image`. The
  gateway accepts `run.started` labels as they are or as `server.ShownLabels` gives
  them, and records and sends them as `server.ShownLabels` gives them. It phrases every
  other member of a `run.started` that a session phrases too, `dir`, `command`, `args`,
  `image` and `about` among them, so a session that sends a value as it is passes none
  through; a `run.started` without such a value is sent byte for byte. The wall and the
  agent get every value as it is.
- A reload that changes a host's path rules, the policy's or those of the host's
  credential, closes the connections open to that host, and the next connection is
  held to the new rules. A request in flight on such a connection fails. A reload that
  leaves a host's path rules equal closes none of its connections for that reason.
  Before, a connection the gateway's proxy terminated kept the path rules it opened
  under until it closed.
- A reload that gives a host a credential closes the tunnels to that host that the
  gateway's proxy passes TLS through, also a tunnel whose connection to the host the
  proxy is still dialling during the reload, and the next connection to the host is
  terminated. Before, such a tunnel stayed open, and the proxy masked nothing in the
  answers on it, a credential's value included.
- A reload that denies a host also closes a tunnel to it whose connection the gateway's
  proxy is still dialling during the reload, once the dial returns, and records it as a
  refused `run.egress` with the rule that denied it, as for a tunnel open before the
  reload. Before, such a tunnel opened under the old policy and stayed open.
- A request inside a connection the gateway's proxy terminates is decided under the
  policy in force when the proxy reads the request. Its answer and its `run.egress`
  show that policy's mode, and the event's `rule` is the entry of that policy that
  matched the host. A request to a host that policy denies is refused with 403, also
  before the reload closes the connection. Before, a request kept the mode and the
  rule the connection opened under: after a reload from observe to enforce, a refused
  request's answer read "denied by policy (mode observe)", its `run.egress` had
  `mode: observe`, and an allowed request had an empty `rule`.
- Behind a wall, and behind a separate gateway, a reload after which the gateway's
  proxy no longer dials the gateway's machine or a private network address for a host
  closes the connections open to that host: its tunnels, blind or terminated, and the
  connections the proxy dialled for it, idle in the pool or in use. A host loses that
  opening, for example, when the run's new policy no longer matches it by `allow` or
  `allow_first`. A request in flight on such a connection fails, and the next
  connection to the host is judged by the guard under the new policy. A reload that
  leaves the host's opening as it was closes none of its connections for that reason.
  Before, an open tunnel to the host kept reaching the address, and a new tunnel's
  request reused a pooled connection to it with no new dial.

- The run API route's `502` `answer_unverified` starts with the clock: "Check the clock
  of the gateway's host, its access key in Qory Apiary, and its pin, apiary_public_key."
  Qory Apiary signs no `401`, so a gateway whose clock is off gets this code. Before, the
  message pointed to the pin alone.

#### Security

- A step's `GET` or `HEAD` to a host of a credential with `steps: "read"` gets the
  credential only when each scope in its query is a pull of one repository, such as
  `scope=repository:app:pull`. Before this change a step could ask a registry's token
  endpoint for a push scope, or an `offline_token`, and get a token that can push. A
  request with another scope or with `offline_token` now passes with no credential,
  and the registry answers `401`. A query without a scope parameter is unchanged.
- The proxy denies a request whose path has a segment that is `.`, `..` or empty
  before its first `;` or `%3B`, such as `/allowed/..;/secret`, with
  `wall:ambiguous-path` and a `403`, in either mode, and sets no credential on it. A
  server such as Tomcat drops a segment's parameters from the `;` on, so it read that
  path as `/secret` while the proxy matched `/allowed/*` and set the credential. A `;`
  after a name, such as `;jsessionid=`, passes as before. A request target with no
  slash after its scheme, such as `https:..;/secret`, is denied the same way: the
  proxy read its path as `/` and sent the text after the scheme upstream as the path.
- Build Forager with Go 1.27.5 or above: go.mod requires `go 1.27.5`. Go 1.27.3 has
  security fixes to `crypto/x509`, which the gateway's proxy uses to check the
  certificates of upstream hosts. Go 1.27.4 fixes a crash of the `net/http` HTTP/1
  server on a crafted request (GO-2026-6859); the gateway serves HTTP/1. Go 1.27.5 has
  security fixes to `net/http`, `net/http/httputil`, `encoding/json` and
  `mime/multipart`.

### Wall

#### Upgrading

- A wall outside Forager with nested Docker: start the daemon only for a launch with
  `Launch.Nest`, and in `CheckTranscript` work out the agent's home from
  `Transcript.Nest`. `Request.Docker` now says only that the image has `dockerd`; a
  launch without `Nest` starts as the wall's user, with no capability and no daemon.
- A wall outside Forager that is a `wall.Puller`: `Pull` takes a fifth argument,
  `token`, which gets the bearer token of the image's registry. Call it right before
  each pull and give the token to the engine, or ignore it to pull as before. A nil
  `token` or an empty token means none.
- Bind each `Launch.Mounts` entry at its `Target` when it has one, in a wall outside
  Forager, and bind the list in its order: a read-only mount may lie inside a writable
  one by their places inside, and comes after it. Bind `Launch.Transcript.Path` at
  `Launch.Transcript.Under` itself when `Under` is absolute.
- Expect an error from the Docker wall's `Close` when the engine cannot be reached: it
  counts only `no such container` as gone for a container. Before, a missing engine
  socket counted as gone.
- A wall outside Forager: the session calls `Prepare` in `session.Open`, once per run,
  and `Wrap` once per session on the one enclosure `Prepare` returned, with `Unwrap`,
  when the enclosure has it, at the session's end.
- Add `RemoveSetup(ctx context.Context) error` to an enclosure outside Forager that has
  `StartSetup` and `ExecSetup`. Without it `Run.Setup` returns `Run the setup behind the
  Docker wall: the <name> wall does not implement StartSetup, ExecSetup and RemoveSetup.`
  The method returns nil only once the setup container is gone and every process in it
  has ended, bounds its wait, and accepts a second call after an error. The session
  calls it before the run's first `Wrap` or after a session's `Unwrap`, and a later
  `Wrap` may follow, so it leaves the rest of the enclosure as it is. The session also
  calls it after a `StartSetup` that returned an error, since the engine may have
  started the container: a container that never started counts as removed.
- Mark each failure of `Close` that leaves no container running, such as a network or a
  directory that stays, in a `wall.Enclosure` outside Forager, so that `errors.Is`
  matches it to `wall.ErrNoContainerKept`. The session counts any other error of `Close`
  as a kept container: it sets `session.Closed.WallKept`.
- Bind `Launch.Transcript.Path` writable at `Launch.Transcript.Under` below the agent's
  home in a wall outside Forager, and list it from `Binds`. A wall that ignores it
  leaves the session's transcript directory empty: the session sends no transcript, and
  a continuation's resume finds no transcript inside. Implement
  `wall.TranscriptChecker` when the wall cannot always bind it where the agent's user
  writes: the session then binds none, adds no resume arguments and writes one line.
- Bind `Launch.Runtime.Path` read-only at `/qory/runtime/<Launch.Runtime.Name>` in a
  wall outside Forager, as `wall.Docker` does. Behind a wall the session writes the
  runtime's installed folder as that path in the launch, so a wall that ignores it
  starts a program that is missing inside.
- Set `e2e.Options.Install` when you run the conformance suite: a folder with a copy of
  the helper at `bin/claude`, which `e2e.Install` makes. Each session of the suite
  starts the probe from that folder, and the suite checks that the agent cannot create,
  change, rename or remove a file in it or in `/qory`, also from a container it starts
  with a nested Docker, and that `dev.qory.session.started` reports
  `e2e.InstallVersion`. The tests that run Claude Code take its installed folder from
  `QORY_WALL_CLAUDE_INSTALL`, with the program at `bin/claude`, and its version from
  `QORY_WALL_CLAUDE_VERSION`; `QORY_WALL_CLAUDE_IMAGE` is an image with no Claude Code.

#### Added

- With `Limits.CPUs`, the agent's, After's, the setup, the step and the app container
  show as many CPUs as the limit, rounded up, in `/proc/stat` and
  `/sys/devices/system/cpu/online`. Before, Node, Python and other tools counted the
  machine's CPUs and started too many workers. `nproc`, Go, Ruby and, on Alpine, Python
  still count the machine's, and `top` shows no CPU use. `docs/wall.md`, CPU and memory limits, has the details.
- Nested Docker under `runc` in a pod with a user namespace, without Sysbox in the pod.
  To set it up, start the pod with `hostUsers: false`, block `binfmt_misc` on the node,
  and give the image `runtime: runc` and `docker: true`. The agent's container of a
  session with Docker and the app container then get `NET_ADMIN`, `SYS_ADMIN` and
  `SYS_PTRACE`, `seccomp=unconfined`, `systempaths=unconfined` and
  `writable-cgroups=true`; no other container gets them. Use it for your own work only:
  these containers may share the pod's user namespace, and whoever writes the image is
  root in them and can take the run's key. `docs/wall.md`, Docker under runc in a pod,
  has the steps.
- Under `runc` in a pod, the app of `Run.StartApp` reaches its Docker through the agent's
  filter, with `/workspace` as the working folder. An app that asks for full or added
  rights, the host's network or a folder outside `/workspace` does not get them there.
  When it then does not start, the error and the `app` step say what it asked for. Under
  `sysbox-runc` nothing changes.
- `wall/nest-runtimes.json`: per runtime, `user_namespace`, `ignores_cap_drop`, `cap_add`
  and `security_opt`. It has `sysbox-runc` and `runc`.
- `wall.Launch.HomeFiles` and `wall.HomeFile`: files a runtime reads below its home,
  which `wall.Docker` binds read-only below the home of the agent's user, the home the
  transcript directory is bound below, or at an absolute place. Each name on the way
  must be no symbolic link in the image, each above the place a directory, and the
  place, when the image has it, a regular file; a place inside `/qory` or at, around or
  inside another mount's place is refused, unless `HomeFile.In` is the target of the
  read-only mount whose file it replaces. A folder between the home and the place
  that the image lacks is made owned by the agent's user, as for the transcript
  directory. `wall.HomeFileReader`, which `wall.Docker`'s enclosure is, reads the
  image's file at that place before `Wrap`.
- docs/wall.md, Codex's hooks file: `qory` passes a walled Codex run's system settings
  folder, holding `hooks.json` alone, read-only at `/etc/codex`, with the owner and mode
  it has on the node, and the wall copies nothing. Codex 0.170.0 reads that folder's
  hooks as managed hooks, and the agent cannot change, rename or replace the file, add a
  file beside it, or rename `/etc/codex`. The bind hides the image's `/etc/codex`. The
  contract's wall section has the same in one sentence.
- docs/wall.md, Nested Docker: in a session with Docker, a read-only mount protects
  nothing from the agent, which can replace it through the daemon inside its container.
  No test has tried this. The agent gets no secret and no network path from it, and the
  files behind those mounts on the machine stay as they are.
- `SessionSpec.Mounts[].Target`, `wall.Mount.Target` from a caller: the place inside
  where the wall shows a mount, such as a composed home at `/var/lib/agent-home` and a
  read-only `/var/lib/agent-home/hooks.json` inside it (docs/wall.md, No bind from a
  place an agent can change). A `Target` is absolute, clean, with no comma, double
  quote or newline, and is, contains and lies inside none of `/qory`,
  `/var/lib/docker`, `/proc`, `/sys`, `/dev`, `/etc/hosts`, `/etc/hostname`,
  `/etc/resolv.conf` and `/sbin/docker-init`; another fails the join with an error that
  starts with the fix. A mount with a `Target` is always bound, and its path on this
  machine overlaps no other place's: `mount_mode_conflict` for the other mode,
  otherwise `mount_target_conflict`. Places nest by their places inside when one has a
  `Target`: a read-only place may lie one name inside a writable one, or deeper when
  each directory between them is a read-only place; a writable place inside a
  read-only one is `mount_mode_conflict`; two places at one place inside, and a
  `Target` that overlaps the workspace inside or the session's directory, are
  `mount_target_conflict`. The session lists the binds by place inside, fewer names
  first.
- Checks that keep a bind where the run shows it:
  - a symbolic link on this machine among the names from a place's path down to a
    place inside it is `mount_target_conflict`, at the join and again before the wall
    step;
  - the Docker wall reads each name from `/` down to each `Target` in the image and
    fails the session at a symbolic link, such as `/lib64` that links to `lib`;
  - for a read-only mount with a `Target`, the Docker wall fails the session when the
    agent can rename a directory of the image on the way to the outermost mount that
    contains it: one the agent owns, or one its group or the others may write, unless
    the directory has the sticky bit and the agent does not own the next name.
- An absolute `resume.prefix`, a resolved `${<home_var>}/` one among them: inside a
  writable mount's place inside, the session reads and restores the transcript in that
  mount on this machine, with no transcript bind; inside a read-only mount's, the
  runtime starts without a resume, with one line on `stderr` that starts with the fix;
  otherwise the wall binds the transcript directory at the prefix itself. A mount whose
  place inside lies inside the prefix fails the session, and a transcript place at or
  inside `/qory` starts the runtime without a resume, with one line.
- `wall.Launch.Transcript`, `wall.Transcript`: the session's transcript directory,
  `transcripts/<n>/` in the run directory, which the Docker wall binds writable at the
  runtime's `resume.prefix` below the home of the agent's user inside: `HOME` of the
  launch, else of the image, else the home in the image's `/etc/passwd` of the
  container's user, the wall's user or, with nested Docker, root, else `/`. The wall
  lists it among its binds, and fails the session for a directory that overlaps a mount
  or a place inside that overlaps another bind's or `/qory`. `wall.TranscriptChecker`,
  `wall.Unbound`: before `Wrap` the Docker wall works out whether the agent's user can
  write there. It binds nothing when the wall's user is a name or a uid other than the
  session's, when a directory from `/` down to the bind's place is a symbolic link or
  no directory in the image, or when one above the place does not let the agent's user
  search it, such as root's `/root`, mode `0700`, under nested Docker. The session then
  starts the runtime without the resume arguments, sends no transcript and writes one
  line on `stderr` that starts with the fix. The wall makes the bind's parents the
  image does not have, such as `~/.claude`, owned by the agent's user and group, nested
  Docker included. Behind a wall the session now reads a runtime's transcript there and sends
  it as `dev.qory.session.transcript`, and writes a paused run's transcript there before
  the agent's container starts, with no shell copy inside. It reads only
  `<slug>/<session id>.jsonl` under a session id of 1 to 128 ASCII letters, digits, `-`
  or `_`, starting with a letter or digit, opened with no symbolic link on its path
  (`openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS` on Linux) and without
  waiting for a writer, and only a regular file with one link of at most 64 MiB;
  anything else writes one line on `stderr`, and so does a session whose runtime wrote
  no transcript. Each poll reads only the bytes appended since the last one, and a line
  over 8 MiB stops the transcript with one line. With no wall a transcript over 64 MiB
  stops the same way, as one behind a wall does. A read with no wall also reads only a
  regular file and opens it without waiting for a writer, so a FIFO is not read. Each
  line on `stderr` about a transcript or a
  resume starts with its fix. A session that restored a paused run's transcript sends
  the restored file, under the paused run's slug, from offset 0, with or without a
  wall, whatever its working directory, so a continuation of a continuation restores
  one run's chunks.
  The line `the runtime's transcript lies inside the agent's container, which the
  session does not read` is gone.
- `(*session.Run).RemoveSetup`: when no session is running and no host step is open, it
  removes the setup container with `docker rm --force --volumes` and returns once the
  container is gone, so no process of it runs beside the agent or the host work that
  follows, and the name `qory-setup` no longer resolves. Call it between `Run.Setup` and
  the first `Join` for a read run, so that no process in the run's containers can write
  the workspace that `SessionSpec.WorkspaceReadOnly` binds read-only for the agent. Call
  it after a session ended and before a `push` step when the agent needs the setup
  container, so no process of it changes the working folder during the push. It
  writes the `wall` step `remove the setup container`, returns nil and writes nothing
  in an open run with no setup container, which includes a run where it removed that
  container, and returns an error that starts with the fix, with nothing removed, while
  a session or another call of the run runs, after the close, and, while the setup
  container runs, during a host step or when an agent's container could not be removed
  and may still run. After a `Setup` whose start of the setup container failed, it
  still removes the container, which the engine may have started. A `docker rm` that
  fails with `no such container` is no failure. Any other failed removal, such as one
  with no engine socket, ends the step `failed`, and no session joins the run: close
  the run, and run no `push` step after it. A run that does not call it keeps the setup
  container until the run closes, as before.
- `wall.Request.Pull` and `wall.Puller`: before a run uses an image by reference, the
  session checks its manifest at the registry with the run's credentials, through the
  run's proxy, with or without an engine proxy; a 404 is `image_missing`, and any other
  failure fails the image step. `wall.RegistryManifest` is the registry API host and the
  repository of a reference. `(*wall.Docker).Pull` then pulls the image, also when the
  engine holds it by that digest, under a timeout, and refuses
  with `image_user_root` an image whose user is root, a uid of 0 or a name its
  `/etc/passwd` maps to uid 0, or a name it cannot map. With the run's certificate, it
  writes the certificate in `wall.Docker.CertsDir`, `/etc/docker/certs.d` by default,
  for the pull alone. The first container of an image with `Pull` finds it by its
  digest, and none starts when the engine does not hold it. The agent's container, the
  setup container and the container the wall reads the image's files from are created
  with `--pull=never`, so the engine pulls such an image in the image step alone.
- `image_missing`, a refusal code of `refusal.Decides`: the session's check of the
  manifest, on a 404, and `(*wall.Docker).Pull` refuse an image whose registry has no
  manifest of its digest or no repository of its name, with the reference as its name.
  When the join's image step pulls the image, the session's `dev.qory.session.exited`
  is failed, with `exit_code` `-1` and `reason`
  `image_missing`; `(*session.Run).FetchImage` returns the refusal. When the engine
  pulls from the image's registry alone, a denied pull, an unreachable registry and a
  timeout stay failures with no reason. On the containerd image store of Docker Engine
  29 (containerd 2.x), a 404 from a mirror is `image_missing` when the upstream cannot
  be reached or its authorization fails; a 403 or another error status from the
  upstream is a failure with no code. The classic image store, and containerd 1.7 in
  Docker 26 and 27, return the upstream's error.
- `image_missing` as the reason of a session's `dev.qory.run.exited`: after
  `(*session.Run).FetchImage` returns that refusal, close a run with no join with
  `failed`, `image_missing` and `-1`, and the gateway accepts the batch. `Close`
  refuses the outcome, and the gateway the batch, with another state or exit code, or
  after a join.
- `wall.Trust` writes the run's certificate as `qory-run-<id>.crt` in a certificates
  directory, `/etc/docker/certs.d` by default, for each of a list of hosts, as
  `(*wall.Docker).Pull` does, and returns what removes the files. Both refuse a
  symbolic link at a host's directory or at the certificate's file, with an error that
  starts with the fix.
- `wall.AuthoritySetter`, a wall's names it sets only for a run with an authority:
  `wall.Docker`'s CA names, which a run without one has unset when it denies them.
- `wall.Mount.Target`, the path a mount is shown at inside; `wall.Docker` refuses one
  that is not absolute or that overlaps `/qory`.
- `wall.ErrContainerKept`, which `errors.Is` matches on an error of the Docker wall's
  `Unwrap`, `RemoveSetup` or `Close` when a `docker rm` of a container of the run
  failed, or a `docker network rm` whose output contains `active endpoints`, `in use`,
  `being used` or `associated containers` in any case, Docker's and Podman's forms: a
  container of the run may still run. A `docker rm` whose output contains `already in
  progress`, as when the engine removes an exited container of `docker run --rm` at the
  same moment, runs again every 200 ms within the 30 seconds of the `Unwrap`, the
  `RemoveSetup` or the whole `Close`, until it succeeds or shows no such container; it
  fails when the removal has not ended by then or a `docker rm` fails another way.
  `wall.ContainerKeptError(err)` returns an error with `err`'s text that matches it.
- `wall.ErrNoContainerKept`, which `errors.Is` matches on an error of the Docker wall's
  `Close` when any other `docker network rm` or the removal of the private directory
  failed: no container runs because of it. The text of each error stays as it was.
- The refusals of a mount's `Target` start with the fix on a first line of at most 100
  characters. A link in the image is `wall docker: replace the symbolic link in the
  image with a directory or file.`, a folder that the container's user can rename is
  `wall docker: give the folder in the image to root, writable by root alone, or move
  the mount.`, and a folder made for the transcript directory is `wall docker: show the
  read-only mount at a place outside the transcript directory's folders.` Its second
  line shows the container that starts (the agent's container, the setup container,
  After's container or the step container), the link or folder, the mount and why.
- The Docker wall starts a step container with `--security-opt seccomp=builtin`, so a
  daemon set to `unconfined` or to a looser profile does not apply to it. Before a run's
  first step it refuses an engine on which a step could mount over its read-only places.
  It refuses `podman` and `nerdctl` with `Use the docker command for a run with steps:
  the wall's command is podman.` It refuses a Docker engine that reports no seccomp, an
  engine's default runtime, under which every step runs, that the data file
  `wall/step-runtimes.json` does not list (`runc`, `io.containerd.runc.v2`, `crun`),
  with `Run steps on an engine with seccomp on and a default runtime that steps
  support.` and the cause on a second line, which lists those runtimes for the latter.
  It refuses a run's runtime that `wall.StepRunRuntimes()` does not list, such as
  `runsc`, with `Run steps in an image with a runtime that steps support.` and, on a
  second line, the runtimes a run may have: those three and `sysbox-runc`.
- The Docker wall checks each mount's `Target` in the image before it starts the setup
  container or After's container, as it does for the agent's container and a step
  container: a name on the way to it that is a symbolic link in the image is refused,
  since the engine follows such a link and the bind could land over another mount or
  over `/qory`, and so is a read-only mount that the container's user can move by
  renaming a folder above it.

#### Changed

- A run whose image has Docker under `runc` is refused before any container starts where
  root is the machine's root, or on a Mac. Before, only a session with Docker and the app
  failed, when their container started; other sessions of the run worked. Set the image's
  runtime to `sysbox-runc` there.
- Under `sysbox-runc`, `wall.Nest` gets the id of the user namespace of Forager's process
  as `--outer-userns`, and refuses to start in that same namespace. On Linux, a run under
  `sysbox-runc` is refused when Forager cannot read `/proc/self/ns/user`.
- `wall.Docker` writes a step's `Launch.Env` into the step's environment file after the
  proxy and bundle variables, as for the setup container. Before, `Launch.Env` came
  first.
- The Docker wall starts the nested daemon only for a launch with `Launch.Nest`. A launch
  without it, in a run whose image has Docker, starts as the wall's user with `--cap-drop
  ALL`, no daemon store and its command as entry point, under the run's runtime. Before,
  every launch in such a run started the daemon.
- The Docker wall gives an image by reference nested Docker when the request asks for
  it. Before, it refused `Pull` with `Docker`.
- The internal network, the relay and the run's forwarder start when the run opens and
  end when it closes; each session starts and removes only the agent's container.
- The relay now starts from the machine's default image, never from the run's, when the
  machine has a default image.
- The Docker wall refuses a mount with no `Target` whose `Path` is, contains or lies
  under `/qory`, where the wall binds its helper, the bundle and the runtime's folder:
  such a mount is shown at its `Path`. Before, it checked only a `Target`.

#### Fixed

- `Run.StartApp` returns an `*AppError` when the app exits before its port opens, also
  when the app wrote many files. Before this change `docker create --rm` made `docker
  start --attach` wait until the engine had removed the container and its volumes. When
  the removal took over 1 second, `StartApp` returned `docker exec --user: exit status
  137` in place of the app's exit status. The app container now has no `--rm`: it stays
  after its end until `RemoveApp`, the end of a failed start, `Close` or `Reap` removes
  it with its volumes.
- With an engine proxy, the Docker wall now pulls a run's image from a registry whose
  token endpoint the run's proxy answers with the run's certificate. Before, the pull
  failed with `x509: certificate signed by unknown authority`: Docker Engine's
  containerd image store fetches the token with a client that trusts only the system's
  authorities and reads no `certs.d` folder. Now the session gets a fresh token through
  the run's proxy right before each pull, with the `service` of the registry's
  challenge and the scope of a pull of the image's repository. The wall gives it to
  `docker pull` as the registry's `registrytoken`, so the engine asks no token
  endpoint. A pull whose output says `unauthorized`, `not authorized` or
  `authentication required` gets a fresh token and runs once more.
  The token is in a `config.json` of mode 0600 in a private directory that the wall
  removes after the pull, and in no command line, error or record. A registry that asks
  for no token, and a pull without an engine proxy, work as before.
- The Docker wall's pull of a run's image now ends a failure the registry caused with
  the image code the session's check of the manifest uses, as a refusal with the image
  as its name and the engine's line in its detail: a denied pull, after the second pull
  with a fresh token, is `image_access_denied`; a rate limit is `image_rate_limited`;
  and a registry the engine does not reach, by DNS, connection, TLS or time, or a 502 of
  the run's proxy, is `image_registry_unreachable`. A run whose image step fails so then
  closes with that code. Before, these were errors with no code, and a run that had not
  joined closed as `no_session`. A missing layer or platform, a proxy that refuses the
  engine, a host the run's proxy denies, and a pull whose context ended stay errors with
  no code. Without an engine proxy, the text names the engine's login on the machine as
  the fix, not the run's credential.
- Behind the Docker wall, `whoami`, `git`, `ssh` and Node's `os.userInfo()` now work in
  an image whose `/etc/passwd` has no line for the wall's uid: the agent's, setup, step
  and After containers get a read-only copy of `/etc/passwd` and `/etc/group` with a
  line `qory` for the wall's uid and gid added, when the image has none.
- The Docker wall's errors and refusals print an image's reference without its user
  information: the error of a reference that is not an image reference, a failed
  `docker pull` with its command and the engine's output, a failed `image inspect`
  with the engine's output, an image the engine does not hold by its digest at its
  first container, an image the engine does not have under `NeverPull`, and the names
  and detail of `image_missing` and `image_user_root`. The output of any docker command
  in an error has the run's image and relay image without their user information too.
  Before, a failed pull printed the reference whole, with a registry's credentials in
  it, and the session wrote that error to the record as a `dev.qory.run.log` line. The
  pull still uses the reference whole.
- `wall.Docker`, the engine check, the nest and the relay printed a value as written in
  their errors, and now print a phrase in place of one that contains `qak_` or `qrk_` in
  any case: the name's phrase for a run id, an image, a container runtime, a user, a
  group and a variable's name, the image's in an `image_user_root` refusal's detail and
  names; the value's phrase for a path, a mount and its target, a limit, the helper, the
  docker command, its output and its error, the engine's ids, the proxy and a relay's
  forward. The engine command's error and the start of a command's output print the
  value's phrase too, and so do the errors of making, writing and removing the
  directory of a run's environment files.
- The Docker wall's `Unwrap` counts only `no such container` as gone, as `RemoveSetup`
  does. An engine that cannot be reached, such as one whose socket went while
  live-restore keeps the agent's container running, now fails `Unwrap`: the run keeps its
  entry among the walled runs still going, takes no further joins, and `HostProxy`
  returns an error. Before, `no such file or directory` counted as gone, and a push could
  run beside the agent's container.
- The Docker wall's `Close` counts only `no such container` as gone for a container, as
  `Unwrap` and `RemoveSetup` do. An engine that cannot be reached fails `Close`: the run
  reports the failure, keeps its entry among the walled runs still going, and sets
  `session.Closed.WallKept`. Before, `no such file or directory` counted as gone while
  the containers might still run. A failed `docker network rm` still counts `no such`
  and `not found` as gone.

#### Security

- With nested Docker, the daemon and the agent's docker configuration get the proxy
  URL with no user name or password. Before, they got the session's proxy password,
  and the docker command passed it to every container the agent started and to every
  `docker build` as a build argument, so a `RUN` step could write it into a layer of
  an image the agent pushed. Through that proxy, containers the agent starts no longer
  reach the route to the caller, and their requests to the run API get the forwarder's
  `403` `run_api_no_session`.

### Session

#### Upgrading

- Write a runtime descriptor in JSON with each member name once, in UTF-8, and with
  member names in the case `descriptor.schema.json` has them: the session reads it with
  `encoding/json/v2`, so `SCHEME` in an `auth` never sets `scheme`, and a member name
  twice or invalid UTF-8 is refused.
- Install the runtime's program on the machine and set `SessionSpec.RuntimeInstall`, the
  folder and the version you installed, for each session of a runtime whose descriptor
  sets `install_required`, such as Claude Code: the session starts the program from that
  folder, never from the image, so a run image needs no such runtime. A session of
  another runtime, such as Codex, may leave `RuntimeInstall` nil and starts `Command` as
  given, behind a wall from the image, as before; when you set it, every check below
  applies. `Command`, or behind a wall the argument after the first `--` in `Args` when
  `Command` is `wall.HelperPath`, is a file inside `RuntimeInstall.Dir`, such as
  `/opt/runtimes/claude/2.1.320/bin/claude`, by a clean path. Let others read and enter
  the folder and read and execute the program (`chmod o+rx`). Give the folder, each
  folder down to the program and the program to root or to the user that runs Forager,
  with no write for the group or others (`chmod go-w`), give the program no second hard
  link, and install the folder under folders only those two users can write. Behind a
  wall, keep the folder away from `/qory` on the machine. Keep the folder unchanged
  until the run ends. `Join` returns an error that starts with the fix, before the join
  request, for a session of a runtime that requires it and no `RuntimeInstall`, for a
  `RuntimeInstall` on a session with no runtime, and for a folder, a program or a
  version that fails a check, as `docs/go.md` lists under The spec. A version starts
  with a letter or a digit. Before, the session started `Command` as given, behind a
  wall from the image.
- Stop calling `Version` of a `runtimes.Runtime`, and remove it from a runtime written
  in Go: the interface no longer has it. Read the version you installed from your
  `SessionSpec.RuntimeInstall.Version`.
- Deploy a gateway with this change before a caller that sets `OpenSpec.QoryRoute`. A
  gateway built before it ends a run whose session writes a `dev.qory.run.egress`
  `batch_refused`.
- Return `[]runtimes.Event` from `Map` in a runtime written in Go: `Runtime.Map` returns
  the events of one record in order, each with its type and data, and nil for none.
  Before, it returned one type, its data and `ok`.
- Replace `SessionSpec.Preparation` with `SessionSpec.Setup` and
  `SessionSpec.SetupRunner`: each command is a `setup` step.
- Replace `session.Run` and `session.Spec` with `session.Open`, `(*session.Run).Join`
  and `(*session.Run).Close`. `session.Run` is the open run. Move the run's fields of
  `Spec` to `session.OpenSpec`: `Gateway`, `Wall`, `CAEnv`, `Image`, `Images`,
  `ImagesAllow`, `RunsDir`, `ForagerVersion`, `RunID`, `Labels`, `About` and `Report`.
  Move the rest to `session.SessionSpec`. Read `Undelivered` from `session.Closed`, which
  `Close` returns; `session.Result` has no `Undelivered` field. `session.Result.State`
  and `Reason` are those of the session's `dev.qory.session.exited`; the run's outcome
  is the `session.Outcome` you pass to `Close`. Before, one call ran the run and its one
  session.
- Close every run you open, once each join has returned. Join sessions of one run one
  after another: a `Join` while another runs returns "a session of the run is still
  running: sessions of one run join one after another", and a `Close` while one runs
  returns "a session of the run is still running: close the run after Join returns".
- `event.OpenedBySession` is gone: `dev.qory.run.started` has `opened_by` `run`.
- Read a session's `preparation.sh`, `settings.json`, `approve-key.sh` and the copies
  of its `--mcp-config`, `--agents` and system-prompt files from `sessions/<n>/` in the
  run directory, `session.Result.SessionDir`, with `<n>` the session's number. Before,
  they were in the run directory. In a runtime's `Prepare`, write to
  `runtimes.Attach.SessionDir`, which replaces `RunDir`.
- Install a CA bundle at `/etc/ssl/cert.pem` or `/etc/ssl/certs/ca-certificates.crt`
  to use `HostProxy` in a walled run with a certificate authority; without one,
  `HostProxy` returns an error that starts with this fix, and the run still opens.

- Pass `--settings` at most once in a run without a wall, as behind one. A launch that
  passes it more than once now does not start, with "runtime claude: Pass one --settings
  file. This launch passes --settings more than once, and Claude Code reads only the last
  one, so the run does not start." Before, the launch started and Claude Code read the
  last file, without Forager's hooks.
- Give the run a model key whose `endpoint` is the model endpoint, and do not set
  `ANTHROPIC_BASE_URL` in the `env` of the `--settings` file: the session drops the
  runtime's `denies` from that `env` in every run, and Claude Code's `denies` list
  `ANTHROPIC_BASE_URL`. Before, a run without a default model provider credential kept a
  value of it there.
- Give a walled run's `--mcp-config`, `--agents` and system-prompt files the mode its
  wall's user can read, if that user is not the node's: a copy in the session's
  directory has its file's permission bits within 0644, less the umask, so the copy of
  a file of mode 0600 is 0600, and a wall whose user is another one cannot read it.
  Before, a copy was 0644 less the umask.
- Pass `covered` to `mask.Masker.Scan` and keep the `kept` it returns: give 0 with the
  first bytes of a stream, then the `kept` of the call before with the next bytes, and
  scan the bytes kept back with `final` at the end of the stream. `kept` is how many
  of the bytes kept back a put written already stands for. Before, `Scan` took
  `(dst, b, final)` and returned `(out, rest)`.
- Write output records to the runtime's standard output, not to the run socket,
  `QORY_RUN_SOCKET`. A client that sends a line with `source: output` over the socket
  now has the line refused: the session skips it, writes no event for it and reports
  "socket: refused a record of the output source: output records come only from the
  runtime's standard output". Before, the session read the line as output.

#### Added

- When memory runs out in a walled run, the kernel ends a command before the runtime:
  once a second `session.Exec` raises the `oom_score_adj` of every process of the
  container outside the runtime's process group. Before, the kernel often ended the runtime, and
  the session with it. `docs/wall.md`, CPU and memory limits, lists when the runtime can
  still end first.
- `session.OpenSpec.StartImage`: the name of one of `Images` the run starts in when
  its policy selects none, in place of `Image`, sent as the run request's
  `images.start`. `Open` refuses one that names none of `Images`, `image_unknown`,
  with a reference's user information left out, and one without a `Wall`, before the
  run request. The switched image still starts under `Image`'s runtime.
- `session.SessionSpec.Build` makes the join the run's build join: the session that
  builds the run's image, such as qory's prebuild, before any other join. Its join
  request has `build: true` and no model key, and it has no session number: the next
  join is session 1. It writes one step of kind `build_join`, from before the join
  request until the build session exits, with the build session's output as the
  step's log, and no `join`, `image` or `wall` step and no session event. It runs
  with no runtime, in `sessions/build/` (`session.BuildDir`), with `QORY_RUN_ID` and
  without `QORY_SESSION`, `QORY_RUN_API` and `QORY_HOST_URL`; `Join` refuses one with a
  `Runtime`, `Setup` or `After`, a second one, and one while the run's setup container
  runs ("Call RemoveSetup before the build join"). Behind a wall it gets no proxy
  password: its proxy variables are `http://qory-proxy:3128`, so no process of its
  container can read a password and write it into the image. Its requests to
  `host.qory.invalid` go to the gateway's proxy, which denies them, and its requests
  to the run API get the forwarder's `403` `run_api_no_session`. It gets none of the
  run's variables: none of the server's, `Variables.Run`, `Variables.Machine` or
  `LaunchDefaults`, also by an `AGENT_` name. `OnVariables` records each as lost,
  `session.WhyBuild`, and `AgentEnv` and `SetupEnv` of the build join's spec leave
  them out. `LaunchFixed`, `Env` and the names Forager, the wall and nested Docker set
  still reach it.
- `session.Run.Inside(spec)` returns how a path on this machine is written for the
  containers of a session of `spec`: below `/workspace` for a path in the bind that
  holds the workspace, in a run whose image is a reference by its policy or after
  `SwitchImage`, and as it is otherwise. qory passes `inputs.json`'s `qory.outbox` and
  `qory.start_commits[].path` through it when it writes a session's inputs. It holds
  for the next `Join` with the same `spec`, and returns the errors `AgentEnv` returns
  for `spec` before it resolves the variables.
- `session.Run.SwitchImage(ctx, ref)` switches the run's image once, after its build
  join, to ref, the image the build made, pinned by digest, and returns the image the
  gateway decided. The session then starts the run's wall again for that image and
  reloads the run's configuration before it returns. `FetchImage` then fetches it, and steps and joins run
  in it. Before the switch, a run that had its build join refuses any other join,
  `RunStep`, `Setup`, `FetchImage`, `AgentEnv` and `SetupEnv`, and writes nothing. A
  run with no wall takes no build join. A build join whose request got no answer
  leaves the run to `Close` alone, since the gateway may have taken it.
  `Run.SetRunAPICheck` stays open after the build join and after the switch, until
  `Setup`, a `RunStep` or the first numbered join, after which it returns "Call
  SetRunAPICheck before the first numbered Join". The switched wall's forwarder gets
  the check, also one set before the build join.
- A join with `SessionSpec.WorkspaceReadOnly` whose workspace, or one of whose mounts
  of either mode, is, contains or lies inside the build join's workspace or one of its
  writable mounts is a refused join,
  `workspace_shared_with_build`: the build session could write there. The code is in
  `refusal.Decides` and in the `reason` and `code` enums of `link-batch.schema.json`
  and `events/run.refused.schema.json`.
- `session.OpenSpec.MaskShapes`: the key shapes a deployment adds to the default ones
  for a run that makes its masker, which then replaces a match of either with `***`.
  `session.Open` checks them with `mask.Merge` and returns its error, and refuses
  `MaskShapes` beside a `Masker`: make that masker with `mask.NewWith`.
- At the end of each launch of Codex the session reads the rollouts below the
  descriptor's `resume.prefix`: the launch's thread's, the one file `resume.path`
  matches, and every rollout of a child agent of it, found by `parent_thread_id` up to
  16 levels down in the first 64 KiB of each other file. Right before the launch, after
  a restore, the session records each rollout's device, inode and length, and each file
  counts its last total less the last total in its bytes before the launch: a child
  agent of an earlier launch adds nothing, and a `resume <id>` without a restore counts
  only the new tokens. When a file that changed and whose ids the session cannot read,
  such as a symbolic link, a FIFO or a file with a broken first line, has in its name
  the id of a thread that a spawn started, the result has no `usage`; a file of another
  thread counts for nothing. The ids of spawned threads are in these lines of the
  thread's rollout and of each child agent's that changed: the `receiver_thread_ids` of
  an `item_completed` of a `CollabAgentToolCall` of `spawn_agent`; the `agent_thread_id`
  of an `item_completed` of a `SubAgentActivity`, or of a `sub_agent_activity`, of kind
  `started`; and the `agent_id` in the output of a `spawn_agent` call, in its
  `function_call_output` or in an `item_completed` of a `FunctionCallOutput`. The
  session takes no id from a child agent's rollout that did not change: when an agent's
  parent is such a child agent, a file of that agent that the session cannot read counts
  for nothing. It reads the thread's rollout and the child agents' that changed with the
  transcript's rules, with at most 256 files and 256 MiB together. After such a file
  that the session does not read, a child agent's file that changed between the
  session's reads, a baseline whose `fstatat` of a file failed with an error other than
  `ENOENT`, more files or bytes, or a count or a sum above 2^53, the result has no
  `usage`, and the session writes one line on `stderr`: the fix on its first line, the
  cause on the second.
- `runtimes.Configs`, `runtimes.ConfigArgs`, `runtimes.TOMLValue`: for a descriptor
  with `config`, the session puts `config.flag` and `key=value` for each key of
  `config.fixed`, and for an endpoint that is a setting, right after the command,
  sorted by key, before the launch's arguments. A string is a TOML basic string with
  quotes, backslashes and control characters escaped, so each pair is one line.
- `runtimes.Module`, `runtimes.Results`, `runtimes.DescribedWith`, `claude.Module`,
  `codex.Module`: a runtime package gives its code that a descriptor cannot contain as
  one module, its hook installers, its check of launch arguments and its `Results`.
  `catalog.Lookup` picks the module
  by the runtime's name from one list, so a new runtime package adds one line there.
  Claude Code and Codex run as before.
- `runtimes.ArgsChecker`, `runtimes.ArgsCheck`, `runtimes.DescribedWith`: the join
  fails before the runtime starts when the launch's arguments set a setting the session
  passes through `config.flag`, as `flag k=v` or `flag=k=v`: the key, a key under it, or
  a key it is under. The error starts with the fix, contains the flag and no value of
  the arguments, and the cause is on its second line. For a pair whose value is a TOML
  inline table, such as `model_providers={qory={base_url="x"}}`, the error contains the
  key that the table sets when that key is a setting the session passes
  (`runtimes.PairKeys`), and otherwise the setting below the pair's key, as for a pair
  of no table.
- `codex.New()` and `codex.Described`: Codex by the contract's descriptor or by another
  descriptor document, with the check of Codex 0.167.2's flags. `catalog.Lookup` builds
  Codex with `codex.Module`, from the contract's descriptor and from a machine's
  `codex.yaml`, and a runtime's `runtimes.ArgsCheck` runs also for a descriptor without `config`. The
  join also fails on `--config` and `-c` with a pair at, under or above
  `model_providers`, `profile`, `profiles`, `projects`, `responses_api_metadata`,
  `skills` or `cloud.skills`, or that sets `openai_base_url`, `chatgpt_base_url` or an
  `experimental_realtime_*_base_url`; on `--config` and `-c` with a pair at, under or
  above `features.unified_exec_tty`, `features.hooks` or `features.codex_hooks`, which
  can turn off the hooks Codex runs before each tool call or let a command sent to a
  shell with a terminal run no hook, such as `features.hooks.enabled=false`; on
  `--enable` and `--disable` of a feature that `config.fixed` sets, such as `plugins`
  or `apps` (`connectors` counts as `apps`), or of `unified_exec_tty`, `hooks` or
  `codex_hooks`; and on `--oss`, `--local-provider`, `--profile`, `-p`, `--search`,
  `--ignore-user-config`, `--dangerously-bypass-hook-trust` and `--remote`, in every
  form Codex takes. A session that resumes checks the arguments again with the resume
  arguments at their place, so a pair that a flag took as its value before the resume
  arguments went in fails the join too.
- `claude.ApprovedKey()`: the value Claude Code keeps under
  `customApiKeyResponses.approved` once a person approves the API key's stand-in, its
  last 20 characters, for a composer that writes a fresh Claude Code home.
  `approve-key.sh` takes its value from the same function.
- The session takes `model_key_switch` and `model_key_unauthorized` in the gateway's
  `stop`, stops the runtime, and writes `dev.qory.session.exited` `paused` with
  `model_key_switch`, or `failed` with `model_key_unauthorized`, whatever the runtime's
  exit status. When the runtime exits by itself and every event queued so far was in a
  batch posted before the exit, the session writes a `dev.qory.run.heartbeat` and reads
  its answer before `dev.qory.session.exited`, so a stop that comes as the runtime
  exits still sets the state.
- A `*` in `resume.path` matches any characters other than `/` inside one name: the
  session searches below `resume.prefix` at each read until one file matches, with a
  wall and without one, following no symbolic link below the prefix. More than one
  match, a walled search of more than 10000 entries, or a matched path with a secret, a
  character that is not printable or no UTF-8 sends nothing and writes one line on
  `stderr` that starts with the fix.
- An absolute `resume.prefix`, and `resume.home_var`: the session reads a
  `${<home_var>}/` prefix from the launch's environment, the one the runtime gets, and
  then treats it as absolute. A value that is not set, empty, not absolute in its
  shortest form, with a `.` or `..` name, no UTF-8, or with a space, a character that
  is not printable, `*`, `$`, `{`, `}`, a comma or a double quote starts the runtime
  without a resume and writes one line that starts with the fix. A paused run's
  transcript is restored at the same names below this run's value.
- `resume.after` and `resume.place`: the resume arguments go right after the argument
  that equals `after`, or with `place: before_last` right before the first `--` after
  it, or else before the last argument, with a wall and without one. A launch with no
  argument after `after` starts without a resume, with one line that starts with the
  fix. Codex resumes as `codex exec --json resume <session id> "<prompt>"`.
- `(*session.Run).PushProxy` starts a forwarder on loopback for qory's push of the work
  item's branch, which reaches the run's push proxy: on one machine with the run
  answer's `push_proxy_secret`, behind a separate gateway with `QORY-PUSH` and the run
  key (`server.Link.DialPush`). It has the host proxy's rules, returns an error while
  the setup container is up or `ContainerKept` is true, and ends at the next `Join`, at
  `Setup` and at `Close`. For a run with no push credential it returns "Add a push
  credential to the run configuration: this run has no push proxy." The push proxy
  secret and the run key reach no wall and no container.
- `(*session.Run).RunAfter` and `session.AfterSpec`: a command that runs as
  `SessionSpec.After`, outside every session, such as a test suite between two joins.
- `SessionSpec.After` and `AfterTimeout`: a command that runs in a new container of the
  wall once the runtime exits, such as a commit of what the agent left. The session
  first removes the agent's container (`Unwrap`), so no process of the agent is left,
  and with nested Docker no inner container, then starts After's container through the
  new `wall.AfterWrapper` (`WrapAfter`, `UnwrapAfter`), which the Docker wall
  implements: the run's image under the run's container runtime, as the wall's user with
  no capability and no nested Docker, on the inside network with the run's proxy, with
  the mount that holds `Dir`, a socket in a directory that no other container binds, and
  none of the run's variables. It binds no installed runtime folder, and `Exec`'s
  `--after-only` mode checks nothing under `/qory/runtime`. After's container has no route to the caller: its proxy
  URL has no password, so a request to the route gets `403` from the gateway's proxy,
  and one with the agent's password gets `503`, since that session ended; the handler is
  called for neither. Forager does not narrow the run's proxy for After: the proxy
  applies the credentials the run's configuration holds, and the push guard as it is.
  After runs with git's hooks, fsmonitor, credential helpers, signing, the system's and
  user's configuration, and remotes other than HTTPS off, an empty `HOME`, no `XDG_*`
  variable, and a `PATH` that keeps the image's directories outside the mount that holds
  `Dir`. A program in that mount does not run, exit status 126, and a write into the
  workspace, while After runs, cannot change which program a lookup in `PATH` finds. It does not change which programs git starts from the
  workspace's `.git/config`: a filter, `textconv` or merge driver it names still runs as
  After's user, and on git 2.54.0, which has no setting that turns off every
  `hook.<name>.command`, so does such a hook. qory's check of `.git/config` fails on unknown keys.
  The session writes After as an `after` step before `dev.qory.session.exited`, which
  keeps the runtime's state, and `Result.After` has its outcome. The helper's exec, with
  the new option `--after-only`, sends the step's records over one connection that it
  opens before After starts, and the session reads that connection alone
  (`socket.ListenAfter`, `ServeFirst`): a process After starts cannot write the step. A
  runtime stopped at `Timeout`, a pause and a stop from the context all get After; after
  the context's end the removal, the start and After get `StopGrace` together, and a
  run closed before After starts gets none, and every other exit gets After, `125`
  included: a launch that failed before any container existed, such as a docker run that
  exited `125` with no container, still gets After on the unchanged workspace, and
  `Result.After` is nil only for a spec with no After and a run closed before After
  starts; a run closed while After runs has it `cancelled` with `-1`. Join returns an
  error and no result, and runs no After, when the wall's `Wrap` fails, the launch does
  not start (`ErrNotStarted`), or the wait for the launch returns an error that is no
  exit status: the runtime exited 0 and a write of its
  output failed (`SessionSpec.Stdout`, `Stderr` or the run's log), or `Wait` failed. If After's container cannot start for the
  same cause, the after step ends `failed` with `-1`, after the launch's error line.
  The session removes the setup container first, when the run has one, as
  `Run.RemoveSetup` does, with its wall step before the after step; the run is then as
  one after `RemoveSetup`, and a removal that fails ends After `failed` and leaves
  `ContainerKept()` true. A failure to remove the agent's container or to start
  After's ends the step `failed` with `-1`; a removal that the context's end cuts is
  tried again as the session ends. With After, `Join` may take `AfterTimeout` plus 66
  seconds more than its 15 seconds. A record of the `after` source on the
  launch's socket is skipped and reported. Join returns an error for After behind a wall that is no `wall.AfterWrapper` with an
  `Unwrap`, without an `AfterTimeout`, or without a wall.
- `OpenSpec.QoryRoute`, an `http.Handler` that serves a session's plain HTTP requests
  to `http://host.qory.invalid/`, walled or not, on one machine or behind a separate
  gateway. The launch of each session with a runtime gets `QORY_HOST_URL`
  (`session.EnvQoryHost`); a session with no runtime and `Run.Setup` do not, and the
  route is closed outside such a launch. The handler gets the method, the path, the
  query, `Content-Type`, the body and `Qory-Session` (`link.QorySessionHeader`), with 30
  seconds to answer. The forwarder answers `400` `bad_request`, `413`
  `payload_too_large` (over 1 MiB), `429` `rate_limited` (over 10 a second, or 4 calls
  of the handler that have not returned), `503` `session_not_running`, `504` `timeout`
  and `502` `bad_answer` itself. Each request is one `dev.qory.run.egress` with
  `channel: qory_host`. Behind a wall, with a route set, the forwarder reads one plain
  request per connection: plain-HTTP keep-alive ends after each request. New names in
  `link`: `QoryHost`, `QoryHostURL`, `EnvQoryHost`, `QorySessionHeader`,
  `MaxQoryHostBody`, `QoryHostChannel`, `QoryHostRule` and `ProxyUser`.
- `wall.Launch.ProxyPassword`: behind a wall with a route, the session gives `Wrap` a
  password of the session's launch alone, and the Docker wall writes it into the proxy
  URL inside, `http://qory:<password>@qory-proxy:3128`. The run's forwarder serves the
  route only to a request with that password, and a container of an earlier session
  gets `503`. A wall written outside Forager must write the password into the proxy
  variables of `Wrap`'s launch for the route to work behind it.
- `wall.Launch.ProxyPeer`, `wall.AgentAddresser`, `wall.RelayPeerEnv`,
  `link.RelayPeerLine` and `link.ReadRelayPeer`: behind a wall with a route, the
  relay writes the address each connection comes from after its preamble, and the
  run's forwarder serves the route only from the address of the session's agent
  container, which the Docker wall reads with `docker inspect`. The setup container,
  which shares the relay, never reaches the handler, also with the session's password.
  A run with a route behind a wall whose enclosure is no `wall.AgentAddresser` does
  not open.
- `(*session.Run).SetRunAPICheck`, `session.RunAPIRequest` and `session.RunAPIRefusal`:
  a check of each POST that a walled program sends to the run API, before anything of it
  reaches the gateway. Call `SetRunAPICheck` after `Open` and before `Setup` and the
  first `Join`; it returns an error once a connection with the wall relay's preamble
  reached the run's forwarder, or `Setup` or a `Join` passed its checks, and for a run
  with no wall or without Qory Apiary. Close the run when it returns an error: the run
  would otherwise carry POSTs to the run API unchecked. A `Close` during the call waits
  for it.
  The run's forwarder reads the POST whole and calls the check. On `nil, nil` it sends
  the POST on as the program sent it, with `Connection: close` added to the head. A
  refusal with a code and a status from 400 to 499 other than 407 goes to the program in
  the gateway's JSON error shape with `findings`. An error, a panic, any other refusal,
  or 90 seconds without a return gets a `503` `push_check_unavailable`. The check's
  context ends after 90 seconds or when the run closes; return when it ends. The
  forwarder reads and checks one POST of the run at a time, and a POST that waits 90
  seconds for its turn gets the `503`. A body over the gateway's limit gets its `413`
  before the body is read. A POST with `Expect: 100-continue` gets two `100 Continue`
  replies, the forwarder's and the route's.
- With the check set, the forwarder passes one request per connection through the wall,
  with no plain-HTTP keep-alive or pipelining: clients open a connection for each
  request. A head must arrive within 10 seconds and have at most 16 KiB, 100 lines and 8
  KiB a line, or it gets a `431`; a head that net/http does not read gets a `400`. A
  plain request that the forwarder does not check goes on as HTTP/1.1, an HTTP/1.0 one
  among them. A POST to the run API's host with a `Transfer-Encoding`, several
  `Content-Length` values or a head that net/http could read another way gets a `400`.
  Without a call of `SetRunAPICheck`, the forwarder passes what the wall's relay sends
  as it is, byte for byte.
- `session.ErrRunAPIHold`: return it, or an error that wraps it, from the check of
  `SetRunAPICheck` for a `POST /verdict` to hold the verdict. The program gets a `202`
  with `{"version":1,"artifact":{"type":"verdict","name":"main","version":null}}`, the body
  of Qory Apiary's `201` for a stored verdict with `null` for the artifact's version,
  and nothing reaches the gateway. A hold of another path, or one returned after the
  check's context ended, gets the `503` `push_check_unavailable`. The check gets the
  verdicts of a program that sends each after the reply to the one before in the order
  sent.
- `session.ErrRunClosed`: the error of `Run.NextSession` and `Run.PushedCommits` wraps
  it once `Close` began or the gateway closed the run, with nothing sent, so a caller
  tests the case with `errors.Is`. A `410` from the gateway, for a run that ended there
  before or during the call, is not `ErrRunClosed`: `server.Ended` reports it. The
  error's text is, for next-session,
  `Open another run to send the next-session request: this run is closed.`
- The helper's exec, `session.Exec`, measures the enclosure when the runtime exits. It
  reads `/sys/fs/cgroup/memory.peak` and the `usage_usec` line of
  `/sys/fs/cgroup/cpu.stat`, only when `/sys/fs/cgroup/memory.max` exists, and sends
  them to the session's socket as a record of the source `measure`. The session puts
  the last such record its socket read for the runtime's launch on the session's
  `dev.qory.session.exited`, behind a wall alone.
- `QORY_RUN_API` in the agent's environment and in a setup container, with a wall and
  without, for a run with Qory Apiary, and `(*session.Run).RunAPI`, which returns a
  client for host work and the base URL. `RunAPI` works from `Open` to `Close`, while a
  `Join` runs too, on one machine and behind a separate gateway. The session has no key
  for it: the gateway signs each request. Behind a wall, a caller's value of the name is
  `variable_reserved`.
- `SessionSpec.WorkspaceReadOnly`, which binds the workspace read-only in the agent's
  container for that session, so a write into it inside fails with `Read-only file
  system`. Under nested Docker this is unverified: the enclosure's root, which the
  agent reaches through the inner Docker daemon, may remount the workspace writable.
  The setup container of `Run.Setup` still binds the working folder writable, and the
  workspace keeps the checks of a writable place. A writable mount that holds the
  workspace is `mount_mode_conflict`. `Join` and `AgentEnv` return an error before the
  join request, and write nothing, for the field in a run with no wall and for the
  field beside `SessionSpec.Setup`, which runs in the agent's container.
- A settings file, or another file Claude Code's runtime reads from the machine, in the
  folder of the run's setup container is refused, as one in the workspace is.
- The session sets `line` on each runtime event it maps from the runtime's standard
  output, cuts `text` and `content` at 64 KiB with `truncated`, and sets `summary` on a
  tool event. It masks each event before it cuts it, so a cut never splits a secret
  before the masker sees it. `runtimes.Summaries` is the optional interface of a runtime
  that has summaries, which a descriptor's runtime implements from `tools.summary`, and
  `runtimes.Record.Line` the line of a record of the output source.
- `runtimes.Launch.LeftOut`, the names of the variables a runtime left out of a file it
  copied whose values reach the program's environment, such as the `env` of Claude
  Code's `--settings`; the session reports a forge token's or a model key's name of
  them. `runtimes.Attach.DeniedVariables` also has the names of `forge_tokens` and
  `model_keys` of `denied-variables.json`, so a runtime leaves them out of such a copy.
- `session.OpenSpec.Masker`, the run's masker, which the caller makes with `mask.New()`,
  fills with `mask.Masker.AddSecret` and `AddVariable` and wraps its writers with
  `mask.NewWriter` on, so the caller's output and the run's are masked with one set of
  values: secret values the caller knows and the run does not, such as the values of
  qory's `--env` and `wall.env`, the run code, the run key and the query values of a
  harness URL. The run
  adds the server's variable values of 8 characters or more, the run answer's and each
  reload's from that reload on, and each forwarder's password. From the open to the
  close, the masker replaces each value with `***` (`mask.Secret`), as it is,
  percent-encoded and JSON-escaped, in the `dev.qory.run.log` chunks of the runtime's
  output, of the host steps and of the setup steps, in `output.log`, in the events
  mapped from output and hook records, in every string of `dev.qory.session.started`, in
  step names, in the `environment_ref` of `dev.qory.run.built`, in every string of
  `dev.qory.run.started` but its labels, in `Report` lines, in the copy of the runtime's
  output to `SessionSpec.Stdout` and `Stderr`, and in the text of the errors that
  `session.Open`, `Join`, `Close`, `Setup`, `FetchImage`, `StartStep`, `Step.Log` and
  `Step.Exit` return, where `errors.Is` still reaches what the error wraps and
  `errors.As` gives a refusal's masked copy with its code. These are not masked: the run
  request's labels and about, `dev.qory.run.started`'s labels, which stay as the gateway
  registered them, the members of `dev.qory.run.policy_applied`, `dev.qory.run.built`'s
  other members, `dev.qory.run.exited`'s reason, `dev.qory.run.refused`'s names, the
  errors the run's other methods return, such as `HostProxy` and `AgentEnv`, a value
  split across two calls of `Step.Log`, and the files written for the runtime, such as
  the setup script. `AddSecret` returns an error, which contains no value, for a value
  of more than `mask.MaxSecretSize` (4096) bytes and for a new value once the masker has
  `mask.MaxSecrets` (1024) different values; a server's value it refuses is a `Report`
  line with its name. With no `Masker`, the run makes one with `mask.New()`, and `Close`
  overwrites its copies; `Close` leaves a masker the caller passes as it is. A
  `mask.Masker` is safe for an add while other goroutines mask with it, finds that
  overlap are replaced as one, `Writer.Flush` masks the bytes it kept back, and `Clear`
  leaves a masker that replaces nothing; a `mask.Writer` drops the bytes it kept back
  before a `Clear`. A stream that `mask.Masker.Scan` masks in pieces is masked as in one
  call, byte for byte. Before, the run's masker replaced the forwarders' passwords
  alone, and `Report` lines were unmasked apart from the launch line of a run with a run
  key and the engine proxy's errors.
- `mask.Shapes()`: a masker from `mask.New()`, the run's among them, replaces text in
  the shape of a known key with a bare `***`, prefix included, whether or not anyone
  added the key's value: `sk-ant-`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`, `AKIA` and `ASIA`, each followed by its key's alphabet, and `bearer` in
  any case, 1 to 16 spaces or tabs and a token of 16 or more characters. The `***`
  covers at most 256 characters of a key's token and 4096 of a bearer token
  (`mask.Shape.Max`); a shape is looked for as written, not percent-encoded or
  JSON-escaped. A stream a `mask.Writer` masks in writes is masked as one `Replace` of the
  whole stream, byte for byte, shapes included. The zero `mask.Masker` and
  `mask.Proxy`'s replace no shape.
- `Run.StackProxy`, a forwarder for the fetch of the harness definition. It is
  refused after the run's first `Join` and ends at it. When the run has a certificate
  authority, as a run with a harness credential has, its `CABundle` is the authority's
  bundle and its `Env` has the CA variables, as `HostProxy`'s. On a walled run whose
  bundle could not be written, `CABundle` is empty and `Env` has no CA variable. A join's
  `dev.qory.run.policy_applied` lists no harness credential.
- `session.SessionSpec.InputsDir`, the run's inputs directory, an absolute path: in a
  run with a run key, `dev.qory.session.started` has `<inputs>` in place of each
  occurrence of it in `command` and `args`. `Join` refuses a relative path with
  `set the inputs directory to an absolute path: "pool/in" is relative`.
- `session.OpenSpec.HarnessHidden`: in a run whose harness belongs to an
  organisation other than the run's, set it from `harness_hidden` in the run's
  documents, and the session replaces the text of each file of the session's
  `HarnessHome` with `[harness text: <path>]` in every `dev.qory.run.log` chunk and
  every event mapped from the runtime's output and hooks. Text counts as a file's at 3
  consecutive lines or 200 characters, also inside a JSON string. `mask.Harness` does
  the matching, in a string and in a stream. A file with a zero byte is not masked and
  is a `Report` line; a home that cannot be read, or that is over
  `session.HarnessMaxFiles`, `session.HarnessMaxFileSize` or `session.HarnessMaxSize`,
  fails the join. A run with a hidden harness fails at the join when its harness home
  contains a link. False, the default, changes nothing.
- `session.RemoteGateway.TLS`, a `server.RemoteTLS`: how the session trusts the
  certificate of the run key's gateway, on the run's link and on a resend's. With
  `CAFile`, the session checks the chain against the authorities of that PEM file in
  place of the system's roots, so a gateway at a name such as `node-1.internal` can
  have a certificate of a private authority. With `CertificateSHA256`, the session
  accepts only a certificate with that public key. With the zero value, the session
  checks the chain against the system's roots, as before. `session.Open`, and
  `session.Resend` when it sends events, refuse a CA file that Forager cannot read or
  that has no PEM certificate with "set the gateway's CA file to a PEM file of its
  certificate authorities that Forager can read: " and the read error or "<path>
  contains no PEM certificate", and a pin of another form with "set the gateway's
  certificate pin to the SHA-256 of its public key: 44 characters of standard base64
  ending in =", before any connection. `server.RemoteTLS.Check` runs the same check.
- `(*session.Run).FetchImage`: the engine pulls the run's image by reference as an
  `image` step, through the gateway's proxy when `OpenSpec.EngineProxy` is set, so a
  machine whose only route is the gateway runs it. Where fmt calls `Format`,
  `log/slog` `LogValue` and `encoding/json` `MarshalJSON`, an `EngineProxy` shows its
  address alone. fmt prints the password with the address under `%p` of a value, under
  `%w`, and for a value in a struct field that is not exported. A walled run refuses a
  mount of `wall.Docker.CertsDir`, where the engine reads the certificates it trusts
  for a registry. The run's masker replaces the engine proxy's password, as every
  forwarder's, with `qory-proxy-password` as it is, as the base64 of `qory:<password>`,
  and where a URL prints it escaped: in a proxy URL's userinfo, as `url.QueryEscape`
  and `url.PathEscape` give it, and percent-encoded, since a password may have `@`,
  `/`, `:` or `%`.
- `(*session.Run).EngineProxy(hosts)`: in a run with no wall, the machine's container
  engine sends its requests, such as a build's pulls and push, through the run's proxy
  at `OpenSpec.EngineProxy`, so a build runs on a machine whose only route out is the
  gateway. It opens only while a host step is open, and stays open after the step
  exits. For a run with a certificate authority, it writes the run's certificate in
  `/etc/docker/certs.d/<host>/` for each of `hosts`. The returned `close` ends it and
  removes the certificates; `Join` ends it before its join request, and an accepted
  `Close` ends it. It returns an error that starts with the fix for a walled run,
  without `OpenSpec.EngineProxy`, with no host step open and while the run's engine
  proxy is open.
- `(*session.Run).Setup`: runs setup commands in a separate container of the run's
  image, on the wall's internal network, one `setup` step each; the container runs until
  the run closes. `SetupSpec.ForagerFiles` and `SetupSpec.Written` are checked against
  the working folder as a join's, and with `SetupSpec.Limits` the setup container gets
  the limit flags the agent's container gets. Before any step, `Setup` refuses a
  `SetupSpec.Env` value for one of the run's placeholders with `placeholder_conflict`,
  a `QORY_` name other than `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` or a reserved
  name with `variable_reserved`, and a name of `denied-variables.json`, such as
  `LD_PRELOAD`.
- `session.Result.SessionDir` and `session.SessionsDir`: the session's directory in
  the run directory. `(*sink.File).StartSession` and `EndSession` write the bytes of the
  log events in between to a session's `output.log` as well.
- `(*session.Run).StartStep(kind, name)` starts a step of the run's host work, `fetch`,
  `compose`, `build`, `push`, `machine` or `copy`, and returns a `*session.Step`: `Log`
  writes its lines as `dev.qory.run.log` with `stream: stderr`, its `step` and no
  `session`, after the run's masker, to the record and `output.log`, and
  `Exit(state, exitCode)` writes its `dev.qory.run.step_exited` with the `duration_ms`
  Forager measures. `Close` ends a step still open `cancelled` with `-1`. Each call
  returns an error that starts with the fix, and writes nothing, while a `Join` runs,
  after `Close`, while another host step is open, for a state outside the three and
  after the step exited; `Join` returns one while a host step is open. The exception is
  a session with no runtime (`SessionSpec.Runtime` nil) during a `copy` step: it joins,
  its steps start and end inside the `copy` step, and the caller exits the `copy` step
  after `Join` returns. A session with a runtime gets "exit step 1 before the join:
  only a session with no runtime joins during a copy step". `HostProxy` and
  `EngineProxy` return an error that starts with the fix during a `copy` step, because
  that join closes them.
- `(*session.Run).Built(session.Built)` writes the run's `dev.qory.run.built`, with
  `Image`, `Size`, `Commit` and `EnvironmentRef` as its members, once per run. It
  returns an error that starts with the fix, and writes nothing, for a member that is
  not of its form, an `Image` that contains `qak_` or `qrk_`, while another call of the
  run runs, while a host step is open, after `Close` and on a second call.
- `(*session.Run).HostProxy` starts a forwarder on loopback with a password for
  programs on the host, such as a fetch or a compose before a session joins, for every
  run, walled or not. `session.HostProxy` has `ProxyURL`,
  `http://qory:<password>@127.0.0.1:<port>`, `Env`, the proxy variables set to it and
  the variables of `CAEnv` set to `CABundle`, and `CABundle`, the path of
  `ca-bundle.pem` in the run directory, empty for a run with no certificate authority.
  Requests through it reach the run's proxy, under the run's policy and credentials,
  with the run's proxy secret on one machine and the run key behind a separate gateway.
  It ends at `HostProxy.Close`, before each join request and at `Close`; from then on
  its port takes no connection. The password is in no event, run file or report line,
  and `qory-proxy-password` replaces it in the runtime's output and records.
- `session.Open` opens a run at the gateway: the run request, without the session's
  passes, `dev.qory.run.started` with `opened_by` `run` and no runtime members,
  `dev.qory.run.policy_applied` with empty `variables`, and heartbeats until
  `dev.qory.run.exited`. `(*session.Run).System` and `Repositories` are the server's
  `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` from the run answer.
- `(*session.Run).Join` runs one session: the join request with the session's passes
  and `SessionSpec.ModelProviderCredentialName`, the session's number from the answer,
  `dev.qory.session.started` with the runtime members, `terminal` and `harness`, the
  session's `dev.qory.run.policy_applied`, and `dev.qory.session.exited`. It returns once
  the gateway accepted the batch with `dev.qory.session.exited`, so the next join's
  request follows it. A join the gateway refuses, or that the session refuses after its
  request, writes `dev.qory.session.exited` `failed`, `-1`, `duration_ms` 0 and the code.
- `SessionSpec.Harness`, the harness's sources, each a `source` and a full `commit`;
  `dev.qory.session.started` has them as `harness`, a source that contains `qak_` or
  `qrk_` as the value's phrase. A commit that is not 40 or 64 lower-case hexadecimal
  characters returns "set the commit of the harness source N to a full commit id, 40 or
  64 hexadecimal characters in lower case".
- `(*session.Run).Close` writes `dev.qory.run.exited` once with the `session.Outcome`
  you pass. A run no join started, closed `failed` with no reason, is `failed` with
  `no_session` and `-1`.
- One masker per run: output and records of every session have
  `qory-proxy-password` in place of each forwarder password of the run.
- `(*sink.Server).Flush`, which posts the events written so far and returns once the
  gateway accepted them, the deliveries stopped or the context ended.
- `runtimes.Attach.ModelVariables`, which the session sets in a run with a default model
  provider credential: the variables of the runtime's `model.keys` and its model
  endpoint variable, from its descriptor. The `claude-settings` installer drops each of
  these names, matched exactly, from the `env` object of the `--settings` file when it
  copies the file into the run's `settings.json`, walled or not: Claude Code applies
  that object over its environment, so a value there could replace the default model
  provider credential's variable or endpoint. Without a default model provider
  credential `ModelVariables` is empty; the installer still drops the endpoint variable
  when the runtime's `denies` lists it, as Claude Code's does (`DeniedVariables`).
- A run without a wall gets its credentials' placeholders, set after the environment it
  inherits, so a placeholder wins over an inherited value, which is then no
  `placeholder_conflict`. The variables the machine's credentials are read from, the run
  answer's `reserved`, are left out of what it inherits. When the gateway gives it an
  authority, the session writes `ca-bundle.pem` into the run directory, the machine's
  authorities and then the run's certificate, and points the names of
  `session.Spec.CAEnv`, or `wall.DefaultCAEnv` when it is nil, at it.
  `wall.BundleFiles` lists the files the machine's authorities are read from.
- Claude Code's `approve-key.sh` runs behind a wall alone: without a wall, an
  interactive Claude Code shows its approval prompt for the placeholder of
  `ANTHROPIC_API_KEY`, once, and the approval stays in your configuration.
- `session.Exec`, the helper's `exec`: `--unset NAME …`, then `--` and the program and
  its arguments. It unsets the names and executes the program, found in `PATH`; a name
  outside a variable's grammar exits 2, a program it does not find, or finds only
  through `.` or an empty entry of `PATH`, 127 and one it cannot execute 126. A walled
  run's launch starts through it when the run has names to unset, in front of the
  preparation and the runtime's approval script, and `dev.qory.run.started` reports the
  launch without it.
- `session.Spec.ImagesAllow`, the machine's `images.allow`: the prefixes of the
  references a policy may name its image by. A run in an image by reference starts
  under the default's runtime, with no nested Docker, its workspace at `/workspace`
  and the paths the session puts inside written there.
- `session.Spec.Preparation`, a run's preparation: the program and then its arguments,
  which the session runs inside the wall before the runtime, after the runtime's
  preparation, with the runtime's environment and through the run's proxy, from
  `preparation.sh` in the run directory. The runtime starts once it exits 0; one that
  exits otherwise is the run's exit status. A spec with a preparation and no `Wall` is
  refused.
- `session.Spec.Written`, the places of this machine the caller records as writable by a
  walled run: the workspaces and the writable mounts of the walled runs it starts.
- `runtimes.Attach.Readable`, which a runtime asks of a file of this machine, by its
  absolute path, before `Prepare` reads it, and which the session sets: it returns where
  the path resolves through every link, the file `Prepare` may read, and refuses a file
  a walled run could have written and a path with a `..` name.
- `runtimes.Attach.ReadableDir`, which a runtime asks of a directory of this machine
  before `Prepare` passes it to the program, and which the session sets: it refuses
  what `Readable` refuses, and a directory that is or contains, as given or resolved,
  by whole names and regardless of case, a place a walled run could have written.
  `Readable` and `ReadableDir` refuse a path for such a place with a
  `*runtimes.WrittenError`, whose `How` is `lies in`, `is reached through` or
  `contains`, and whose `Place` is the place; its text is as before.
- `session.RunsBinding(ctx, d, p)`, the walled runs still going on this machine whose
  writable binds overlap p, an absolute path, by the registry's rule, each a
  `session.WalledRun` of its run id and the absolute path of its entry. A bind overlaps
  p when it is p, holds p or lies inside p, or when a name on the way to either is
  looked up in the other, compared as written and as resolved through links, a `..` in
  p after a link resolved from the link's target. An entry is asked after only when one
  of its writable binds overlaps p, or one cannot be resolved now: the entry of such a
  run that is over is removed, and an engine that cannot be asked is
  `engine_unreachable`, naming the run and its entry, as is an entry whose lock is free
  that cannot be read, with `EntryUnreadable` set on the refusal, in a sentence that
  counts the run as still going, and a relative p is an error. The engine of an entry
  is asked through d, the caller's `*wall.Docker`, by
  `(*wall.Docker).RunContainersExist`, with the recorded command and selection;
  `wall.RunContainersExist` is that method of a Docker with no field set, which a nil d
  asks through. A run's check against the registry asks through its wall when it is a
  `*wall.Docker`.
- `(*session.Run).AgentEnv(spec)`, the environment a session of `spec` gets from the
  server's variables, `Variables.Run`, `Variables.Machine`, `LaunchDefaults` and
  `Env`, `NAME=value`, sorted by name, so a caller can give the setup container the
  agent's environment: pass it as `SetupSpec.Env`. It resolves the variables as `Join`
  does, with the deny lists and the placeholders, without the runtime's preparation,
  and writes nothing and sends no request. It leaves out the names Forager, the proxy,
  the wall and `LaunchFixed` set, the placeholders, and a name of
  `denied-variables.json` that `Env` has, such as `PATH`. A spec that `Join` refuses
  before its join request or as it resolves the variables, such as one with
  `variable_reserved` or `placeholder_conflict`, gets the same refusal. The result has
  `QORY_RUN_SYSTEM` and `QORY_RUN_REPOSITORIES` when the server sets them, and `Setup`
  accepts both.
- `(*session.Run).Image`, the image of the run answer with its `Docker`, so a caller can
  close a read-only run in an image with nested Docker before its first join. It is the
  zero `session.Image` in a run with no wall or when the run answer has no image.
- `session.Closed.WallKept`, true when removing a container of the run's wall failed at
  some point of the run: the agent's container at a session's end, the setup container
  in `RemoveSetup`, or a container at the close. Any error of the wall's `Unwrap` or
  `RemoveSetup` sets it, and so does any error of the close that is not marked
  `wall.ErrNoContainerKept`. A process may have kept writing the run's binds after its
  session ended, so do not trust what is in them. It stays true when a later removal
  succeeded. A close whose every failure matches `wall.ErrNoContainerKept`, as the
  Docker wall's failures on a network or the wall's private directory do, leaves it
  false.
  The run still reports the failure and keeps its entry among the walled runs still
  going, and `(*wall.Docker).Reap` removes the network.
- `(*session.Run).ContainerKept`, true once removing the agent's container of a session
  or the setup container in `RemoveSetup` failed, and, with a wall whose enclosure has
  no `Unwrap`, from the end of the first session until `Close`. During a session it
  does not count the container of the session that runs. Run host work on the run's
  binds, such as a push, before `Close` only after `Join` returned and `RemoveSetup`
  returned nil, and only while `ContainerKept` is false; otherwise wait for `Close` and
  read `session.Closed.WallKept`. After `Close` it equals `session.Closed.WallKept`.
  `RemoveSetup`'s error for an agent's container that could not be removed matches
  `wall.ErrContainerKept`, with its text as it was.

#### Fixed

- `RunAfter` and `RunStep` return once the gateway has the step's events, or after 15
  seconds with a line to `Report`, as `Join` does. Before, a caller that read the step's
  lines from the gateway's `events.jsonl` right after the return could miss them.
- A stop of an after step that comes before the engine made its container ends the step.
  The session removes the container again every 200 ms until the command ends. Before,
  the one removal found no container, and the command ran to its end or its time limit.
- A request of `Run.RunAPI`'s client waits for up to 120 seconds while a separate gateway
  cannot be reached, with nothing sent before the connection opens. The end of the
  request's context, or of the run, ends the wait. Before, the client dialled once, for up
  to 10 seconds, so a gateway restart between two sessions failed the request.
- A run starts when a separate gateway is away for a short time as the session fetches
  its discovery: after no answer, or a `503` with no code, the session sends the request
  again for up to 120 seconds. Before, it sent it once.
- The check of a run's image at its registry is made again for up to 120 seconds after a
  request with no answer, a `429` or a `5xx`. Before, it was made once, within 30
  seconds. The request for the token of the engine's pull is repeated in the same way.
  A registry host name that does not resolve now fails the step after 120 seconds. When
  the gateway closes the run, the tries end, and the step ends `cancelled`.
- A session secret saved with a line break at its end is masked, and found by
  `mask.Masker.HasSecret`, also in a text that has it without that line break, when 8
  characters or more are left. Before, only the value with the line break was.
- One runtime event no longer ends the run `batch_refused`. The session cuts every
  string of a runtime event's data at 64 KiB, as it already cut `text` and `content`: a
  denial's `message` or a string in a tool's `response`, for example. `result` of
  `dev.qory.runtime.result` stays whole, since Qory Apiary reads an Explore run's JSON
  document of up to 128 KiB from it. The session drops an event that fails its type's
  schema, such as a `dev.qory.runtime.tool_denied` with no `tool`: the event is in
  neither the run's record nor the gateway's batch. For an event read from standard
  output, `dev.qory.run.log` still has the line. Before, a string over the gateway's
  2 MiB batch limit, or a tool call with no name, ended the run.
- A run with no wall reads its transcript when `HOME`, or the directory of
  `resume.prefix`, such as `~/.claude/projects` or `~/.codex/sessions`, is a symbolic
  link. Before, it sent no transcript and the continuation had no resume. A symbolic
  link among the names below `resume.prefix` still sends nothing.
- A resume whose session id starts with `-` fails, with a wall and without one, and the
  runtime starts without a resume: `its session id <id> starts with -, so the runtime
  would read it as an option`. Before, a run with no wall put that id in the runtime's
  arguments.
- An unwalled restore checks the run configuration's `resume.path` against the
  descriptor's `resume.path`, as a walled restore does.
- `dev.qory.session.started` and the image step's `dev.qory.run.step_started` have the
  image's reference without its user information, as `request.json` has it:
  `user:pw@registry.example/agent@sha256:…` is recorded as
  `registry.example/agent@sha256:…`. The manifest check reads that reference too, so its
  errors and its `image_missing`, `image_access_denied`, `image_rate_limited` and
  `image_registry_unreachable` refusals have no user information, and it sends its
  request to the registry in the reference. Before, the record had the reference whole, with the
  registry's credentials in it, and the check read the user information as a Docker Hub
  repository and sent it in the path of a request to `registry-1.docker.io`. The wall
  still pulls the reference whole.
- `approve-key.sh` writes to the file Claude Code 2.1.316 reads. With an empty `.config.json`
  beside a `.claude.json`, it writes the approval to `.claude.json`, and with an empty
  `.config.json` that has no write bit, it writes to `.claude.json` too. Before, the script
  wrote to the empty file, and Claude Code 2.1.316 then read that file in place of
  `.claude.json`, without its onboarding and trust.
- A join that fails after `dev.qory.session.started` with no refusal code, such as an
  image pull or a wall's start that fails, writes the error's text as a
  `dev.qory.run.log` of the session, with `stream: stderr` and its `session`, before
  its `dev.qory.session.exited`, which has no reason. Before, the record had no text of
  the error.
- In a run with no wall, `output.log`, every `dev.qory.run.log` chunk and every event
  mapped from an output or hook record contain `qory-proxy-password` in place of
  the forwarder's password, and the base64 of `qory:qory-proxy-password` in place of
  the base64 of `qory:<password>`. Before, a runtime that printed its environment or
  its proxy URL left the password in `output.log`, `session.jsonl`, the gateway's
  `events.jsonl` and the server's record.
- Without a wall, a launch that passed `--settings` more than once started, and Claude
  Code read its last settings file, which the `claude-settings` installer had not
  copied: the run had no Forager hooks, and that file's `env` was not filtered. A launch
  that ended in a bare `--settings` got `--settings <path>` appended, so Claude Code
  read `./--settings`. An unwalled launch that passes `--settings` more than once now
  does not start either, with "runtime claude: Pass one --settings file. This launch
  passes --settings more than once, and Claude Code reads only the last one, so the run
  does not start." In an unwalled launch whose last argument is a bare `--settings`,
  that flag is now given the path of the run's `settings.json`, as behind a wall.
- The `claude-settings` installer copied the `env` object of the `--settings` file
  with the names the session leaves out of the runtime's process environment: the
  runtime's `denies`, such as `CLAUDE_CONFIG_DIR`, and, behind a wall, its model
  `overrides`, such as `ANTHROPIC_MODEL`. Claude Code applies that object over its
  environment, so a value there reached it. The session now passes these names from
  the descriptor as `runtimes.Attach.DeniedVariables`, and the installer drops each of
  them from the copy, matched regardless of case, walled or not and with or without a
  default model provider credential.
- The `claude-settings` installer copied the top-level `apiKeyHelper`,
  `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh` and `modelOverrides` of
  the `--settings` file into the run's `settings.json`, so in a run with a default model
  provider credential Claude Code could send another key or cloud credential than the
  default model provider credential: it ranks `apiKeyHelper` above
  `CLAUDE_CODE_OAUTH_TOKEN`. In a run with a default model provider credential the copy
  now leaves out these five members, walled or not. Without a default model provider
  credential it keeps them.
- The session wrote `preparation.sh`, and Claude Code's runtime `settings.json`,
  `approve-key.sh` and the copies of a walled launch's `--mcp-config`, `--agents` and
  system-prompt files, in place in the run directory, so a link at one of those paths
  made the write reach the file the link points at. Each is now written to a new file
  beside it, with O_EXCL and its mode from creation, synced, renamed over the path, and
  the directory synced: a link there is replaced, not followed, and a failed write
  leaves no new file. `ca-bundle.pem` already went through a new file and a rename; the
  sync, and its mode set from creation, are new for it. Each file's mode is 0644 less
  the umask, as before; `ca-bundle.pem` was 0644 under any umask and now loses the
  umask's bits too. A copy now has its file's permission bits within 0644, less the
  umask, so a file only its owner reads gives a copy only its owner reads; before, a
  copy was 0644 less the umask. These errors of the writes change:
  - A directory at such a path fails the write with `rename <dir>/.<name>-<n>
    <dir>/<name>: file exists` (EEXIST) where it failed with `open <dir>/<name>: is a
    directory` (EISDIR).
  - A missing run directory fails it with `open <dir>/.<name>-<n>: no such file or
    directory`, which names the new file, where it named `<dir>/<name>`. For
    `ca-bundle.pem` the error starts `open` where it started `createtemp`.
  - The sync of the run directory after the rename can fail the write, with the file
    already in place. Its ENOTSUP and EINVAL are ignored.

- The run directory's lock and the lock of the registry of walled runs were opened
  through a symbolic link at their path, and the open made the file the link points at
  when it did not exist. Both are now opened with O_NOFOLLOW, and a link there fails
  with the fix first: "Remove the symbolic link at /runs/<id>/lock. The session does
  not open the run directory's lock through a link."

- More of the session's messages and `run.started`'s members printed or sent a value as
  written, and now print or send a phrase in place of one that contains `qak_` or `qrk_`
  in any case. In `run.started`, `runtime`, `host`, `wall` and `container_runtime` are
  the name's phrase; `dir`, `command`, each argument, `runtime_version` and each word
  of `preparation` the value's; a label's key the name's; and `about` as
  `server.ShownAbout` gives it. The paths in a mount's refusal,
  `mount_contains_forager_files`, `mount_mode_conflict`, `mount_through_link` and the
  checks of other walled runs, print the name's phrase in the names and the value's
  phrase in the detail. The value's phrase is printed for the paths and errors of the
  registry of walled runs, the written places, the variables' settings,
  the images, `exec`, the descriptors, the socket, the runtimes, the catalog and the
  Claude settings, and the reports of removing the wall, the socket and closing the
  sinks. A `variable_reserved` refusal's detail and names print the name's phrase, its
  names sorted.

- `run.policy_applied`'s `harness_hosts` sent a host as written, and now sends the
  value's phrase in place of one that contains `qak_` or `qrk_` in any case. These
  errors print the value's phrase in place of one that quotes a path with a prefix,
  and still wrap the error: the resend's, the run directory's files and lock, the
  preparation script, the socket, the walk of the registry of walled runs, a wall's
  binds and its wrap, `sink.File` and `sink.Delivered`, a hook's forward to the socket,
  and `claude.Settings`' writes of the settings file and the approval script.
  `run.started` sends `args` as
  `[]` for a run with no arguments, where it sent `null`, which its schema refuses.
  `run.started` sends `about` whenever the caller passed one that is not empty, as
  `{}` when `server.ShownAbout` leaves out every member.

- The `claude-settings` installer read the settings file the launch passes with
  `--settings` through links, wherever it lay, and copied it into the run directory,
  where the enclosure reads it: a walled run could put a link to any JSON file of this
  machine in its workspace, in place of the settings a later run is passed, and hand
  that file to the agent. The session now refuses a settings file whose path, as given
  or through links, is or lies inside, or is reached through, a place of
  `Spec.Written` or, behind a wall, a writable bind of the run's, the workspace among
  them; one whose path has a `..` name; one whose last part is a link; and one that is
  not a regular file or is larger than 1 MiB. The path is made absolute once and that
  path is checked and opened. The open does not follow a link as the path's last part,
  and the file opened must be the one the path resolved to when it was checked. The run
  then stops before the runtime starts, with "runtime claude: ", the fix, and the
  reason, such as "Pass the path of the file that <path> links to. This launch passes
  --settings <path>, and that file is a link, so the run does not start." Settings
  passed as a document are not checked, as before. The places also hold the writable
  binds of the other walled runs in the registry, with or without a wall for this run,
  and are worked out only when a settings file is to be read.
- The `claude-settings` installer copied and checked only the first `--settings` of a
  launch, and Claude Code reads only the last: a walled launch that passed two started
  without Forager's hooks and with a file the session had not checked. A walled launch
  that passes `--settings` more than once, in either form and anywhere in its
  arguments, now does not start, with "runtime claude: Pass one --settings file. This
  launch passes --settings more than once, and Claude Code reads only the last one, so
  the run does not start." In a walled launch whose last argument is a bare
  `--settings`, the session gives that flag the path of the run's settings, so the
  launch passes one `--settings`. `runtimes.Attach.Walled` is set for a walled run.
- The `claude-settings` installer passed a walled launch's `--mcp-config`, `--agents`,
  `--plugin-dir`, `--plugin-dir-no-mcp` and `--add-dir` to Claude Code unchecked, so
  Claude Code could load servers, agents, plugins or settings that an agent of a walled
  run had written, and start the programs they name. In a walled launch, a path value
  of these flags that starts with `~`, is relative or has a `..` part now does not
  start, with "runtime claude: Replace ~/ref with an absolute path. This launch passes
  --add-dir ~/ref, and inside the wall ~ is the home of the wall's user, which Forager
  cannot check, so the run does not start." and the texts for the other two. An `--mcp-config` or
  `--agents` file is checked as the `--settings` file is and passed as a copy in the run
  directory, `mcp-config-<n>.json` or `agents-<n>.json`; a value Claude Code takes as
  JSON passes unchanged. A text shows a value of `--mcp-config`, `--agents` or
  `--settings` that contains `{` or `[`, or starts with white space or a format
  character such as U+FEFF, as `(an --mcp-config value)`, `(an --agents value)` or `(a
  --settings value)`, and the reason after "failed:" as `it is no file`, `it cannot be
  read` or `it is no JSON object`, because such a value may be JSON with a token in it;
  for `--settings` in an unwalled launch too. A `--plugin-dir` or `--plugin-dir-no-mcp` directory that lies
  in, is reached through or contains a place a walled run can write, that holds a link
  leading into one or a file with more than one name, or that has more than 10,000
  entries, does not start; a `.zip` is checked as a file. An `--add-dir` directory is
  checked the same way, with only `<dir>/.claude` and `<dir>/CLAUDE.md` read. Each text
  starts with the fix, and the wall docs, § "No file read from a place an agent can
  write", have each text. An unwalled launch starts as before.
- Claude Code loads plugin directories from `CLAUDE_CODE_PLUGIN_DIRS` and adds
  directories from `CLAUDE_RELAUNCH_SESSION_ADD_DIRS`, so a value set for a run went
  past the checks of `--plugin-dir` and `--add-dir`. The Claude descriptor's `denies`
  now lists both, and `contracts/forager/v1/runtimes.json` with it: a value of the
  server's, the run's or the machine's no longer reaches the run, and a walled run has
  them unset.
- `CLAUDE_CODE_PLUGIN_SEED_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR` and
  `CLAUDE_CODE_MANAGED_SETTINGS_PATH` lead Claude Code's plugin and settings loaders to
  a directory or a file no check covers; the Claude descriptor now denies them too.
- A walled run bound a mount or a workspace through a link that an agent of an earlier
  walled run, already ended, had left in a place it could write: the engine followed
  the link, so the run could bind any directory of this machine, writable. A place whose
  path goes through a link inside a place of `Spec.Written` and does not resolve into
  it is now no run, `mount_through_link`, with the place, the link and the written place
  as its names, as for a link inside a writable place of the run's.
- `catalog.Lookup` read a descriptor in `dir` through a link, of any size. It now reads
  one only when its last part is no link, it is a regular file and it holds at most
  1 MiB, and refuses one otherwise with "Make the runtime descriptor <path> a readable regular file of at most 1 MiB, or remove it. It could not be read: " and the reason.
- A `--settings` file whose content is `null` stopped the session with a panic. It now
  does not start, with "runtime claude: Make the file /a/settings.json a JSON object.
  The check of --settings /a/settings.json failed: it is null", as other settings that
  are no JSON object.
- A walled launch's `--add-dir` passed with a regular file, though Claude Code adds
  only a directory. It now does not start, with "runtime claude: Pass an --add-dir path
  to a directory. This launch passes --add-dir /home/notes.md, and that file is not a
  directory, so the run does not start." A FIFO or other file that is not a regular
  one, and a link to such a file or to a regular file, now get the same text. Before,
  they were refused with "that file is not a regular file" or "that file is a link".

- `(*session.Run).HostProxy` returns the join's error when a session's wall could not
  be removed and may still run: `Open a new run. The wall of session <n> could not be
  removed and may still run, so this run takes no more sessions.` Before, it started a
  forwarder, so a push could run beside the agent's container.
- A step's name and lines keep the server's values of `QORY_RUN_SYSTEM` and
  `QORY_RUN_REPOSITORIES`: the run's masker leaves both out by name, at the open and at
  a reload, because neither is a secret. Before, `github.com` read `***` in the name of
  a fetch or a push step. Another server variable with the same value still masks it.

#### Changed

- Behind a wall, for a session with `RuntimeInstall`, the enclosure binds the runtime's
  installed folder read-only at `/qory/runtime/<runtime>`, such as
  `/qory/runtime/claude`, and the session writes `RuntimeInstall.Dir` as that path in
  the command, in each argument and in each variable value it prepares. In a walled run
  the folder is one of Forager's files, so a mount or a workspace that is, contains or
  lies inside it is `mount_contains_forager_files`, and the registry of walled runs
  lists it among the wall's binds. With or without a wall, a folder that is, contains or
  lies in a place a walled run can write fails the session before the runtime starts.
- A session without a wall and with `RuntimeInstall` lists its runtime's installed
  folder in the registry of walled runs, read-only, from before the runtime starts until
  the session ends. A walled run that starts meanwhile and binds the folder, or a folder
  that contains it, writable is `mount_shared_with_run`. Such an entry is removed as
  soon as its session is gone, since no container outlives it.
- On Linux `session.Exec` exits 125, before it starts the program, with a line that
  starts with the fix, when `/qory` or `/qory/runtime` is a symbolic link, or when it
  cannot read `/proc/self/mountinfo`. It exits 125 too when a mount lies at `/qory`, at
  `/qory/runtime`, or at or below `/qory/runtime/<runtime>` beside the bind of the
  runtime's installed folder and a shiftfs mount on that bind, which Sysbox in shiftfs
  mode adds. And it exits 125 when the program lies below `/qory/runtime/<runtime>`
  and no mount lies there. An image's symbolic link on a mount's target can lead the
  mount there, and one at `/qory` leads the folder's bind away.
- In a run with a run key, `dev.qory.session.started` shows the runtime's installed
  folder as `/qory/runtime/<runtime>` without a wall too, so its `command` is
  `/qory/runtime/claude/bin/claude`, not the path on the machine.
- Behind a separate gateway, every forwarder of the session holds a connection it took
  while the gateway cannot be reached: it keeps the agent's connection open, writes
  nothing to it, and dials the gateway again for up to 120 seconds, waiting 250 ms after
  the first failed dial and twice as long after each one after it, up to 2 seconds. A
  gateway that restarts within the 120 seconds serves the connection; after them the
  forwarder closes it. If the agent closed its connection during the hold, the
  forwarder sends nothing of it, so a plain request or a `POST` to the run API on a
  closed connection never runs. Before, the forwarder dialed once, for up to 10 seconds,
  and closed the connection when that dial failed. On one machine nothing changes.
- Behind a separate gateway, `Join` sends the join request again, unchanged, after a
  try that gets no answer or a `503` with no code, for up to 120 seconds, with waits of
  1, 2, 4 and 8 seconds, then 8 seconds each, and flushes the run's events before each
  try after the first. Each flush posts a batch the gateway did not accept again at
  once, so the events and the join reach a gateway back within the 120 seconds within
  one wait. `Close` waits up to 180 seconds for the gateway to accept the run's last
  events, and returns as soon as it accepts them or the batch gets a `410`. Both cover
  a separate gateway that restarts in up to 120 seconds. Before, a join was tried once
  and the close waited 15 seconds. When the flush at the end of the previous join ended
  before the gateway accepted that session's events, `Join` sends its request only
  once the gateway accepted them, within the same 120 seconds, and fails with no
  request sent after them. On one machine a join is tried once, as before.
- A `Flush` of a sink tries a batch the server or the gateway did not accept again at
  once, without the rest of the wait between two tries. Before, the batch waited up to
  60 seconds for its next try.
- On one machine, the walled run's forwarder closes a connection that does not open
  with the relay's preamble and the run's proxy secret within 10 seconds, as it does
  behind a separate gateway, and writes the same preamble on toward the proxy. Before,
  it passed every connection on as it arrived.
- Every walled launch starts through the helper's exec, `SessionSpec.Exec`. Before, a
  launch with no names to unset started without it. The arguments of the exec mode and
  of `wall.Nest` stay as they were, so a caller changes nothing. Without a wall nothing
  changes.
- The helper's exec stays the runtime's parent and waits for it, in place of executing
  it. It closes every file descriptor above 2 but the Go runtime's poller, is not
  dumpable while it waits, so no process of the agent's reads its `/proc` files or
  traces it, and runs as the runtime does: with nested Docker, `wall.Nest` executes it after it becomes the
  agent's user. It starts the runtime in a separate process group, which is the
  terminal's foreground group on a terminal, so the terminal sends a Ctrl-C or a resize
  to the runtime alone, as before, and the helper's exec passes neither on again. It
  passes HUP, INT, QUIT, ABRT, USR1, USR2, ALRM, TERM, CONT, TSTP,
  TTIN, TTOU and WINCH on to the runtime, and exits with the runtime's exit status.
  When a signal ended the runtime, it ends by the same signal after it sends the
  measure, so docker-init exits 128 and the signal's number, and a session sees the
  same exit as before.
- A variable the runtime's preparation sets is in the launch's environment once: the
  harness's computed value of the name is left out. Before, both were in it, and the
  preparation's, the later one, applied.
- `runtimetest.Conforms` lets a runtime's Prepare add variables to a launch without a
  forwarder; the command and arguments stay as given.
- Each session that starts has a directory in the run directory, `sessions/<n>/`, with
  `<n>` its number: its `output.log`, the bytes of its `dev.qory.run.log` chunks, its
  `preparation.sh` and the files its runtime writes, such as Claude Code's
  `settings.json`. The run's `output.log` keeps every chunk of the run in sequence
  order. Behind a wall the enclosure binds only that session's directory, read-only,
  where it bound the run directory: the agent reads no record and no file of another
  session. A join that writes no `dev.qory.session.started` leaves no directory there.
  Before, every session of a run wrote these files at one path in the run directory.
- `session.Resend` sends no `dev.qory.session.exited` the session wrote in its record
  alone after the gateway ended the run.

- A walled Claude Code launch checks and copies the files of `--system-prompt-file`,
  `--append-system-prompt-file` and `--append-subagent-system-prompt-file`, as it does
  `--settings`, and does not start with `--project-config-root`.
- A walled run needs `session.Spec.Exec`, the command that makes the caller's binary
  run `session.Exec` inside the enclosure, `{wall.HelperPath, "exec"}` for a binary that
  runs it in its `exec` mode; a `Wall` without one is refused before the run starts.
- Behind a wall, the runtime's declared and reserved variables that nothing sets are
  unset inside, where they went in empty, which a program may read as set; and so is
  every name the runtime denies or the node's `Variables.Deny` removes, by its exact
  name, that nothing sets, so an image's `ENV` cannot set one, with one exception: with
  nested Docker, `DOCKER_CONFIG` is never unset, and a non-empty value, the image's
  included, takes the place of the wall's docker configuration, as the contract's
  §The wall says. A name Forager, the wall or the preparation sets is never unset.
- A bind in the registry of walled runs whose `writable` field is missing or null is
  taken as writable, by a run's check against other runs, by the places a walled run
  could have written and by `session.RunsBinding`.
- The `engine_unreachable` sentence of a walled run now reads "The check for a
  container of the walled run <id> failed, so this run does not start: <the error>",
  and, for `session.RunsBinding`, "… so the run counts as still going: …".

#### Removed

- `Version` of `runtimes.Runtime`: a runtime expects no version.
  `dev.qory.session.started` reports `SessionSpec.RuntimeInstall.Version` as
  `runtime_version` instead.

#### Security

- Behind a wall, the forwarder of a run with a run API passes a request to the run API
  only when it carries the proxy password of the session that runs, from that session's
  agent container's address. It answers any other `403` with the body
  `{"error":"run_api_no_session","message":"Send run API requests from the agent's
  container of the session that runs, ..."}` (`link.RunAPINoSession`), sends nothing
  of it on, and writes a `dev.qory.run.egress` with `channel: run_api`, `rule:
  wall:run-api`, `decision: denied`, `outcome: refused` and `status: 403`, at most one a
  second. Before, such a request went on with session `0`, which Qory Apiary reads as
  the newest session, so the build session, the setup container, After's container or a
  container the agent started with nested Docker could post artifacts or a verdict for
  the run. A failed call for the agent container's addresses now refuses the request
  too; its report line reads "The request to run-api.qory.invalid got 403
  run_api_no_session: no session it could come from." `Run.RunAPI`'s client and a host
  proxy do not change.
- The run socket, `QORY_RUN_SOCKET`, refuses a record of the `output` source: the
  session skips it, writes no event for it and reports "socket: refused a record of the
  output source: output records come only from the runtime's standard output". So a
  process in the agent's container cannot send output records through the socket.
  Before, it could, and so add runtime events the runtime never printed, such as
  `dev.qory.runtime.text` and `dev.qory.runtime.tool_result`. The sources `hooks`,
  `setup` and `measure` are accepted as before. A known limit stays: a tool command runs
  as the same user as the runtime, so it can write a line to the runtime's standard
  output through `/proc/<pid>/fd/1`, and the session reads that line as output. Only the
  helper process is out of its reach, because the helper makes itself not dumpable.
- The session reports at most 10 lines per connection to the run socket that it does
  not record: lines that are not records, records of the `output` source, and records
  of the `setup` source that are not in order, come after the setup ended, or are not
  setup records. It reports no further such line of that connection, and at its end
  reports one line with the count, such as "socket: skipped 2481 more lines on one
  connection that were not recorded". Before, every such line was one report, so a
  process in the agent's container could send millions of reports with one connection.
  Records after the 10th such line are still handled, and the count starts again for
  each connection. The reports of out-of-order setup records and of setup records after
  the setup ended now start with "socket: ".

### e2e and CI

#### Added

- `TestDockerNestedConforms` has the case "a build join's docker pushes to a host the
  run's proxy answers with the run's authority". The build join's docker pulls a base
  and pushes the image it builds to a registry's front over HTTPS. The run's proxy
  answers that host with the run's authority, so the push succeeds only when the
  nested daemon trusts it. The run then switches to the pushed image by its digest,
  and a session in it reads the proxy that a RUN step of the build wrote: `HTTP_PROXY`
  and `HTTPS_PROXY` have no user name or password. An adapter's test with `Docker` passes the registry in the new
  `e2e.Options` field `Registry`, an `e2e.Registry`: `Push`, the front's host:port, the
  helper started with `e2e.RegistryFrontArgs` and `e2e.RecorderEnv()`, which listens
  on `e2e.RegistryFrontPort`; `Pull`, the registry's loopback host:port over HTTP; and
  `Base`, an image with a shell in it. Without `Registry` or `Recorders` the case
  skips, and fails under `QORY_WALL_REQUIRE`.
- With nested Docker, the case "the route to host.qory.invalid is reached from inside
  the wall" also runs a `docker build` from the agent's session, whose RUN step
  writes `HTTP_PROXY` and `HTTPS_PROXY`: both must have no user name or password,
  while the session's own proxy has its password.
- `TestDockerConforms` has the case "the agent's user and group have names": in
  busybox, whose `/etc/passwd` has no line for the uid that runs the tests, the agent's
  user is `qory` and its group has a name, busybox's lines stay, the files stay
  read-only, and `HOME` is `/`.
- `TestDockerConforms` has the case "an enclosure closed and prepared again under its
  run id runs", as the session does when a run switches its image: the second
  enclosure makes its networks and relay again, runs the agent, and its close removes
  them.
- `TestDockerNodeUsesTheRunsProxy` runs Node 24 behind the wall in the image of
  `QORY_WALL_NODE_IMAGE`, and fails under `QORY_WALL_REQUIRE` without it. In a setup
  container, a step container and a session, Node's built-in `fetch` gets `200` from
  an origin container that the policy allows, and the proxy's `403` to its tunnel for
  `denied.invalid`. In the session, `npm view` prints a package's version from the
  same origin, used as the registry. CI's Wall conformance jobs fetch nodejs.org's
  linux-x64 tarball of Node 24.22.3, check it against its SHA-256, build the image
  with it, and run the test.

- `TestDockerConforms` has the case "a read-only folder at /etc/codex stays as it is":
  in busybox, with a folder at mode `0777` holding `hooks.json` at mode `0666` on this
  machine, bound read-only at `/etc/codex` as qory binds it, the agent reads the file
  exactly, cannot write, append to, chmod, remove, rename or replace it, cannot add a
  file or a symbolic link in `/etc/codex`, and cannot rename or remove `/etc/codex`. The
  folder and the file are the same afterwards, inside and on this machine. The jobs Wall
  conformance and Wall conformance, containerd image store run it.
- Six tests run Codex 0.167.2 behind the wall, against a stub of the Responses API,
  with the image in `QORY_WALL_CODEX_IMAGE`; each skips without it, and fails under
  `QORY_WALL_REQUIRE`:
  - `TestDockerCodexThroughTheWall`, with an API key and with a subscription login's
    token: Codex prints the stub's text, each request has the key as a bearer and,
    with the token, the account header from its claim, the run reaches no host but
    the stub, and the launch's `dev.qory.runtime.result` is `success` with the stub's
    tokens;
  - `TestDockerCodexPausesOnAUsageLimit`: a `429` with the `x-codex-*` headers ends
    the session and the run `paused` with `model_key_limit`, and the launch's
    `dev.qory.runtime.result` is `error_during_execution` with `is_error` false and no
    `usage`;
  - `TestDockerCodexEndsOrSwitchesOnARejectedKey`: a `401` ends them `failed` with
    `model_key_unauthorized` with one key, and `paused` with `model_key_switch` with a
    second key;
  - `TestDockerCodexRefusesAnArgumentThatSetsASessionSetting`: with Codex from
    `catalog.Lookup`, `--config`, `-c`, `--profile` and `--remote` that set a setting
    the session passes fail the join, and Codex does not start;
  - `TestDockerCodexResumesAPausedRunUnderAnotherKey`: run 2 restores run 1's rollout,
    starts `codex exec` with `resume <thread id>` right before the prompt, and sends its
    first request with the second key;
  - `TestDockerCodexCountsItsChildAgentsInTheResult`: launch 1's thread starts one
    child agent, and its `dev.qory.runtime.result` has the usage of the thread's three
    requests and the child's one; launch 2 resumes the thread from launch 1's restored
    rollout, and its usage has its one request alone.
- CI's Wall conformance jobs fetch npm's linux-x64 package of `@openai/codex` 0.167.2,
  check it against its SHA-512, npm's `dist.integrity`, build an image with `codex` on
  its `PATH`, and set `QORY_WALL_CODEX_IMAGE` to it.
- The Docker suites check `SessionSpec.After`: a background job the runtime leaves is
  gone when After runs, After stops at `AfterTimeout`, a process of After's command that
  writes to After's socket changes none of the step's records, After's container gets
  nothing from the route to the caller, and the agent's planted proxy password gets
  `403` and `503` there, After's command cannot read or take the helper's descriptors,
  and After runs once the join's context ends. With nested Docker, a file the agent writes with the enclosure's root, through a
  privileged inner container, is not in After's container. The suites need the hook
  socket to cross into the enclosure: on an engine in a virtual machine they skip it.
- `TestDockerModelKeysAtTheirUseUpToPercentPauseTheRun` runs Claude Code 2.1.316
  behind the wall with two keys, each with `use_up_to_percent` 90. The stub serves
  each request with the five-hour window at 90 percent: the second request goes with
  the second key, the third gets the proxy's `429`, and the run ends `paused` with
  `model_key_limit`, with no `429` from the stub. Both Wall conformance jobs run it.
- `TestDockerQoryLinkPausesAndResumesUnderAnotherKey` starts Claude Code 2.1.316
  behind the wall through qory's `qory run agent-env`, with `CLAUDE_CONFIG_DIR` at
  `/tmp/qory-agent-home` and qory's link from that folder to `~/.claude/projects`.
  Run 1 ends `paused` with `model_key_limit` and sends its transcript; run 2 resumes
  it under a second model key and ends `succeeded`.
  `TestDockerQoryWithoutTheLinkSendsNoTranscript` starts run 1 without the link, and
  the session sends no transcript. Both tests need `QORY_BIN`, the path of a Linux
  build of qory, and skip without it.
- CI's Wall conformance job builds qory at the commit in `e2e/testdata/qory-commit`
  against the checkout of Forager, and runs both tests with that build. While the file
  has no commit, the job skips the build and the tests. A Forager change that breaks
  the build of the pinned qory commit fails the job until the pin moves to a qory
  commit that builds against it.
- The conformance suite checks that the helper's exec waits for the runtime as the
  agent's user, with the agent's groups, capabilities and `no_new_privs`, and no file
  descriptor above 2 but the Go runtime's poller; that `dev.qory.session.exited` has
  `peak_memory_bytes` and `cpu_time_ms` above 0 where the hook socket crosses and the
  enclosure has cgroup v2; and that on a terminal a resize reaches the runtime, a
  Ctrl-C reaches it once, and the exit status is the runtime's.
- The conformance suite checks that a run's preparation runs inside, before the runtime,
  through the proxy.
- The conformance suite checks a run in an image by reference: refused outside
  `images.allow` and for a root user, leaving no container or network, its relay from
  the machine's default, its workspace at `/workspace`, and a name its image's `ENV`
  sets that the runtime denies unset. The Docker adapter's test pushes the images to a
  registry it starts on the machine.
- The Docker test of a sealed credential runs a third time with a value that expires 5
  minutes 20 seconds after the start: the recorder gets the first value, then the
  renewed one.
- The conformance suite checks a join with `SessionSpec.WorkspaceReadOnly` after
  `Run.Setup`: the setup container writes `setup.txt`, the agent reads it, and its write
  of `agent.txt` fails with `Read-only file system`. With nested Docker, the same write
  from a container the agent starts fails too, and so does the write from a privileged
  one whose root first tries a bind-remount and `mount_setattr` to make the workspace
  writable; the failure text has each call's result. After the close the folder
  has `setup.txt` and no `agent.txt`.

#### Changed

- CI's nested Docker job installs Sysbox 0.7.2 in place of 0.7.1. It still turns off
  Docker's time namespaces (nestybox/sysbox#1011).
- `TestDockerClaudeCodeThroughTheWall` no longer sets
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` in the launch: the descriptor's `fixed`
  sets it. A third headless run has a workspace `.claude/settings.json` that sets the
  variable empty, and reaches no host but the recorder.
- The interactive runs of `TestDockerClaudeCodeThroughTheWall` wait for `for agents`
  in the footer under Claude Code's input, which 2.1.273 and 2.1.316 both show, in place
  of `for shortcuts`, which 2.1.316 does not show while auto mode is on.
- The conformance suite passes the launch's settings file from outside the workspace,
  since the session refuses a settings file in it.
- CI's Wall conformance job runs the e2e test
  `TestAnUnwalledRunsValueReachesTheOriginThroughTheProxy` with `QORY_WALL_REQUIRE`
  set, so that the test fails on a machine with none of the CA bundles. Before, it ran
  only in the e2e part job, where it skipped on such a machine and the job passed.
- CI's nested Docker job runs on Ubuntu 26.04 as on 24.04. On Ubuntu 25.04 and later,
  before it installs Sysbox, it adds three rules to
  `/etc/apparmor.d/local/fusermount3`, so that AppArmor allows
  sysbox-fs's FUSE mounts (nestybox/sysbox#947). After the install, it sets
  `"features": {"time-namespaces": false}` in `/etc/docker/daemon.json` and restarts
  the engine, as production's run machines do, because sysbox-runc fails under Docker
  29.5's time namespaces (nestybox/sysbox#1011). If a step fails, the job prints
  Sysbox's journal and the kernel's AppArmor denials.
- The tests of qory's transcript link, `TestDockerQoryLinkPausesAndResumesUnderAnotherKey`
  and `TestDockerQoryWithoutTheLinkSendsNoTranscript`, bind the qory build as the
  wall's helper and start Claude Code as qory does: the command is `/qory/qory` with
  `run agent-env`, and Claude Code at `/qory/runtime/claude/bin/claude` after `--`. The
  relay, the hook forwarder and the exec step run qory's verbs. Before, the command was
  the qory build in a mounted folder, which the session now refuses.
- CI builds the image for Claude Code from a Dockerfile on standard input with no build
  context. Before, it sent all of `$RUNNER_TEMP` to the engine.

## [0.7.0] - 2026-10-12

### Core and contract

#### Upgrading

- The module is `github.com/qoryai/forager`, no longer `github.com/qoryai/runner`, so
  `go get github.com/qoryai/forager` and every import path start with it.
- `link.Local.Files` is a list of `link.File`, each path with what it is, the phrase a
  refused mount names it by.
- `policy.Covers` covers an IP literal by an identical entry alone, as `policy.Match`
  matches it: `*.0.0.1` covers no `10.0.0.1`, under a machine's ceiling as in
  narrowing.
- `session.Policy`'s `Tools` and `Credentials`, and the policy package's, distinguish an
  empty list from none: an empty list is written as `[]`, and as a node's policy beside
  a server's it allows none of the server's tools or credentials.
- `dev.qory.run.started` requires `opened_by`, whose one value is `session`, and
  `dev.qory.run.exited` no longer requires `exit_code`. Forager writes `exit_code` on
  every `dev.qory.run.exited`; a receiver reads a record that lacks it as one written
  before.
- `dev.qory.run.exited`'s `state` is required on every `dev.qory.run.exited`, and has
  `cancelled` beside `succeeded` and `failed`: the run was stopped before it said how it
  went. A run stopped at its time limit, `timeout`, is `cancelled`, and so is
  `session.Result.State`; so is a session's run stopped from where it was started,
  `interrupted`, a Ctrl-C or a signal to the program that runs the session, with the
  runtime's `exit_code` and `signal`; such a run was recorded `failed`, or not at all
  when the runtime exited 0 at the stop. Its `reason` is an open code,
  `^[a-z][a-z0-9_]{0,63}$`, with no list: Forager's codes, or the run's starter's,
  carried as given. A receiver reads the state from `state`, and shows a reason it does
  not know as it is.
- `server.Ended` returns a `server.RunEnd`, the code, who ended the run, and the state
  and the reason of that end, in place of the code alone, and `sink.Config.OnEnded`
  takes a `server.RunEnd` in place of the code and who ended it.
- A run registers with the server with one signed `POST` to the discovery's `run.url`,
  in place of the ping and the run configuration `GET` with the labels as its query. The
  body, `run-registration.schema.json`, holds the run's id, its labels, what it is
  about, `forager_version`, `contract_version`, `interval_seconds`, `events` and `time`.
  The labels no longer travel in a URL, and what a run is about never selects a policy.
  The answer is the run's run configuration, a signed `200` with
  `X-Qory-Run-Configuration`. A reload fetches it again by the run's id, a signed
  `GET <run.url>/<run_id>`. A `time` more than 300 seconds from the server's clock is an
  unsigned `401`. A registration the server accepted with the same bytes under any
  active key of the node or node pool that registered it gets the same answer again; one
  whose run id it accepted from another node, even with the same bytes, or with other
  bytes, is a `409` `run_id_used`. This is the direct shape of the body; a run through a
  gateway registers with the second (Added, below).
- Discovery's `run` is required, and `run.url` has no trailing slash, query or
  fragment; a document without `run` is refused. A server serves the run endpoint even
  with no policy, and answers every registration `{"version":1}`.
- `dev.qory.ping` is gone, with `events/ping.schema.json`, and nothing is posted in its
  place. Once the server accepts the registration, the gateway writes
  `dev.qory.run.registered` as line 1 of its record, with these members, each required:
  `workspace`, the one workspace discovery lists; discovery's `node_id`; `instance_id`,
  the instance id the registration was signed with, as its `X-Qory-Instance-Id` carried
  it; and the registration's `forager_version`, `events`, `contract_version` and
  `interval_seconds`. Behind a separate gateway the gateway writes it once the server
  accepts the run's attach: `workspace`, `node_id` and `instance_id` are the run key's,
  which name the starter's registration, the other four the attach's, and `labels` and
  `about`, optional, are those of the starter's registration, as the attach's answer
  gives them back, each absent when it had none. It is the record's alone and never
  posted. `event.RunRegistered` names it. The gateway's `delivered.log` begins
  `registered <seq>`. Heartbeats run from the accepted registration until the final
  event.
- A server's `409` to the registration reads `register <run.url>: <code> (status 409)`,
  such as `register https://apiary.example/v1/runs: instance_limit (status 409)`, in
  place of `ping <events URL>: …`. `server.ErrNotAccepted` reads "the server did not
  accept the run", and a signed `410` to the registration "register <run.url>: status
  410: the server did not accept the run". `gateway.ResendNotOpened` reads "the run never
  opened at the server; nothing is sent", reported only by a resend to a server.
- `receiver.Handler` serves the run endpoint at `receiver.DefaultRunPath`, `/v1/runs` in
  place of `/v1/run-configuration`: a run's registration, and its reload by id. Its
  `RunConfiguration` hook is
  `func(run receiver.Run) (document []byte, digest string, refusal *receiver.Refusal)`:
  a `receiver.Run` holds the access key id, the instance id, the run id, the labels,
  `about`, and the run's placement from its registration, `Node`, `Workspace` and
  `Gateway`, and a `*receiver.Refusal` is a signed answer of its `Status`, with its
  `Code` or no body. Without a hook every run gets `receiver.NoPolicy`, `{"version":1}`.
  `Admit` is asked at the registration. The handler answers a reload only for a run its
  node registered, under any of the node's active keys, or for the gateway node that
  attached it, and `404` otherwise.
- `json.Marshal` of `server.RegistrationAnswer` and `server.Attach` writes `run_key`
  redacted, and of `server.LinkRunAnswer` `proxy_secret`; `Attach.Body` is the wire form.
- A policy whose `allow`, `deny` or `paths` entry naming a host is neither a host name
  nor an IPv4 address in canonical form is refused when it is read, as one the schema
  refuses, with "egress.<list> holds <entry>, which is neither a host name nor an IPv4
  address in canonical form".

#### Added

- `event.OpenedBySession`, the value of `opened_by`, and `event.ReasonTimeout`,
  `ReasonInterrupted`, `ReasonRunClosed`, `ReasonGatewayLost`, `ReasonSessionLost`,
  `ReasonStopped` and `ReasonBatchRefused`, Forager's reasons of `dev.qory.run.exited`;
  `interrupted` ends a session's run stopped from where it was started, `cancelled`;
  `stopped` ends a run whose starter ended it and gave no outcome, `cancelled`;
  `batch_refused` is the gateway's `410` to a session whose batch it refused, the reason
  of the gateway's `dev.qory.run.exited`, `failed`, and the reason the session records
  in the session's record after it. The session's `dev.qory.run.started` contains
  `opened_by` `session`. `event.StateSucceeded`, `StateFailed` and `StateCancelled` are
  the states of `dev.qory.run.exited`, and `event.IsState` says whether a string is one;
  `event.Reserved` says whether a reason is one of Forager's reserved codes, the old
  names among them, and `event.StarterReason` whether it may be a starter's: a code of
  the pattern of `reason` that is not reserved.
- Contract `v1` revision 1, amended in place, lets the run's starter say how a run
  ended, and carries it to the end of the run: the starter posts its outcome to the
  server (the outcome, below), the server hands it to the gateway as the `end` member of
  its signed `2xx` to a batch of the run, and the gateway ends the run with it (Gateway,
  Added). With no outcome the run ends `cancelled` with `stopped`, and a reason that is
  one of Forager's reserved codes, or no code, is dropped and the outcome kept.
  Forager's codes are reserved: `timeout`, `interrupted`, `stopped`, `session_lost`,
  `gateway_lost`, `batch_refused` and `run_closed`; and so are seven old names, which
  Forager never writes, kept so that records written before still validate: `quiet`,
  `credential_expired`, `credential_check_unreachable`, `credential_check_invalid`,
  `run_ended_at_issuer`, `issuer_unreachable` and `issuer_answer_invalid`. A
  `dev.qory.run.exited` with the old `quiet` contains `quiet_seconds`, and no other
  does. A `410` that ends a run on the link carries the `state` and the `reason` of that
  end, new optional members of `link-refusal.schema.json`. The README's §The events, How
  a run ends, gives the state of each of Forager's endings. `fixtures/` has a session's
  run that the gateway ends `cancelled` with `stopped`, two session batches whose
  `dev.qory.run.exited` is `cancelled` with `interrupted`, one with the runtime's exit
  status and one with its signal, `410`s with a `state` and a `reason`, the starter's
  `failed` and `checks_failed` among them, and refused ones: a `dev.qory.run.exited`
  without `state`, with a state of no kind it names, with a reason that is no code or
  `gateway_lost` and `cancelled`, a session's with `timeout` and `succeeded`, with
  `interrupted` and `failed` or with the old name `run_ended_at_issuer`, two marked
  beyond the schema, which only the gateway refuses, and refusals with a state of no
  kind it names.
- `go test ./contracts -run TestSignedFixtures -update-signed` signs the batches under
  `fixtures/signed/` again under the fixture access key secret, after a change to a
  body; the same test without the flag checks them.
- `dev.qory.run.policy_applied` reports `variables`, one entry per name, sorted: `name`,
  `from`, the source whose value the run applies, `fixed`, `apiary`, `run`, `machine`,
  `harness` or `shell`, and `lost`, each value left out with its source and why,
  `overridden`, `denied`, `fixed` or `unwalled`. Every name the server, the run, the
  machine or the harness's defaults set is listed; a fixed name, and a name the run
  inherits, only beside one of those. Names alone, never a value.
- The node's policy narrows a server's. The mode is `enforce` when either side's is;
  the allow list is the hosts both sides allow; the deny lists add up; a request to a
  host either side holds to paths must match both; the tools and the credentials are
  the server's selection within the node's, when the node's document lists them; the
  image is the one both select or the one a side selects. A tool the narrowing refuses
  is `tool_unknown`, and two different images are `image_unknown`. A reload narrows the
  new policy by the same node policy. `dev.qory.run.policy_applied` reports the
  narrowed lists and `node_policy`: the node policy's `digest`, `sha256=` and the hex
  SHA-256 of its RFC 8785 serialisation, and its `paths`.
- Forager's refusals are `session.Refusal` values too, with the code, the names they
  concern, never a value, and a sentence in `Detail`: `run_configuration_invalid`,
  `variable_reserved`, `placeholder_conflict`, `tool_unknown`, `image_unknown`,
  `mount_contains_forager_files`, `mount_mode_conflict`, `mount_shared_with_run`,
  `mount_through_link` and `engine_unreachable`.
  `errors.As` finds one in the error `session.Run` returns.
- `contracts/forager/v1/runtimes.json` lists the secrets of every descriptor the contract
  ships, for a server to vendor. `go generate ./contracts` writes it from the
  descriptors, and `go test ./...` fails while the file differs from them.
- Contract `v1` revision 1, amended in place, gains the files of the access key, the
  refused run and the variables that the server vendors:
  `enrolment.schema.json`, the enrolment request and its answer, a `201` that means the
  access key is active, signed with every signed refusal at enrolment under the
  enrolment answers' domain line, `qory-enrol-answer-ed25519-v1`, once the server has
  checked the key and verified the proof under it; `events/run.refused.schema.json`, the
  data of `dev.qory.run.refused`, which `event.schema.json` lists among its types; and
  `denied-variables.json`, the built-in deny list of variable names and patterns.
  Forager's code is unchanged.
- Fixtures with the known answers of the access key: `fixtures/enrolment/`, two
  enrolment requests and the answer; and `fixtures/known-answers/`, the fixture access
  key and signing keys, the request, enrolment and answer signatures, the discovery body
  an answer covers, and the public keys enrolment refuses. The contracts tests
  recompute every one with Go's standard library: the keys from their seeds, the
  X25519 key from the access key, each signature, and the points of small order with
  integer arithmetic.
- The public package `accesskey` is the access key of the contract, for Forager and
  for qory alike. It generates a key and reads and writes its secret, `qak_` and the
  32-byte Ed25519 seed in base64url; derives the public key, its fingerprint and the
  X25519 key; runs the five checks the contract requires of a public key; builds and
  signs the GET and POST request strings; verifies a signed answer under a pin; builds
  an enrolment request with its normalised code and proof, posts it and verifies the
  answer, a signed `409` `key_limit` or `key_invalid` and a signed `429` `rate_limited`,
  under the key the code names and the enrolment answers' domain line, an unsigned
  `409` or `429` being `answer_unsigned`; and makes the instance id with the two lines of
  its file, the id and a keyed hash of the machine's identity. It verifies under no key
  the key checks refuse, refuses a document that contains a secret with
  `ErrSecretInDocument`, names a secret in no error, and prints a `Key` as its
  fingerprint however it is printed. It treats a run key, `qrk_` in any case, as it
  treats `qak_`: a server URL, a name or an instance id that holds one is refused, the
  value never quoted, and a document or a pin that holds one is
  `ErrRunKeyInDocument`, which `errors.Is` reports as `ErrSecretInDocument`;
  `SecretInDocument` tells the two apart, and `server.Parse` returns either.
  `WithoutVariables` leaves out of an environment the access key's three variables and
  `QORY_RUN_KEY`, `EnvRunKey`. Its tests reproduce every published known answer of the
  access key, the requests, the answers and enrolment.
- `enrolment.schema.json` defines a signed refusal at enrolment, `$defs/refusal`:
  a `409` `key_invalid` for a key already enrolled or `key_limit`, or a `429`
  `rate_limited` per code, with `apiary_public_key`, the same list in the same order as
  a `201`, so a machine without a pin verifies it as it verifies the `201`. A key the
  checks refuse or a proof that does not verify under it gets an unsigned `409`
  `key_invalid`, before the server signs anything. `fixtures/enrolment/` has the four
  `409`s, with one key and with two, and the `429` with one key, and `signatures.json`
  their signatures under the fixture signing key.
- The reference receiver accepts the public keys its configuration holds, answers in
  the contract's order of refusals, a registration whose `interval_seconds` is outside
  1 to 300 being `invalid_request`, and signs every answer after verification under the
  receiver's key, the `410` of its `Stop` among them. Its new hook `Admit` refuses an
  instance's registration with `instance_limit`.
- `dev.qory.run.started` contains `about` when the caller passes one: what the run is
  about, as the caller passed it, every member optional. `kind` is the kind of run, at
  most 64 bytes; `title` the run's title, at most 256 bytes; `subjects` 1 to 16 objects
  of `type`, an open name of words of `a-z` and `0-9` joined by one space, underscore,
  dot or dash, at most 64 bytes, `ref`, at most 256 bytes, and `url`, an absolute `http`
  or `https` URL of at most 2048 bytes that never carries a user name or password, and
  `title`, with no two of the same `type` and `ref`; `details` a JSON object of at most
  8192 bytes as the event contains it, compacted, with `<`, `>` and `&` written as
  `\u003c`, `\u003e` and `\u0026`, nested at most 4 levels deep, with keys of 1 to 64
  bytes, shown to every reader of the run, so it never holds a secret. No string in it
  contains a control character. Toward the server, only this event and the run's
  registration contain it; it never selects a policy, and an empty `about` is left
  out. `fixtures/run/about-*.json` holds accepted and refused ones. `session.Spec.About`
  is a `session.About` of `Kind`, `Title`, `Subjects`, each a `session.Subject` of
  `Type`, `Ref`, `URL` and `Title`, and `Details`, a `json.RawMessage`; run.started
  reports `Details` as `CheckAbout` measured them. `session.CheckAbout` holds an
  `About` to these rules and returns the first failure as a `*session.AboutError`, its
  `Field`, such as `about.subjects[0].ref`, and its `Reason`; `session.Run` checks it
  before it contacts the server, and an `About` it refuses is no run.
- Contract `v1` revision 1, amended in place, gains `run_id_used`, a gateway's refusal
  of a run request whose `run_id` already names a run at this gateway, with no names.
  `events/run.refused.schema.json` lists it, and the refusals of a separate gateway over
  the run key, `run_key_invalid`, `run_attached`, `run_key_expired` and `wrong_gateway`,
  which the session records with no `status`, and the server's `workspace_not_served`,
  which the session records with its `status`, and says that a run request the gateway
  refuses opens no run at the gateway: the session records the refusal it received only
  in the session's record, and nothing reaches the server for it. A gateway's `410`
  before the runtime starts is recorded the same way, as `dev.qory.run.refused` with the
  `410`'s code and `status` `410`: the schema's codes include `session_lost`,
  `batch_refused` and `stopped`, and the server's `not_found`, a signed `404` to a run's
  registration, `accesskey.CodeNotFound`. A code without `status` is held to the
  schema's list; a code of the server's, with its `status`, is kept as the server sent
  it, one the list does not hold included, and a receiver shows a code it does not know
  as it is. `fixtures/batch/` has `refused-not-found.json` and
  `refused-unlisted-server-code.json`. A session that fails after the run answer and
  before its process starts posts its `dev.qory.run.refused` on the link, and the
  gateway delivers it; `refusal.RunIDUsed` is the code in Go, and
  `refusal.GatewayDecides` reports a gateway's code.
- Forager reads a run configuration with `encoding/json/v2` first, which refuses a
  member name that appears twice and invalid UTF-8, then against the schema and the
  limits: a variable's value of at most 4096 bytes of UTF-8. The error states where and
  which rule refused the document, and never quotes a value.
- Contract `v1` revision 1, amended in place, defines the gateway's link: §The gateway's
  link, between a session and its gateway, by the protocol toward the server, discovery,
  the run configuration, the events endpoint and the `410` close, over two transports.
  The local link is a Unix socket in `qory-link-*`, mode `0700`, the socket `0600`, one
  of Forager's files, on the paths toward the server. Before it sends anything the
  session checks that the socket's peer is the session's user, by the peer's uid, and
  the gateway serves only a peer of the gateway's user, by the same check, and closes
  any other connection unanswered before it reads anything of it; a connection carries
  HTTP/1.1 from its first byte, with no preamble and no secret of the link. The socket's
  peer uid is the whole of the local link's trust: a process of the same user that
  reaches the socket and knows a local run's id can post a batch into the run, fetch its
  configuration again, or end it. A session in the same process as the gateway, as
  `qory` runs them on one machine, reaches the link in memory, with the same bytes, and
  never dials the socket's path, where another process of the same user could stand in
  for the gateway. `gateway.Config.NoLinkSocket`, which `qory run` sets, makes no link
  directory and no socket: the link is served in memory alone, which no other process
  reaches, `LocalLink()` has no `Socket`, and its `Files` leave out the link directory
  and keep every other entry, the pattern of every gateway's link among them. A separate
  gateway, the one the run's run key names, speaks TLS 1.3 alone on its one address,
  with the operator's certificate, whose chain the session verifies for the host name of
  the run key's `gateway_url` against the system's roots; every connection there opens
  with the binding, every request carries the run key, and every path is under
  `/qory-link/` (a run through a gateway, below). Answers on the local link are
  unsigned, and behind a separate gateway signed under a key the run key names; both
  carry the digest headers of a reload. A coded refusal on the link is
  `link-refusal.schema.json`, `error`, `names`, `from`, required, `gateway` or `apiary`,
  the server's refusal passed on with its code and status, and `message`, on every
  refusal of the link, the `500` `internal` of a run that fails to open without a code
  among them: the text the session gives the user as the run's error, today's word for
  word, Qory Apiary's URL in it for the server's, optional, a session that reads none
  using the code, up to 8192 characters that may span lines, tab and newline its only
  control characters, with no other C0 control character, no DEL and no C1 control
  character, which holds no secret or image reference; every `410` on the link is one. A
  reload is a `GET` of `<run.url>/<run_id>`, answered with
  `link-reload-answer.schema.json`, the policy in force, its `digest`, `variables`,
  `placeholders`, `reserved`, `image` and `applied`, never the proxy secret or the
  certificate authority; on the local link it names its run by its path alone, the
  socket's peer being what lets it in, and an unknown `run_id` is `400`
  `invalid_request`; behind a separate gateway its run key's run must be the `run_id`,
  else `400` `run_key_invalid`. A run opens with a `POST` of
  `link-run-request.schema.json`: `run_id`, which the session chooses, `wall`, on the
  local link alone `labels` and `about`, `passes`, the names of the variables the run
  passes a value for, never a value, `images`, the session's `default` and
  `definitions`, each with `name`, `ref`, `runtime` and `docker`, whose references the
  gateway never logs or reports since one may carry a registry's credentials, and,
  behind a separate gateway, a `narrowing` that only narrows; the request is one-shot
  per `run_id`. The gateway refuses the request in order with `invalid_request`, a
  `narrowing` on the local link among it, and on the local link `run_id_used`; behind a
  separate gateway the run key is decided before the body is read, and then a `run_id`
  that is not the run key's is `run_key_invalid`, `labels` or `about` in the request
  `invalid_request`, and a run the gateway holds or is opening, live or ended, or holds
  a record of, `409` `run_attached`. With `passes` and `images` the gateway decides the
  run, and each reload, as the session decides it today and in the same order, before it
  sets anything: the policy in force, what needs a wall, the image, `image_unknown`, the
  credentials and the tools, and `placeholder_conflict` for a placeholder the run passes
  a value for. A refused start is a `403` with the session's code of `refusal.Decides`
  and `from: gateway`, while the server's refusals pass through with the server's status
  and `from: apiary`; a start that fails without a code is a `500` `internal` from
  `gateway` whose `message`, the error's text, the session returns as its error. The
  gateway tries the server's registration up to 3 times, 1 second and then 2 seconds
  apart, starting a try again only within 6 seconds of the run request: after no answer,
  a `5xx`, signed or not, and a signed `429` `rate_limited`, every try with the same
  bytes, and recorded once; once the tries are spent the last answer is the session's,
  as without them. A `404` does not fetch the configuration document again. A signed
  answer at run start with no code is a `server.AnswerError`, with its status. A refused
  reload leaves the policy in force: behind a separate gateway it is answered as a
  refused start is, and on the local link it stays off the link. A start without a wall
  whose policy selects what needs one is `wall_required`, a `403` from `gateway` and a
  code of the link alone, named `credentials`, `tools`, `paths` or `image=<name>`: the
  session turns it back into today's error and writes no event for it, so it is not in
  `refusal.Decides` or in `dev.qory.run.refused`'s codes. On the local link the gateway
  applies a reload itself and reports every failed one, with a code or without, with
  today's text, and the reload answers the policy in force with its digest unchanged.
  The session still checks its image table and runtime before it sends the request, and
  leaves out of `passes` a name outside the variable-name grammar. The answer,
  `link-run-answer.schema.json`, has `run_id`, on the local link `labels`, the run's
  labels as the gateway holds them, the run request's, the policy in force and its
  `digest`, `variables`, `placeholders`, the variables the agent sees in place of a
  credential or a tool's secret, `reserved`, the variables the machine's credentials are
  read from, which a walled run that passes one is refused for, `variable_reserved`, and
  whose value an unwalled run has left out, `image`, the image the run gets when it has
  a wall, `applied`, required, the members of `dev.qory.run.policy_applied` the gateway
  decides, every one but `variables` and `harness_hosts`, which the session adds to
  write the session's `dev.qory.run.policy_applied`, on the local link the run's
  `proxy_secret`, and its `certificate_authority` when `wall` is true and the gateway
  reads inside HTTPS for the run, for a credential, a tool or a path rule, and behind a
  wall with a server always; the session's `dev.qory.run.started` contains exactly those
  labels, and behind a separate gateway none. Discovery on the link,
  `GET /.well-known/qory-configuration` on the local link and
  `GET /qory-link/configuration` behind a separate gateway, is
  `link-discovery.schema.json`, with `events.interval_seconds`, the gateway's heartbeat
  interval, `proxy.address`, the gateway's proxy as `host:port`, on loopback on one
  machine, and no `node_id`, `workspaces`, `apiary_public_key` or `secrets`; a batch is
  `link-batch.schema.json`, events without `sequence`, which the gateway numbers. On the
  local link every batch names its run in `X-Qory-Run-Id`, and one with no
  `X-Qory-Run-Id`, with two, or with the id of no run of this gateway's is `400`
  `invalid_request`, and ends no run; behind a separate gateway a batch is of its run
  key's run. A session writes no event the gateway decides: the gateway refuses a batch,
  `400` `invalid_request`, nothing of it numbered, with an event of another run; a
  `dev.qory.run.registered` or a `dev.qory.run.egress`, which the gateway writes; a
  `dev.qory.run.started` not opened by the session, whose `labels` differ from the run's
  as the gateway holds them, none behind a separate gateway, or a second one; an event
  after the run's `dev.qory.run.exited` or `dev.qory.run.refused`, or a
  `dev.qory.run.refused` after its `dev.qory.run.started`; a `dev.qory.run.exited` with
  a `reason` other than `timeout` and `interrupted`, both `cancelled`, since the gateway
  writes the event of every other reason itself; a `dev.qory.run.policy_applied` that is
  not the `applied` of an answer of this run with the session's `harness_hosts` and
  `variables` added, any policy the gateway has put in force for the run matching, so a
  batch in flight during a reload is not refused; or a `dev.qory.run.refused` whose code
  is not one of `refusal.Decides`, or with a name `<member>=<value>`. The schema states
  the types, `opened_by`, `timeout` and `interrupted` as the ones of Forager's reasons
  and the codes and names of `dev.qory.run.refused`. A batch whose body does not arrive
  whole, its client gone before the end, is `400` `invalid_request` too, and ends no
  run. Any other `400` `invalid_request` to a batch ends its run at the gateway: the
  gateway writes `dev.qory.run.exited`, `failed` with `batch_refused`, refuses the run's
  proxy secret, or behind a separate gateway its run key on a proxy connection, and
  answers the session's further requests with a `410` `batch_refused`; the session stops
  the runtime and writes the session's `dev.qory.run.exited`, `failed` with
  `batch_refused`, as the gateway's, in the session's record and never posted.
  `dev.qory.run.policy_applied` is the session's, from the run answer and a reload
  answer whose digest changed; into a session's run the gateway merges the gateway's
  `dev.qory.run.egress`, every one after a reload's switch held until the session's
  `dev.qory.run.policy_applied` of the new policy is numbered, and, when it ends the
  run, its `dev.qory.run.exited`. A walled agent never reaches the local link's socket;
  an unwalled one runs as the session's user and can, so without a wall enforcement is
  cooperative. A session's heartbeats are its run's, and a session silent for 3 × the
  interval ends the run, `session_lost`. When the gateway ends a session's run, with
  `session_lost`, `batch_refused`, or `stopped` with the starter's outcome, it writes
  the run's `dev.qory.run.exited` itself, with the state of that end and `-1`, and
  delivers it toward the server. It answers the session's next request and every one
  after it with a `410`, and the session writes the session's `dev.qory.run.exited`,
  with the state and the reason that `410` gives, as the gateway's, in the session's
  record and never posted, and posts nothing more. The `410`'s code is, from `gateway`,
  `stopped` after the starter's outcome, `session_lost` after a silent session, or
  `batch_refused` after a refused batch. Every `410` on the link carries `from`, and the
  gateway's `410` `run_closed` to a request of a run already ended is unchanged. A
  server's signed `410`, with any code or none, stops delivery: the gateway sends no
  further batch for the run and marks its record `stopped`, and the run goes on, its
  record keeping every event. A `410` to the registration, signed or not, is no run, and
  no refusal: no server's `410` crosses the link. On one machine the relay opens its
  connections with `QORY-RELAY` and the run's proxy secret; behind a separate gateway
  the session's forwarder opens each, bound, with `QORY-RELAY` and the run key, over TLS
  1.3 (Session, Added). `fixtures/link/` holds the valid documents, the discovery of a
  separate gateway and a run answer behind one, without labels and `proxy_secret`, among
  them, refusals from `gateway` and from `apiary`, most with today's text as their
  `message`, the gateway's with the `: <code>: <names>` tail, `run_key_invalid` and
  `run_attached` from `gateway`, and the signed `409` `instance_limit` to the
  registration and `run_key_expired` to the attach from `apiary` with the server's
  `run.url` in it, and `fixtures/invalid/link-*` the refused ones, a discovery without
  `proxy`, a run request that passes a value with a name or whose image has no `ref`, a
  run answer without `applied` or whose image has no `ref`, a reload answer whose
  `applied` holds `variables`, a refusal without `from` or with a control character
  other than tab and newline in its `message`, a C1 one among them, and a batch with a
  `dev.qory.run.egress`, a `dev.qory.run.started` whose `opened_by` is not `session`, a
  `dev.qory.run.exited` with each of Forager's reasons but `timeout` and `interrupted`,
  and a `dev.qory.run.refused` with a code a gateway decides, `run_id_used` among them,
  `run_closed`, a code of the server's or a name `<member>=<value>`. Package `link` has
  `LinkDirPrefix`, `LinkSocketName`, `LinkDirMode` and `LinkSocketMode`.
- `link.Local` is what a session needs of a gateway on the same machine: its link
  socket, its proxy address, the files a walled run must not mount and the variables it
  reserves. The one `(*gateway.Gateway).LocalLink()` hands out reaches the gateway in
  memory, `Local.IsInMemory`; `Local.DialContext` opens a connection in memory when it
  has that way, `Local.InMemory`, and to the socket otherwise, and `server.NewLocalLink`
  dials that way alone. `server.ErrLinkPeer`, "the socket's peer is another user;
  nothing is sent", is a socket whose peer is another user. `link.RelayLine` writes the
  relay's preamble, `QORY-RELAY`, a space, a secret and a newline, and
  `link.ReadRelayPreamble` reads it, compared in constant time in a read of exactly its
  length, beside `link.PreambleWait`, `link.MaxSecret` and `link.ToolDirPrefix`.
- `server.NewRemoteLink(runKey, server.RemoteTLS{CAFile, CertificateSHA256}, userAgent, digests)`
  is the client of a separate gateway's link, with the local link's `Discover`,
  `OpenRun`, `Reload` and `Deliver` and their refusals: the run key read as a runner
  reads one, unverified, `runkey.Parse`, its `gateway_url` the one address it is ever
  sent to and its `gateway_public_key` the keys the gateway must prove it holds; TLS 1.3
  alone, with HTTP/2 not offered; the chain checked for the host name of `gateway_url`
  against the system's roots, the zero `RemoteTLS`, or the CA file's authorities in
  their place, and the pin, when one is set, after the chain; no proxy of the
  environment and no redirect; on every connection the binding before the run key is
  sent, and on every request `Authorization: Bearer` and the run key, never in an error
  or a print; and every answer signed under a key the run key names, for that connection
  and request, else no answer, a `*server.GatewayKeyError` with the gateway's `URL` and
  `Unproven`, true when the binding failed. Its discovery must list URLs of the
  gateway's origin under `/qory-link/` alone and name its one address as the proxy.
  `Link.DialProxy` opens a bound connection to that address with `QORY-RELAY` and the
  run key, and `Link.ProxyAddress` names it.
- `server.Delivery` has `Refusal`: on the link, a coded answer other than a `2xx` as the
  `*accesskey.Refusal` it is, with its code, status, names, who refused and its
  message.
- `server.RunEnd` is how a run ended at the gateway, as the link says it: `Code`, one of
  `server.EndCodes`, `run_closed`, `stopped`, `session_lost` and `batch_refused`,
  `From`, and `State` and `Reason`, the state and the reason a `410` that ends a run
  carries, each held to `run.exited.schema.json`'s, and both empty for a `410` that
  carries none, `run_closed`, or one the schema refuses. `server.Ended` returns it from
  a `410` of the link, and `server.Delivery` has `State` and `Reason` beside `End` and
  `From`, and `Delivery.RunEnd` returns all four. On a link sink,
  `(*sink.Server).Resend` takes a line of the session's record and posts it without its
  sequence. `(*sink.Server).RunEnded` records that an answer the sink did not read
  itself, a reload's `410`, ended the run: nothing more is sent, `RunClosed` reports
  true, and `delivered.log` says `stopped`.
- `accesskey.Refusal` has `From`: `accesskey.FromApiary` for a code read from the
  server's signed answer and for its `401` `unauthorized` at run start,
  `accesskey.FromGateway` for one a gateway decides, made by `refusal.ByGateway`, and
  empty for one Forager decides, `answer_unsigned` or `apiary_public_key_missing`; its
  text is unchanged.
- Contract `v1` revision 1, amended in place, defines the run key,
  `run-key.schema.json`: one string of at most 2048 characters and no white space,
  `qrk_`, the payload in base64url without padding, `.`, and the signature in base64url
  without padding, 64 bytes of Ed25519 under Qory Apiary's server key over the domain
  line `qory-run-key-ed25519-v1`, a line feed and the exact payload bytes Qory Apiary
  signed, which nobody re-serialises. The payload has every member required and no
  other: `version`, `1`; `signer`, the fingerprint of the server key that signed it, so
  the server's key can rotate inside a live run; `run_id`; `workspace`, the run's
  workspace; `node_id`, the node or node pool that registered the run; `gateway`, the
  gateway the node's choice resolved to at the registration, `ng_`; `gateway_url`, an
  `https` origin, the only address the run key is ever sent to; `gateway_public_key`,
  the gateway's live keys, one or two, current then next; `instance_id`, the
  registration's signed instance id; `issued`; and `attach_by`, the end of the attach
  window. A gateway and Qory Apiary verify a run key under their pin; a runner pins no
  server key and only parses one, takes only `run_id`, `gateway_url` and
  `gateway_public_key` of it, and never checks `issued` or `attach_by`. The public
  package `runkey` is both readings: `runkey.Verify` under a pin, whose `Key` reports
  `Verified`, and `runkey.Parse`, whose `Key` never does; `Key.Sign` makes one under a
  server key. Its errors, a `*runkey.Error`, name the part that is wrong,
  `its signature does not verify` say, and never contain the run key.
  `fixtures/invalid/run-key-*` holds refused payloads.
- Contract `v1` revision 1, amended in place, lets a run go through a gateway (§The
  server, Through a gateway). Each node or node pool records one of three choices,
  `direct`, `default` or a named gateway, `ng_`, which the server resolves at every
  registration from the access key's record, never from the body: `direct` answers as a
  direct registration does; a named gateway is that gateway, if it may still serve the
  node's workspace; `default` is the workspace's default, else its organisation's, else
  its operator's. A change of choice or of default applies to new registrations only.
  `run-registration.schema.json` has a second shape, which a starter, or a keyed
  machine's `qory` behind a gateway, sends: `version`, `run_id` and `time`; `labels` and
  `about`, information alone; and `attach_seconds`, the attach window the run asks for,
  absent for the server's default, 600 seconds, clamped to its ceiling, 3600 seconds,
  below 1 or not an integer `invalid_request`; without `forager_version`,
  `contract_version`, `interval_seconds` and `events`, which move to the attach. Its
  answer is a signed `200`, `run-registration-answer.schema.json`, the run's id and its
  run key, `{"version": 1, "run_id": "…", "run_key": "qrk_…"}`, with no run
  configuration, so the starter never receives the run's policy, and no
  `X-Qory-Run-Configuration` or `ETag`. The run endpoint's refusals of a registration
  gain, after the stored answer and the `410`, in order: `409` `gateway_key`, a
  gateway's key, which registers no run; `409` `node_is_direct`, the gateway shape from
  a key whose choice is `direct`, or `node_uses_gateway`, the direct shape from a key
  whose choice resolves to a gateway; `409` `no_default_gateway`, the choice is the
  default and none resolves; `409` `gateway_not_serving`, the named gateway may no
  longer serve the node's workspace; and `409` `gateway_without_key`, the resolved
  gateway has no active access key; all before `instance_limit`, so a run that can go
  nowhere never takes a slot. A node pool's instance slot frees when the run ends, or at
  `attach_by` if the run never attached. `server.GatewayRegistration` builds the body,
  its `Body` setting `time` from the clock when it is left empty, and
  `Client.RegisterThroughGateway` posts it and takes the answer only when its `run_id`
  is the registration's and its `run_key` reads as one of that run and it carries
  neither `X-Qory-Run-Configuration` nor `ETag`, refusing one that does,
  `registration answer <run.url>: the answer carries X-Qory-Run-Configuration or ETag;
  a registration through a gateway carries no run configuration`; a refusal reads
  `register <run.url>: <code> (status 409)`, such as
  `register <run.url>: gateway_key (status 409)`, and no error contains the run key. A
  `server.RegistrationAnswer` prints and logs its run key as `[redacted]`, however it is
  printed.
  `fixtures/run-registration/` has two bodies of the gateway shape, and
  `fixtures/invalid/` refused ones of either shape.
- The attach, `POST <run.url>/<run_id>/attach`, signed by the gateway's access key, with
  which the gateway the run key names takes the run on: its body,
  `run-attach.schema.json`, every member required, holds `run_key`, `interval_seconds`,
  `events`, `forager_version`, `contract_version` and `time`. The answer is a signed
  `200`, `run-attach-answer.schema.json`: the run's run configuration with
  `X-Qory-Run-Configuration` and `ETag`, and `labels` and `about` as the starter's
  registration gave them, information alone, each absent when it had none; a reload's
  answer stays a plain run configuration. Its refusals, after the shared order, in
  order: `409` `not_a_gateway`; `400` `run_key_invalid`, a run key that does not verify
  or whose `run_id` is not the path's; the stored answer to the same gateway node, under
  any of its active keys, attaching the same live run again while the gateway still
  serves the run's workspace; `410`, the run has ended; `409` `run_key_expired`, past
  `attach_by` and never attached; `409` `wrong_gateway`, the run key names another
  gateway; `409` `workspace_not_served`; and `409`
  `run_attached`, another gateway node attached the run. After the attach a run's
  reloads, batches and heartbeats are accepted from the active keys of one node alone:
  for a run behind a gateway the gateway node that attached it, a batch from any other
  key a signed `409` `wrong_gateway`; for a direct run the node or node pool that
  registered it, a batch from another node's key a signed `409` `wrong_node`; a reload
  from any other key is `404`. A run behind a gateway counts as live from its attach, by
  the attach's `interval_seconds`, and one never attached is lost at `attach_by`.
  `server.Attach` builds the body and `Client.Attach` posts it, returning the run
  configuration with its digest, the labels and `about`; it takes an answer only with
  one `ETag`, the `X-Qory-Run-Configuration` digest in quotes, and refuses any other,
  `attach answer <run.url>/<run_id>/attach: the ETag header is not the
  X-Qory-Run-Configuration digest in quotes`; a refusal reads
  `attach <run.url>/<run_id>: <code> (status <status>)`, such as
  `attach <run.url>/<run_id>: run_key_expired (status 409)`, and a signed `410` is no
  run. A `server.Attach` prints and logs its run key as `[redacted]`, however it is
  printed. `fixtures/run-attach-answer/` has two answers, and `fixtures/invalid/` refused
  attaches and answers.
- Qory Apiary answers a run's batch or reload with a signed `410` `workspace_not_served`
  once the gateway that attached the run may no longer serve its workspace, decided as at
  the attach, and the reference receiver answers the same.
- The starter's outcome, `POST <run.url>/<run_id>/outcome`, signed by any active key of
  the node or node pool that registered the run, sent directly or through a gateway's
  relay: its body, `run-outcome.schema.json`, holds an optional `state`, `succeeded`,
  `failed` or `cancelled`, an optional `reason`, a code, and `time`, held to the window
  of a registration's. With no `state` the outcome is `cancelled` with `stopped`, and a
  reason that is one of Forager's reserved codes, or no code, is dropped and the outcome
  kept. The outcome sets the run's state whenever it arrives while the run's record is
  kept, before or after `dev.qory.run.exited`, whose exit code, signal and reason stay
  on record beside it. Each run gets one outcome: the same bytes, or the same state and
  reason under any of those keys, get the stored answer, a signed `200` with
  `{"version": 1}`, `run-outcome-answer.schema.json`; a different one is a signed `409`
  `outcome_given`, and a run the node did not register, or whose record is gone, a
  signed `404` `not_found`. `server.Outcome` and `Client.PostOutcome` send it: an empty
  `State` sends neither `state` nor `reason`, a `Reason` without a `State` is refused
  before anything is sent, a `Time` left empty is the clock's now, and a refusal reads
  `outcome <run.url>/<run_id>: <code> (status <status>)`, such as
  `outcome <run.url>/<run_id>: outcome_given (status 409)`. `fixtures/run-outcome/` has
  three outcomes, and `fixtures/invalid/` refused ones.
- The `end` member: a signed `2xx` to a batch may carry a body,
  `batch-answer.schema.json`,
  `{"end": {"state": "succeeded", "reason": "all_checks_passed"}}`, covered by the
  answer's signature, the outcome the run's starter gave, `reason` absent when it has
  none; an empty body, or one without `end`, means no end. Once the server has recorded
  the outcome it sends `end` on every `2xx` for the run until the run's
  `dev.qory.run.exited` arrives, and a signed `410` carries none. `server.ReadEnd` reads
  it against the schema, from a signed `2xx` alone, as `Delivery.ServerEnd`, a
  `server.ServerEnd`: a body the schema refuses is no end, and a reserved reason is
  dropped and the state kept. `sink.Config.OnServerEnd` gets each one.
  `fixtures/batch-answer/` has an `end` with a reason, one without and none, and
  `fixtures/invalid/` refused ones.
- A gateway enrols as a node does: the enrolment answer's `node_kind` has `gateway`,
  paired with an `ng_` `node_id`, and `accesskey.CheckNodeID` takes `ng_`. Discovery for
  a gateway's key lists its `ng_` `node_id` and no `workspaces` (Changed, below); there
  is no member that names the key's kind. The fixture gateway key,
  `ak_f1xt0re00000000g`, its seed bytes 97 to 128, is in `keys.json`, among the
  published fixture keys every side refuses as its key and as a pin;
  `fixtures/enrolment/` has a gateway's request under it and the answer,
  `fixtures/configuration/gateway.json` a gateway key's discovery, with no `workspaces`,
  and `fixtures/invalid/configuration-gateway-workspaces.json` one that has them.
- The server document has `via`, `server.schema.json`: `url`, required, an `https`
  origin, `ca_file` and `certificate_sha256`, the gateway a keyed machine or a starter
  reaches the server through. With `via` set, Forager sends every request to the server,
  the enrolment, discovery, the registration and the outcome, to `via.url`'s origin with
  the target, the path and the query, unchanged, discovery's absolute `run.url` rebased
  on it too, and the gateway passes each answer back byte for byte, so each signature is
  the server's; `url` stays the server's, so records and texts name the real server. A
  `via` connection is TLS 1.3 alone, its chain always checked for `via.url`'s host name
  against the system's roots, or the authorities of `ca_file` in their place, with
  `certificate_sha256`, the SHA-256 of the certificate's DER SubjectPublicKeyInfo in
  standard base64 with padding, as a pin besides. `server.Config.Via`, a `*server.Via`,
  holds it; `Via.Check` refuses one Forager cannot send through, and `Via.Transport` is
  its transport, with no proxy of the environment. A `server.Client` whose `HTTP` sets a
  transport keeps that transport's `DialContext` under `via` and drops its
  `DialTLSContext` and `DialTLS`, which would skip the chain check and the pin. The
  gateway a request is relayed through sees the registration answer's run key, so `via`
  names a gateway trusted at least as much as the run's gateway.
  `accesskey.EnrolmentRequest.PostVia`
  sends an enrolment through it, with a client the caller builds from that transport,
  and verifies the answer as `Post` does. `fixtures/server/via.yaml` has one, and
  `fixtures/invalid/server-via-*` refused ones.
- Package `link` has the binding of a connection to a separate gateway, `BindWord` and
  `BindLine`, `QORY-BIND`, `BoundLine`, `BindingMessage` and `BindingLabel`, the TLS
  exporter label `EXPERIMENTAL-qory-link-binding`; `AnswerRequest`, the third line of a
  separate gateway's signed answer, the hash of the connection's exporter value, the
  method, the target and the body, and `AnswerRequestHash`, its SHA-256 holding
  everything before the body, which a body is written to as it arrives for the same
  line; and `RemotePathPrefix`, `/qory-link/`, and
  `RemoteDiscoveryPath`. `accesskey.LinkAnswerDomain`, `qory-link-answer-ed25519-v1`, is
  the domain line of a separate gateway's answers, `accesskey.Answer.Link` marks one,
  and `accesskey.PublicKey.VerifyAnswer` verifies an answer's signature under a public
  key.
- `fixtures/known-answers/through-gateway.json` holds, under the fixture keys, the run
  key of `run-key-payload.json` with its signed message and its signature, and the
  requests and answers of a run through a gateway, line by line with their signatures:
  the registration through a gateway and its answer, which carries that run key, the
  attach, signed under the fixture gateway key, and its answer, and the outcome and its
  answer. For a fixed exporter value, the 32 bytes counting up from 129, it holds the
  binding, the three lines the gateway signs under the fixture gateway key, the
  signature and the `QORY-BOUND` line, and one answer of the gateway on its link, a
  `202` with no body to the batch `fixtures/link/link-batch.json` posted to
  `/qory-link/events`, with the lines whose SHA-256 is its third line, its six lines
  under `qory-link-answer-ed25519-v1` and its signature. `go generate ./runkey` writes
  them, and the module's tests fail while they differ, or while the session's side and
  the gateway's make other bytes of them.
- The reference receiver serves a run through a gateway. `receiver.Handler` has `Nodes`,
  `Workspaces`, `Organisations` and `Gateways`, records by id: a `receiver.Node`, its
  workspace and its choice, `receiver.Direct`, `receiver.Default` or a named gateway; a
  `receiver.Workspace` and a `receiver.Organisation`, each with its default gateway; and
  a `receiver.Gateway`, its URL, the workspace or organisation it lives at and its
  access keys. `receiver.AccessKey` has `Node`, what the key belongs to, and a key with
  none is a separate node, which reports directly. It answers a gateway key's discovery
  with its `ng_` `node_id` and no `workspaces`, resolves each registration's gateway at
  the workspace and the organisation, with no operator level, in the run endpoint's
  order of refusals, and issues each run through a gateway its run key under the
  receiver's key, its `attach_by` by `attach_seconds`, `receiver.AttachWindow`, 600
  seconds, when it asks for none, and `receiver.AttachCeiling`, 3600 seconds, at most.
  It serves the attach and its refusals in order, accepts a run's reloads and batches
  from one node alone, a signed `404` and `409` `wrong_node` or `wrong_gateway`
  otherwise, takes the starter's outcome once per run, and carries it as the `end`
  member of every `2xx` to a batch of the run until the batch that carries the run's
  `dev.qory.run.exited`. A batch whose events are not all of one run is `400`
  `invalid_request`. The `RunConfiguration` hook is asked at the registration, at the
  attach and at each reload.

#### Changed

- The module is a core and three parts over it. The core, at the root, is `contracts`,
  `accesskey`, `receiver`, `policy`, `refusal`, `event`, `sink`, `server`, `program`,
  `runkey`, and `link`, which holds the names the parts agree on.
- Contract `v1` revision 1 is amended in place for a run's variables and a node that
  narrows the server's policy. `run-configuration.schema.json` has `variables`, at most
  128 names of `^[A-Za-z_][A-Za-z0-9_]{0,127}$` with string values without NUL,
  carriage return or line feed, and `security_policy` is optional: without it the
  node's policy is the run's. `events/run.policy_applied.schema.json` has `variables`
  and `node_policy`, and allows `url` and `run_configuration` beside `source` `config`
  or `none`. The README gains §Variables and the narrowing table in §The policy, and
  §The server reads that the launch spec's policy narrows a fetched policy.
  `fixtures/invalid/run-configuration-no-policy.json` is now
  `fixtures/run-configuration/no-policy.json`, `{"version": 1}`; the run configuration
  fixtures gain `variables.json`, and the invalid ones a variable that is no string and
  one with a line feed.
- The README is short. It lists Forager's four jobs: it records the session,
  enforces a policy, walls the agent in with the secrets kept outside, and reports to a
  server. It shows that `qory run` starts Forager, and where a run's policy comes
  from. `docs/` contains the rest, one page per topic.
- The docs and the contract's README name qory's `~/.config/qory/forager.yaml` and its
  `session`, `gateway` and `wall` sections: the machine's policy is `gateway.egress`, and
  the server `gateway.server`.
- Contract `v1` revision 1 is amended in place: §The descriptor has six parts,
  `secrets` among them, defines `title` and the bound on `runtime`, and describes
  `runtimes.json`.
- Contract `v1` revision 1 is amended in place again: §Images lists what `dockerd`
  starts among the programs in the system directories, and §The wall defines the
  daemon's environment, the owners and modes of `/run/qory` and the agent's docker
  configuration, and that a non-empty `DOCKER_CONFIG` of the run's takes the place of
  that configuration.
- `dev.qory.run.started` records `command` and `args` as the runtime prepared them, as
  Forager always did; `run.started.schema.json` and §Sequence now say so. For an
  interactive Claude Code whose API key is a placeholder, `command` is `/bin/sh` and
  `args` hold the script in the run directory, then `claude` and its arguments.
- Contract `v1` revision 1 is amended in place again: a runtime in §The runtime defines
  seven things, the secrets it declares among them, through `runtimes.Secrets` in Go;
  its preparation receives the variables the enclosure gets the placeholder value in,
  and may change the command and the arguments, so it may start the program through a
  script it writes into the run directory. §The descriptor describes Claude Code's
  approval of an API key and the script that pre-approves the placeholder value, and
  §Sequence's steps 6 and 7 list the script.
- Contract `v1` revision 1 is amended in place: Forager signs every request with an
  access key, an Ed25519 key, and verifies every answer under the server's key it pins.
  The server document has `url`, `access_key_id` and the pin `apiary_public_key`, and
  no secret; `gateway.Server` has the same members, and `AccessKey`, `InstanceID` and
  `InstanceName`, which `session.Server` and `session.Spec` had until a session spoke
  to a gateway alone (Session, Upgrading). Every request
  contains `X-Qory-Access-Key-Id`, `X-Qory-Instance-Id`, `X-Qory-Instance-Name` and
  `X-Qory-Signature-Ed25519`, over the request string of a GET or a POST. Every answer
  but a `401` is signed under the server's key and bound to the request's signature,
  and Forager reads its body and headers only once it verifies; during a run an
  answer that does not verify is retried. §The server defines the access key, nodes
  and instances, the pin, the request string, signed answers, the coded refusals and
  their order, and enrolment.
- Discovery lists `node_id` and `apiary_public_key`, each required, `workspaces` for a
  node's or a node pool's key, and `secrets` for an access key allowed stored secrets.
  `node_id` is the id of the access key's node, node pool or gateway,
  `^n[dpg]_[0-9a-hjkmnp-tv-z]{16}$`, and the `ng_` prefix alone says the key is a
  gateway's. `workspaces` holds ids of `ws_` and 16 lower-case Crockford base32
  characters, Qory Apiary's workspaces and not the directory a run works in: for a
  node's or a node pool's key exactly one, the workspace the node or node pool belongs
  to. A gateway's key has none: a gateway takes each run's workspace from the run's run
  key. A document of a node's or a node pool's key without `workspaces` or with two, or
  of a gateway's key with `workspaces`, is refused. `server.Configuration` has
  `Workspaces`.
- The registration's `interval_seconds` is the run's heartbeat interval, a whole number
  of seconds from 1 to 300, `gateway.Config.Heartbeat`, which the heartbeats tick at.
  `elapsed_seconds` counts from the session's discovery of its gateway's link.
  `dev.qory.run.exited`'s `reason` has `run_closed`.
- `fixtures/server/` and `fixtures/signed/` use the fixture access key and Ed25519.
  `fixtures/signed/` has `get-configuration-no-instance-id` and `-header-twice`,
  `batch-unknown-key` in place of `batch-wrong-key`, and
  `expect_code` for a coded refusal. `fixtures/invalid/` has
  `server-no-access-key-id`, `server-no-pin`, `server-secret-member` and
  `event-registered-interval-too-long` in place of `server-no-key`;
  `fixtures/configuration/with-secrets.json` is new; the configuration fixtures list
  `node_id` and `apiary_public_key`, and `workspaces` but for a gateway's key; and the
  `dev.qory.run.registered` of the recorded runs contains `workspace`, `node_id`,
  `instance_id` and `interval_seconds`. `fixtures/invalid/` has
  `configuration-no-workspaces`, `configuration-two-workspaces`,
  `event-registered-no-workspace` and `link-discovery-workspaces`, and the discovery
  known answer, its body, digest and signature, is recomputed.
- The contract is at `contracts/forager/v1`, and every `$id` and `dataschema` is
  `https://qory.dev/contracts/forager/v1/…`. `dev.qory.run.registered` and
  `dev.qory.run.started` contain `forager_version`; `dev.qory.run.exited`'s `reason` for a run whose end was
  not recorded is `gateway_lost`; and the refusal code of a mount that holds Forager's
  files is `mount_contains_forager_files`, `refusal.MountContainsForagerFiles`.
  `accesskey.UserAgent(version)` builds the `User-Agent` of every request to a server,
  `qory-forager/<version>`. The four batch fixtures under `fixtures/signed` are signed
  over their new bodies.
- Contract `v1` revision 1 is amended in place for the end of a session's run at the
  gateway. `dev.qory.run.started` has `opened_by`, required, whose one value is
  `session`, and requires `runtime`, `command`, `args`, `dir` and `interactive`.
  `forager_version` is the session's, and `host` is the agent's machine's.
  `dev.qory.run.exited`'s `reason` has `session_lost`, the session was silent,
  `batch_refused`, the gateway refused a batch from the run's session, and `stopped`,
  which the gateway writes, beside `timeout`, `interrupted`, `run_closed` and
  `gateway_lost`; when the gateway ends a session's run it writes the run's
  `dev.qory.run.exited`, and the
  session writes the session's, with the state and the reason of the gateway's `410`, in
  the session's record and never posted. `exit_code` is optional in the schema, and
  Forager writes it on every `dev.qory.run.exited`: `-1` with `gateway_lost` and in
  every `dev.qory.run.exited` the gateway writes for a session's run, `session_lost`
  included. `state` is required on every `dev.qory.run.exited`, `failed` with
  `gateway_lost`; the schema fixes `exit_code` to `-1` with `gateway_lost` when it is
  present. The README's events table, §The events and §Fixtures say so. Every
  `run.started` in the fixtures contains `opened_by`, and the four batches under
  `fixtures/signed` are signed over their new bodies. `fixtures/invalid/` has a
  `run.started` without `opened_by`, one whose `opened_by` is of no kind it names, and a
  session's without `command`.
- The server judges a run's liveness by its heartbeats' `time`, corrected by the run's
  clock offset, with a tolerance of 300 seconds and never later than their arrival, and
  a delivery id is never used again for other events.

### Gateway

#### Upgrading

- Package `gateway` exports `gateway.Start`, its `Config` and the `Gateway` it returns,
  with `Addr`, `LocalLink`, `Close` and `Wait`, and `String`, `Format`, `GoString` and
  `LogValue`, which never print a secret; `gateway.Resend`, its `ResendConfig`,
  `Delivery` and `ErrRunning`; and the types their fields need: `Server`, `TLS`,
  `Policy` with `Under`, `ReadPolicy`, `PolicyEgress`, `PolicyCredential`, `PolicyTool`,
  `Credential`, `Tool`, `Discovery` and `Image`. `Proxy`, `Decision`, `CA`,
  `ProxyCredential`, `ProxyTool`, `CredentialDefinition`, `HeldCredentials`,
  `ToolDefinition`, `ChosenTool`, `Tools`, `Listen`, `NewCA`, `ResolveCredentials`,
  `ChooseTools`, `CheckTools`, `ToolPlaceholders`, `StartTools` and `ToolSocketDirs` are
  removed: `gateway.Start` starts the one proxy every run shares, and for each run a
  session opens on its link resolves the credentials and starts the tools the run's
  policy selects among `gateway.Config`'s `Credentials` and `Tools`. A test in
  `internal/importrules` fails on any other export.
- `gateway.TLS` is `{CertFile, KeyFile}`, in place of `{Certificate, Key}`, and
  `gateway.Config` has `Listen` and `TLS`. `Start` with `Listen` empty serves the local
  link alone, as before, and refuses a `TLS` without a `Listen`.

#### Added

- `gateway.Config.Listen`, a separate gateway's one address, in place of its local link:
  a gateway with `Listen` serves the sessions of other machines alone, and makes no
  local link, in memory or on a socket, and no proxy listener on loopback; a session on
  the gateway's machine that dials its `LocalLink` gets "the gateway serves other
  machines on its address, and runs no sessions". Every connection is routed by its
  first bytes after the TLS handshake, served with ALPN `http/1.1`: one that opens with
  `QORY-BIND` is an edge's, the session's or its forwarder's, which the gateway binds to
  its TLS with its `QORY-BOUND` line, signed under its access key over the connection's
  TLS exporter value, and then serves the link, or, after `QORY-RELAY` and a run key,
  that run's proxy, with at most 2048 characters of run key; any other is the relay of
  the server's endpoints (below). It reads the edge's next line within the ten seconds
  of a preamble, each line at most 8 KiB, and closes a connection that sends neither in
  time unanswered.
- The one address verifies each request's run key, its one `Authorization: Bearer`,
  under the server's pin before it reads the request's body, in this order, from
  `gateway`: `400` `run_key_invalid`, its message "the gateway refused the run:
  run_key_invalid", for no single `Authorization` of the Bearer scheme or a value that
  is not a run key that verifies; `409` `run_key_expired`, past its `attach_by` plus a
  skew of 300 seconds by the gateway's clock, for a run the gateway holds nothing of,
  not open, not opening, not kept after its end and not recorded, a run key within the
  skew going on as one before `attach_by`, the server deciding its attach; and `409`
  `wrong_gateway`, its `gateway` not the `node_id` the gateway's discovery lists. Each
  `409`'s message is the line of the server's refusal of the attach,
  `attach <run.url>/<run_id>: <code> (status 409)`, `run.url` the server's. A run key
  that passes names the request's run: a run request or a reload of another `run_id` is
  `run_key_invalid`. The gateway verifies the run key on every request of the run and on
  every proxy connection, not only the first: once the gateway restarts with a server
  key out of its pin, a run whose run key that key signed gets `run_key_invalid` on its
  next request, and a new proxy connection of it is closed unanswered. On the run
  request the gateway attaches the run at the server under the gateway's access key,
  `server.Client.Attach`, with the tries of a registration, and writes the record's
  first event, `dev.qory.run.registered`, from the run key and the attach's answer; a
  refusal of the attach reaches the session with its code, its status and
  `from: apiary`. A run request for a run the gateway holds or is opening, live or
  ended, or holds a record of, is `409` `run_attached`, its message
  `attach <run.url>/<run_id>: run_attached (status 409)`. A gateway that stopped between
  the attach and marking the run's record `answered` leaves a record that holds
  `dev.qory.run.registered` alone, which the run request that comes again removes before
  the gateway attaches the run again; one that stopped after it keeps the record, and
  the run request that comes again is `409` `run_attached`; a gateway that cannot write
  `answered` answers the run request `500`, `run <id>: marking its record answered:
  <error>`; an attach that failed leaves nothing of the run, and the run request that
  comes again asks for the attach again. A run that was open at a gateway that stopped
  is over: the gateway that starts again answers its reloads and batches `410`
  `run_closed` and its run request `409` `run_attached`. A run the gateway let go of
  answers its later requests with the `410` of its end for 15 minutes after its record
  is flushed, and `run_closed` after, as long as the gateway still has the run's record.
  Every answer on a bound connection, a refusal and a `410` included, is signed under
  the gateway's access key, `X-Qory-Signature-Ed25519` over the six lines of a signed
  answer under `qory-link-answer-ed25519-v1`, its third line the hash of the
  connection's exporter value and the request, the body hashed as it arrives,
  `link.AnswerRequestHash`, with no copy of it kept. An answer of the server whose
  `X-Qory-Configuration` differs from the one in force makes the gateway read its
  discovery again and put it in force for every run. The gateway delivers each run's
  events toward the server under the gateway's access key, and fetches a reload of the
  run at the run endpoint, as a direct node's gateway does. A session's narrowing is
  accepted on the one address and narrows the run's policy, at its start and on each
  reload; it opens none of the gateway's addresses, which only the policy before it
  opens, when it enforces and names the host itself. Its `dev.qory.run.policy_applied`
  has the `source` of the policy it narrows, with the narrowed policy's `digest`, and
  `source` `config` for a narrowing of no policy.
- The one address bounds what a peer holds there before its run key is admitted. Every
  connection, the relay's among them, counts against at most 4096 such connections at
  once, 64 of one source, an IPv4 address or an IPv6 /64, and 256 of one IPv6 /48,
  until its run key is admitted: on its first request of the link answered `2xx` for
  its live run, a run request, a reload or a batch, or in its relay preamble of a live
  run. One more closes the oldest such connection whose run key has not verified, of
  its source when that is full, else of its /48, else of all, and is taken; when none
  can be closed, it is closed as it is accepted, unanswered. An admitted connection
  counts against none of them. On a bound connection a request of the link
  arrives whole, its body included, within 60 seconds, and its request line and fields
  within 16 KiB, the 4 KiB net/http allows past that aside: a longer head is net/http's
  `431`, unsigned. Every request goes through the run key's check, `OPTIONS *` among
  them, and one refused for its run key is answered once, with `Connection: close`,
  after the gateway reads at most 64 KiB of its body, which the refusal's signature
  covers, within 10 seconds; a body declared or sent longer, or one slower, closes the
  connection unanswered. Every answer other than a `2xx` to a request whose run key
  passed, a `409` or a `410` among them, carries `Connection: close`, and the gateway
  closes the connection after it. A request answered other than `2xx` whose body does
  not come whole within 10 seconds of the answer closes the connection unanswered.
- A separate gateway forgets a run it stops keeping, 15 minutes after its record is
  flushed, its run id and its record's flush error with it, so neither grows with the
  runs it has served. `Close`'s error keeps the first 16 such errors, in the order the
  runs were let go of, then those of the runs it still keeps, and counts any others in
  one line, "and <n> more runs' records could not be closed", or "and 1 more run's
  record could not be closed".
- A gateway ends a run with the outcome its starter gave when the server's signed `2xx`
  to a batch of the run carries `end`, a direct node's gateway and a separate gateway
  alike: the first `end` ends the run, code `stopped`, from `gateway`, and the gateway's
  `dev.qory.run.exited` of it has the outcome's `state` and `reason` and `exit_code`
  `-1`; an `end` `cancelled` with no reason gives the reason `stopped`. The gateway
  still numbers the run's last events and its `dev.qory.run.exited` and delivers them,
  and ignores any later `end`. The session's next request is the `410` `stopped` with
  that state and reason, its message "the run has ended: <state>, <words>": the reason's
  words, `no outcome given` for `stopped`, and any other reason with spaces for its
  underscores, "the run has ended: failed, checks failed" for `checks_failed`; with no
  reason, "the run has ended: <state>". A refused batch is `failed` with `batch_refused`
  in the gateway's record, as in the session's.
- `gateway.Delivery` has `ClosedReason`, the code of the gateway's `410` of the first
  run that ended at the gateway, in place of `Reason`, and `State` and `Reason`, how
  that run ended, the state and the reason of the gateway's `dev.qory.run.exited` of
  it; for a resend that completes the record, `failed` and `gateway_lost`.
  `Delivery.ClosedBy` is removed: it always said `gateway`.
- Each line the gateway reports of a run's end reads `run <id>: <what happened>; the run
  ends: <state>`: "its session sent nothing for 1m30s; the run ends: failed", or "the
  gateway refused a batch from the run's session, <why>; the run ends: failed". The
  server's signed `410` is "the server wants no more events of this run; the run goes
  on".
- A run's certificate authority keeps at most 1024 hosts' certificates, the least
  recently used going first.
- A run's end closes every tunnel of its proxy, at both ends, and the connections whose
  TLS the proxy ends, so no connection relays past the run.
- `gateway.Config.TLS`, the operator's certificate and key: the one address speaks TLS
  1.3 alone, and its exporter binds every connection of the link there. `Start` refuses
  a `Listen` that is not `host:port`; a `Listen` without `TLS`, "the gateway's address
  <address> needs TLS, a certificate and its key: every connection of the link there is
  bound to its TLS", or without a `Server`, "the gateway's address <address> needs a
  server and a gateway's access key: the gateway attaches each run there"; certificate
  and key files it cannot read or that do not match; and, once discovery is read, an
  access key whose node is not a gateway's, "the access key's node <node id> is not a
  gateway, ng_: the gateway's address <address> needs a gateway's access key".
- `gateway.Start` refuses a gateway's access key without an address: the access key's
  node <node id> is a gateway, ng_: a gateway without an address needs a node's access
  key, nd_ or np_.
- The discovery on the one address, `GET /qory-link/configuration`, lists every URL on
  the origin the session reached, by its `Host`, under `/qory-link/`, and
  `proxy.address` that same address.
- The proxy of every run served through the one address is guarded, whatever its wall:
  the machine's addresses are refused unless the policy's allow list names the host, as
  for a walled run.
- `gateway.Delivery.NotOpened` says a resend to a server sent nothing, and left the
  record as it is, since the run never opened at that server: its registration was
  refused, or it had no server. With no server it is never set: the resend completes
  every record, and leaves one that holds no event as it is, with no error. `gateway.ResendNotOpened` and `gateway.ResendNoServer` are the lines the
  resend reports then, which a caller that reports `NotOpened` itself may leave out,
  and `gateway.ResendTorn` the one for lines of the record that are not whole events,
  a format of their count and the record's path. `gateway.Delivery.Stopped` says the
  server answered a signed `410` and wants no more events of the run: during the run,
  so the resend sent nothing, or during the resend, with `Sent` what the server
  accepted before it and `Undelivered` what was not sent, which stays in the record's
  `events.jsonl`, none under `undelivered/`.
- A connection to the one address that does not open with the binding is the relay's:
  HTTP/1.1, for a keyed machine or a starter whose server document holds `via`. The
  relay forwards four endpoints alone to the origin of the gateway's server document,
  with the target unchanged, the path it matched, which holds no escaped byte, and a
  discovery's query as it came, in origin form when it came in absolute form: the
  enrolment, `POST /.well-known/qory-enrolment`; discovery,
  `GET /.well-known/qory-configuration`; a registration, a `POST` to the path of the
  `run.url` of the gateway's discovery; and an outcome, a `POST` to that path, a slash,
  a run's id and `/outcome`. It drops the fields of one connection, those its
  `Connection` names among them, and the fields that name a source, `X-Forwarded-For`,
  `Forwarded` and `X-Real-IP`, asks for no compression, and passes the server's answer
  back byte for byte, its status and its fields but those of one connection, so each
  request's signature and each answer's stay the server's. It relays nothing else, the
  attach above all, and answers none of them itself. Its limits, each answered by the
  relay itself with no body, in this order: `429` past 60 requests a minute from one
  source, in bursts of at most 20, or past 240 a minute from one IPv6 /48, in bursts of
  at most 80; `404` a path other than the four; `405` one of the four paths, its escapes
  decoded, with another method; `404` one of the four with its method, but a path with
  an escaped byte or a query on a `POST`; `413` a body over 16 KiB for the enrolment,
  64 KiB for a registration or 4 KiB for an outcome; `503` 64 requests
  with the server already; `502` the server not reached, or its answer over 1 MiB; and
  `504` no answer from the server within 10 seconds. A source is the connection's IPv4
  address or IPv6 /64, never a field the request carries, and the relay lets go of one
  idle for 20 seconds, the time its burst takes to come back whole, at its sweep every
  20 seconds. The relay follows at most 65,536 sources; a new one past that lets go of
  the one idle longest. Of one IPv6 /48 it follows at most 256 sources; a new one past
  that lets go of that /48's source idle longest. A connection of the relay reads a
  request whole, its body included, within 30 seconds, and writes its answer within 30
  seconds, or is closed; a request's line and fields are within 16 KiB, the 4 KiB
  net/http allows past that aside, and a longer head is net/http's `431`, which counts
  toward no rate.
- A separate gateway's calls to the server, the attach and the relay among them, use
  the proxy of the environment, `HTTPS_PROXY` and `NO_PROXY`, `HTTP_PROXY` never, since
  a server over http is on loopback, which Go never proxies: a proxy that ends their TLS
  with a certificate the gateway's machine trusts sees the run keys they carry.
- `gateway.Config.Discovered`, when not nil, is called once the server's signed
  configuration document is read and verified, before `gateway.Start` returns, with a
  `gateway.Discovery`: the access key's `node_id`, `NodeID`, and whether the document
  lists `secrets`; an error it returns is no gateway.

#### Changed

- A run request whose session gives up waiting for its run answer, ten seconds, opens
  no run: once its connection goes, the gateway asks Qory Apiary nothing more for it,
  its registration among it, and removes what it recorded of the run, so the same
  `run_id` sent again opens the run instead of `run_id_used`. Within 150 seconds of its
  `time`, with
  every member of the registration but `time` the same, the gateway sends the server
  the same registration bytes again, which a server that accepted them answers the
  same; after that, or with other labels or another `about`, the server answers
  `run_id_used`. Before,
  the run opened and ended `session_lost` after three heartbeat intervals. A session
  that goes while the run answer is on its way may still leave such a run.
- The gateway is `gateway`, over `gateway/internal/{proxy,credential,tool}`.
- The organization of the run's certificate authority is
  `Forager gateway, one run only`. The gateway's `403` for a link-local address or the
  machine's address reads "qory: egress to <host>:<port> denied by the gateway:
  link-local addresses are never reached through it, and the gateway's machine only for
  a host the policy's allow list names", and for an ambiguous path "qory: <method>
  <host><path> denied by the gateway: the path could be read two ways".
- The proxy answers a host's `101 Switching Protocols` to a request that asked for no
  upgrade with `502`, `upstream: the host answered 101 Switching Protocols to a request
  that asked for no upgrade`, and closes the host's connection and the client's.
- The proxy refuses a request to a host that is not a name of ASCII letters, digits,
  hyphens and dots, or an IP address in canonical form, whatever the mode, with the rule
  `wall:host-form` and a `403` that reads "qory: egress to "<host>":<port> denied by the
  gateway: the host is neither a name of ASCII letters, digits, hyphens and dots nor an
  IP address in canonical form". It decides a name lower-case and without a trailing
  dot, and an IPv6 address lower-case.
- The gateway resolves a host name exactly as decided, with no search domain added: a
  name of one label is reached at the addresses the hosts file gives it, and any other
  name only as it is written.
- The proxy refuses a request to an IPv6 address in `::/96` (except `::1`),
  `::ffff:0:0/96`, `::ffff:0:0:0/96` or `64:ff9b::/96`, whatever the mode, with the rule
  `wall:host-form`.
- The wall judges an IPv6 address with a zone by the address alone.
- The wall also judges an address in `::/96` (other than `::1` and `::`),
  `::ffff:0:0:0/96` or `64:ff9b::/96` by the IPv4 address in its last 32 bits.

#### Fixed

- `gateway.Resend` reads on past a line of `events.jsonl` that holds no whole event, a
  write the gateway did not finish, on a full disk: it skips those bytes, and keeps and
  sends every event the gateway wrote after them, one the next write put on the same
  line too, the object that ends the line, never one inside the bytes before it. When
  those bytes are themselves exactly one whole event, a write that lost its newline
  alone, it is kept too. A whole event numbered at or below the one before it is
  skipped. Before, it cut the file at that line, and every event after it was lost. A
  last line without its newline that is a whole event is kept, and gets its newline
  before `gateway_lost` follows it; any other is cut off, as before. The resend
  reports "<n> lines of <file> are not whole events and are not sent". `gateway_lost`
  is numbered after the highest sequence of the whole events or of `delivered.log`,
  since an event whose line was not finished may have reached the server whole, and the
  file is changed only when `gateway_lost` is added.
- `gateway.Resend` to a server sends nothing of a record with no
  `dev.qory.run.registered`, no `delivered.log` and no `dev.qory.run.started`, of a run
  that never opened there. Nothing is added to its `events.jsonl`, the `Delivery` says
  `NotOpened`, nothing sent, and the resend reports "the run never opened at the
  server; nothing is sent". Before, its ping and events were posted, which reported a
  run that never opened. The same holds of a record with neither mark and a
  `dev.qory.run.started`, of a run that had no server, sent to a server: it never
  opened there, and the resend reports "the run had no server; nothing is sent".
  Before, its events were posted without a ping. A record with a
  `dev.qory.run.registered` or a `delivered.log` is sent. With no server, the resend
  completes every record as any other, without a word, and leaves one that holds no
  event as it is, with no error.
- Of a policy's path rules, the one for the most specific host pattern that matches
  applies: an exact host before a wildcard, a longer suffix before a shorter.
- `gateway.Policy.Under` keeps each side's path rules apart, as beside a server's
  policy: a request to a host either side holds to paths must match an entry of each
  side that lists it, and the run's mode decides a miss.

### Wall

#### Upgrading

- In an image with nested Docker, `dockerd` runs with `/usr/local/sbin`,
  `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin` as its whole `PATH`, so
  these directories contain the programs it starts, `containerd`, `runc` and `iptables`
  among them. Of the run's environment it gets the proxy and, when the run has one, the
  run's certificate bundle. `docker:dind` needs no change.
- A link at `/run/qory` or `/run/qory/docker` in an image with nested Docker stops the
  run when the wall writes the agent's docker configuration there, which it does
  whenever the run sets no `DOCKER_CONFIG` or an empty one. `wall.Nest` followed it
  before.
- A wall with nested Docker needs the docker command and Docker Engine 28 or later;
  another engine is refused before anything is made.

#### Added

- `wall.Engined` is a wall whose enclosures are containers of an engine; its `Engine` is a
  `wall.Engine`: the adapter, `docker` whichever command it runs, the command, absolute
  when found in PATH, the variables that select the engine, `DOCKER_HOST`,
  `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY`,
  `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `CONTAINERD_ADDRESS` and
  `CONTAINERD_NAMESPACE`, a password in an address left out and an address that cannot be
  read left out whole, `Pinned`, and the engine's id, `info --format {{.ID}}`, when it
  gives one. `Pinned` follows the variables the command reads. For the command named
  podman, it is true when `CONTAINER_HOST` or `CONTAINER_CONNECTION` is set and recorded.
  For any other command, it is true when `DOCKER_HOST` or `DOCKER_CONTEXT` is set and
  recorded; with neither set, it pins the context the command shows, `context show`, and
  `DOCKER_CONFIG`, else `~/.docker`, and a command whose `context show` fails is unpinned.
  A variable of the other kind stays recorded and never makes `Pinned` true. An address
  that cannot be read leaves the selection unpinned, and then neither the context nor the
  id is asked. Every engine command of `wall.Docker`'s, and the agent's container, then
  runs with the recorded selection in place of Forager's; with an address left out, with
  Forager's environment. `EngineID` asks the engine's id again through the recorded
  selection; a run whose engine gave none as it started asks once the enclosure is
  prepared, and records the answer. A walled run's registry entry records the engine.
  `wall.RunContainersExist` asks the engine's id again, when one is recorded, and then
  lists a run's containers with `ps --all --quiet --filter label=dev.qory.run=<id>`,
  with the recorded variables in place of Forager's. It asks a command other than podman
  by its id, through its pinned selection, and refuses one recorded without an id, since
  podman installed under another name reads no `DOCKER_HOST` and every Docker engine gives
  an id; it asks the command named podman by its pinned selection when it gave no id, and
  refuses one recorded with neither.
- `wall.Binder` is a wall, or an enclosure, that binds extra files and directories of
  this machine, beyond the launch's mounts; `Binds` lists them as `wall.Bind` values, a
  `Pattern` for a directory the enclosure makes later. `wall.Docker` lists its helper
  and the pattern `wall.TempDirs()` before it prepares an enclosure; its enclosure lists
  the helper, the hook socket's directory and the private directory that holds the run's
  environment files and, with a CA, the `ca-bundle.pem` it binds, which it makes when
  it lists them. The session lists a wall's binds in the registry when the run starts,
  with the pattern of the runs' socket directories, and the enclosure's just before it
  binds them. A place that lies inside a writable directory another run's wall binds
  is `mount_shared_with_run`.

#### Changed

- The wall is `wall`.
- Behind a wall, the enclosure binds the outermost of the places a run lists, the
  mounts and the workspace, each once: a place inside another one of the same mode is
  reached through the outer one. The workspace is the working directory inside, through
  the mount that holds it, and is bound at the same path as on the machine, writable,
  only when no mount holds it. `wall.Docker` binds `Launch.Mounts` and passes
  `Launch.Dir` as `--workdir`, and refuses a launch whose `Dir` no mount's path holds.
- With nested Docker, the wall's inside network has an IPv6 subnet in Docker's isolated
  gateway mode, and its relay listens on its address in it.

#### Fixed

- In an enclosure with nested Docker, the agent's `docker` command reads its
  configuration, so the containers it starts get the proxy. `wall.Nest` made `/run/qory`
  root's with mode 0700, which the agent's user could not pass through: the command
  printed `WARNING: Error loading config file: open /run/qory/docker/config.json:
  permission denied`, and its containers reached nothing. `/run/qory` is now root's with
  mode 0755, whatever the umask, and a `/run/qory` already in the image is set to the
  same owner and mode; `/run/qory/docker` and its `config.json` stay the agent's, 0700
  and 0600, now also whatever the umask or the image made them, and the file is written
  anew. A link where either directory goes is refused. An image that makes `/run/qory`
  0755 to work around this may keep doing so.
- `wall.Nest` started `dockerd` with the run's environment, so the daemon looked for
  `containerd`, `runc` and `iptables` on the run's `PATH`, which may list a directory of
  the workspace, and ran what it found there as the enclosure's root; `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `XTABLES_LIBDIR` and the `DOCKER_` variables reached it the same
  way. The daemon now runs with the system directories as its `PATH`, the proxy
  variables for its pulls and, when the run has a bundle, `SSL_CERT_FILE` pointing at
  it, and with nothing else; the agent keeps the run's environment. The conformance
  suite puts programs of these names first on the run's `PATH`, in the workspace, and
  requires that none of them runs.
- A run that sets `DOCKER_CONFIG` to an empty string gets the agent's docker
  configuration: `wall.Nest` added `DOCKER_CONFIG=/run/qory/docker` after the empty
  entry, the agent's `docker` command read the empty one as unset, and the containers it
  started got no proxy. The agent's environment now contains one `DOCKER_CONFIG`, the
  wall's, when the run's is unset or empty; a non-empty one stays as it is.
- The engine ran the agent's image's health check in the relay's container, as the
  relay's user, where it could read the run's proxy secret from the relay's environment
  and reach what the relay reaches. `wall.Docker` now creates the relay and the agent's
  container with `--no-healthcheck`.
- Without nested Docker, `wall.Docker` creates the inside network with no IPv6 subnet,
  and the agent's container starts with no IPv6 address but loopback's `::1`.
- The relay listened on every address of its container, so whatever reached its address
  on its ordinary network, another container of the engine or a process of the machine,
  had its connections forwarded to the proxy opened with the run's proxy secret. The
  relay now listens on its address on the wall's inside network alone: `wall.Docker`
  gives it that network's subnets in `QORY_RELAY_INSIDE`, and `wall.Relay` refuses to
  start when the variable names none, or a subnet that holds no address of the relay's,
  or several. `wall.Relay` takes a connection only from an address in those subnets.

### Session

#### Upgrading

- A session speaks to a gateway alone, over the gateway's link. `session.Spec` gains
  `Gateway`, an interface: `session.LocalGateway(l link.Local)` from the link
  `(*gateway.Gateway).LocalLink()` hands out, or a `session.RemoteGateway` (Added,
  below), and a `session.Gateway` prints and logs by its socket or, behind a separate
  gateway, the URL its run key names, never the run key. A spec without one, a nil
  `Gateway`, is no run. `Spec.Policy`, `Server`, `Local`, `AccessKey`, `InstanceID`,
  `InstanceName`, `Discovered`, `Credentials`, `Tools`, `Events`, `Heartbeat` and
  `ProxyBind` are removed, with `session.Policy`, `PolicyEgress`, `PolicyCredential`,
  `PolicyTool`, `Credential`, `Tool`, `Server`, `Discovery`, `ReadPolicy`,
  `(*Policy).Under`: the policy, the credentials, the tools and the server are
  `gateway.Config`'s, the stream that follows every event is `gateway.Config.Events`,
  the heartbeat interval is `gateway.Config.Heartbeat`, which the link's discovery
  announces, and the resend of the run's stream is the gateway's, `gateway.Resend`. What
  the entries below say of these members holds of the gateway's.
- `session.Resend` sends a run's record again to the separate gateway the run spoke to
  (Added, below). `ResendSpec` has `Gateway`, the run's `session.RemoteGateway`, `Dir`,
  `ForagerVersion` and `Report`, and no `Server`, `Wall` or `RunnerVersion`: a record on
  one machine is `gateway.Resend`'s, and what a wall left is the caller's to remove,
  `(*wall.Docker).Reap`. `Resend` returns a `ResendResult` value with `Sent`,
  `Undelivered`, `RunClosed`, `ClosedReason`, `State`, `Reason` and `NotOpened`, and no
  `RunID`, `Closed` or `Reaped`: the session completes no record.
- `session.Result.ClosedBy` and `session.ResendResult.ClosedBy` are removed: with
  Forager's gateway they always said `gateway`. `ResendResult.ClosedReason` is the code
  of the gateway's `410`, which `ResendResult.Reason` held before, and
  `ResendResult.Reason` is now the reason of how the run ended, as `Result.Reason` is.
- The session's record is `session.jsonl` and `output.log` in the run directory; the
  gateway writes the run's numbered stream, `events.jsonl`, and its delivery state
  toward the server. Behind a separate gateway, the session's run directory on the
  session's machine also holds `delivered.log`, what the gateway accepted of
  `session.jsonl` by the session's sequence, and `stopped` when the gateway ended the
  run; `undelivered/`, the session's batches the gateway did not accept; and
  `separate-gateway`, an empty file, `session.GatewayMark`, the mark of a session's
  record behind a separate gateway. None holds the run key. `Result.Undelivered` counts
  the session's events the gateway did not accept.
- A refusal the gateway or the server answers the run request with is a
  `*session.Refusal` with `From`, `gateway` or `apiary`, whose `Error` is the refusal's
  `message`, the text the run always returned; the gateway's `wall_required` is the
  error a run without a wall always had, word for word. A run the gateway could not open
  for a reason without a code is the error its answer's `message` says, word for word.
  `server.LinkRefusal` has `Message`, and the link's client sets a refusal's
  `accesskey.Refusal.Text` from it.
- A runtime name is a lower-case letter and then up to 63 lower-case letters, digits
  and dashes: `catalog.Lookup` refuses a longer name, `runtimetest.Conforms` fails a
  runtime that has one, and the descriptor schema holds `runtime` to the same bound.
- `session.Spec.Env` is what the run inherits. The values the harness computes itself go in
  `LaunchFixed`, the values its author wrote as defaults in `LaunchDefaults`, the run's
  variables, `--env`, in `Variables.Run`, and the machine's, `wall.env`, in
  `Variables.Machine`, so the session tells each source apart and applies the highest
  that sets a name. `HarnessHome` is the harness's home as the agent sees it, an
  absolute path, and the session sets `QORY_HARNESS_HOME` to it. `OnVariables` receives
  each name, its source and the values that lost, once the variables are resolved and
  before the agent starts.
- A walled run refuses to pass into the enclosure a `QORY_` variable other than
  `QORY_RUN_ID` and `QORY_RUN_SOCKET`, or a variable a credential's `Env` names, with
  `variable_reserved`, whether it comes from `Env`, `LaunchFixed`, `LaunchDefaults`,
  `Variables.Run` or `Variables.Machine`. Any run refuses a value from any of them for a
  placeholder, `placeholder_conflict`. Both are checked before the variables are
  resolved. Behind a wall, every variable the runtime declares or reserves that neither
  a placeholder, a source nor the runtime's preparation sets is in the enclosure's
  environment as an empty value, for Claude Code `ANTHROPIC_API_KEY`,
  `CLAUDE_CODE_OAUTH_TOKEN` and `ANTHROPIC_AUTH_TOKEN`: a value the run passes for one
  reaches the runtime as before.
- With a server whose run configuration has a `security_policy`, `Spec.Policy` narrows
  it, where Forager ignored it before, so a caller may pass its policy beside a server.
- The runtime prepares the launch before the tools start, since the names it sets are
  among Forager's fixed names when the variables are resolved.
- Without a wall on one machine, the agent's proxy URL carries a password,
  `http://qory:<password>@127.0.0.1:<port>`, where it was the forwarder's address alone.
  The session makes, holds and checks the password as behind a separate gateway (Added,
  `session.RemoteGateway`), and the forwarder closes a connection whose first request
  does not carry it unanswered, before anything reaches the gateway's proxy, so a
  process of another user that reaches the port reaches nothing. Without a wall, here
  and behind a separate gateway, a connection to the forwarder carries one request, a
  `CONNECT` and its tunnel or one plain HTTP request and its reply, which the forwarder
  passes on with `Connection: close`, or with `Connection: Upgrade` when it asks for an
  upgrade, a `101` reply making the connection a tunnel, so each request's password is
  checked and taken off before the request is passed on. A program that sends
  its proxy URL's user name and password as `Proxy-Authorization`, and opens a new
  connection after a reply with `Connection: close`, reaches the proxy as before.
- Without a wall, the forwarder checks the request line of each request the password
  lets in, and itself answers one it refuses with a `400`, `Connection: close`, before
  anything reaches the gateway's proxy: `the proxy takes HTTP/1.0 or HTTP/1.1` for a
  line that is not a method, a target and `HTTP/1.0` or `HTTP/1.1`, each after a single
  space; `CONNECT takes host:port` for a `CONNECT` whose target is not `host:port` with
  a port from 1 to 65535; and `the proxy takes an absolute-form request target` for any
  other method without an absolute-form target. It reads the proxy's reply head to an
  upgrade up to 64 KiB, and closes the connection at the first byte the agent sends
  before the reply to an upgrade. At most 128 connections at once wait to show the
  password or the hop line; one more closes the one that has waited longest.

#### Added

- `session.RemoteGateway{RunKey}`, a separate gateway on a separate machine, by the
  run's run key, the one Qory Apiary answered the run's registration with, which the
  caller passes from `QORY_RUN_KEY`, `session.EnvRunKey`; the session reads no variable
  itself. It reads the run key as a runner does, unverified, `runkey.Parse`: its
  `gateway_url` is the one address the run key is ever sent to, and its
  `gateway_public_key` the keys the gateway must prove it holds. A run key it cannot
  read is no run, "QORY_RUN_KEY is not a run key: " and the part that is wrong, never
  the run key; the run's id is the run key's `run_id`, and a `Spec.RunID` that is
  another is no run, "the run id <run id> is not the one QORY_RUN_KEY names, <its run
  id>". The session reaches the gateway's one address over TLS 1.3 alone, verifies the
  chain for the host name of `gateway_url` against the system's roots, and on every
  connection, the link's and the proxy's, sends `QORY-BIND` and sends the run key only
  once the gateway's `QORY-BOUND` proves, over the connection's TLS exporter value, that
  it holds a key the run key names. A gateway that fails the proof is "the gateway at
  <url> could not prove it holds a key the run key names", and an answer under a key the
  run key does not name, or under none, "the gateway at <url> answered under a key the
  run key does not name", a `*server.GatewayKeyError` whose `Unproven` tells the two
  apart: before the run starts the run does not start with that text, and once it runs
  such an answer is no answer, and nothing of it is applied. A `RemoteGateway` holds no
  access key, and prints as the URL its run key names, `(no run key)` or
  `(not a run key)`, never the run key. The discovery's proxy is the gateway's one
  address; the run request carries no labels, no `about` and no narrowing, the run's
  labels and what it is about being the starter's registration's, so `Spec.Labels` and
  `Spec.About` are neither sent nor reported there; the run answer has no labels and no
  proxy secret, and the session's `dev.qory.run.started` has no labels and no `about`.
  The gateway's refusals of the run key, `400` `run_key_invalid`, and `409`
  `wrong_gateway`, `run_key_expired` and `run_attached`, return a `*session.Refusal`
  with the gateway's message as its text. Agent traffic goes through the session's
  forwarder to the gateway's one address over TLS, each connection bound and opened with
  `QORY-RELAY` and the run key. Without a wall the agent's proxy URL is the forwarder on
  loopback, `http://qory:<password>@127.0.0.1:<port>`, the password a secret the session
  makes for the run's forwarder alone, 32 bytes from the system's random source in
  base64url, which lives as long as the run and is never logged or recorded: the first
  request of every connection must carry it in its one `Proxy-Authorization`, Basic, the
  user name ignored, compared in constant time. The forwarder reads at most 16 KiB of
  that request's head, 8 KiB a line and 100 lines, before its password, takes the header
  off, and closes a connection without it, or with a longer head, unanswered, before
  anything reaches the gateway. Behind a wall the relay opens every connection with
  `QORY-RELAY` and a hop secret of the run's forwarder alone, 256 bits from the system's
  random source, `wall.Launch.ProxyToken`, which the forwarder compares in constant time
  and takes off, closing a connection without it unanswered. The run key is in no file
  and no agent's environment: the session takes `QORY_RUN_KEY` out of every agent's
  environment, the one it inherits among them. On one machine an unwalled agent's proxy
  URL carries a password of the run's forwarder as well, made and checked the same way
  (Upgrading, above).
- `session.Resend(ctx, session.ResendSpec)` sends a separate gateway what a run's
  session did not deliver to it, from the run directory on the session's machine,
  through the run's `RemoteGateway` with its run key, which the caller passes from
  `QORY_RUN_KEY`, since the run directory never holds it. Every event of `session.jsonl`
  the link takes that `delivered.log` does not name is posted in order, in the link's
  batches, until the gateway accepts it or the context ends, and what it does not accept
  is under `undelivered/` again, unless the gateway ended the run; the events the
  session records only in the session's record are not sent. A record that owes nothing
  is sent nothing, with no request and no run key needed, and the result is the zero
  `ResendResult`. A record with no `delivered.log`, of a run that never opened at the
  gateway, a run refused at its run request say, is `NotOpened`, left as it is and sent
  nothing, with no request. A record that owes something is refused before any request
  without a run key, "resend <dir>: the run key is needed to send to its gateway; set
  QORY_RUN_KEY", with one it cannot read, "QORY_RUN_KEY is not a run key: " and the part
  that is wrong, and with the run key of another run, "resend <dir>: QORY_RUN_KEY names
  the run <run id>, not this one". A run the gateway has ended answers with its `410`:
  `RunClosed`, with `ClosedReason`, and nothing more is sent. Once something was sent,
  `State` and `Reason` say how the run ended where that is known: the state and the
  reason the gateway's `410` says, as the session records them, else those of the
  record's `dev.qory.run.exited`. The `dev.qory.run.exited` the session posted is sent
  again; the one it records after the gateway ended the run is the session's alone, and
  is never sent: `delivered.log` says `stopped` before it, whether the `410` answered a
  batch or a reload. A refusal of the run key the gateway passes on, `400`
  `run_key_invalid`, or `409` `wrong_gateway`, `run_key_expired` or `run_attached`, at
  the discovery or at a batch, is a `*session.Refusal` from `gateway`, its code, status
  and text the gateway's, and stops the resend with the events left under
  `undelivered/`; so does a `401` `unauthorized`, which the gateway does not send, so a
  resend never sends again into one. Any other refusal of a batch is sent again. The
  record is never completed: the gateway writes the end of a run whose session was lost.
  A record its session holds is `session.ErrRunning`, and a directory with
  `events.jsonl` is a gateway's record. After a gateway restart, the gateway's resend
  completes the run `gateway_lost`.
- `session.BehindGateway(dir)` reports whether a run directory holds a session's record
  behind a separate gateway, which `session.Resend` sends: whether it holds
  `separate-gateway`, `session.GatewayMark`, as a regular file, not followed if it is a
  symbolic link, whatever else it holds and wherever the directory is; an error other
  than a missing name is returned. The session writes the mark, an empty file, as it
  creates `session.jsonl` behind a separate gateway, and no other writer of a run
  directory writes it.
- `Result.RunClosed` and `Result.ClosedReason`: a run the gateway closed, by a `410` on
  the gateway's link or the gateway's `400` to a batch, says with what code,
  `run_closed`, `stopped`, `session_lost` or `batch_refused`. The runtime is stopped as
  at its time limit, and the session's record has `dev.qory.run.exited` with the state
  and the reason the `410` says, such as `cancelled` and `no_longer_needed`, and the
  runtime's exit status: `batch_refused` as the reason after a refused batch, and
  `failed` with the code as the reason when the `410` carries no state, or one the
  schema refuses. A run the gateway closed before its runtime started is a
  `*session.Refusal` with the code, status `410` and the text
  `the run did not start: it has ended already`, and records `dev.qory.run.refused` as
  before.
- `Result.State` and `Result.Reason` say how the run ended, as the session's
  `dev.qory.run.exited` does. A runtime that exits by itself is decided by its exit,
  `succeeded` on 0 and `failed` otherwise, with no reason. Once the runtime has exited,
  the caller's context ending does not cut the record short: `dev.qory.run.exited` is
  still written and posted, and `Run` returns after it, within its bounds. A run whose
  caller's context had ended when the runtime's exit was observed, a Ctrl-C or a signal
  to the caller, is `cancelled` with `interrupted`, in the record, on the link and in
  the result, with the runtime's `exit_code` and `signal`, whatever they are. At the
  time limit the run is `cancelled` with `timeout`, `Result.TimedOut`, when the
  session's stop signal reached the runtime before its exit was observed; a runtime that
  exited by itself before it is decided by its exit, whatever its status. A runtime that
  exits 0 at the session's stop, at the context's end or at the limit, has exited 0:
  `session.Run` records its `dev.qory.run.exited` and returns its result, where it
  returned the context's error and recorded no `dev.qory.run.exited`.
  `Result.Cancelled`, beside `Result.TimedOut`, says the caller's context had ended when
  the session observed the runtime's exit, whoever stopped the runtime; a context that
  ends after the exit, while the sinks close, leaves it false, as do the time limit,
  `Result.TimedOut`, a run the gateway closed first, `Result.RunClosed`, and a signal
  from elsewhere: it is never true with either. When it is true, `dev.qory.run.exited`
  is `cancelled` with `interrupted`.
- The session fetches the run's configuration from the gateway again whenever the
  gateway's answers carry a new run-configuration digest, and records it in another
  `dev.qory.run.policy_applied`.
- A run configuration's `variables` reach the agent's process: for each name an object
  with its string `value`, as the server resolved it. An attribute beside `value` is
  ignored. For each name the run takes the value of the highest source that sets it: the
  fixed names, those the session, the proxy, the wall, the runtime's preparation and the
  placeholders set and the values the harness computes; then the server's; the run's;
  the machine's; the harness's written defaults; and what the run inherits. The deny
  list, which is `denied-variables.json`, the runtime's `denies` and `Variables.Deny`,
  matched regardless of case with `*` for any run of characters, leaves out a value of
  the server, the run, the machine or the harness's defaults; its built-in entries leave
  out a value the harness computes too. The server's value of a variable the runtime
  declares or reserves, or of one a credential is read from, is left out. A run without
  a wall takes none of the server's variables unless `Variables.Unwalled` is `accept`;
  the run's variables apply with or without a wall. A value that loses is left out and
  the run starts. The variables are fixed when the run starts. Tools, the relay, the
  agent's Docker daemon and the wall's `docker` command keep their environment.
- `runtimes.Secrets` is the optional interface of a runtime that declares the secrets it
  needs; a descriptor's runtime implements it. `wall.Setter` is the optional interface
  of a wall that sets variables in the enclosure itself, and `wall.Docker` implements
  it.
- A runtime descriptor defines the secrets the runtime needs, under an optional
  `secrets`: `declares`, each secret with its id, title, variable, exact hosts, optional
  paths and scheme; `one_of`, groups of declarations of which the runtime needs at most
  one, and exactly one of a required group; `reserves`; `denies`; and
  `credential_files`. Behind a wall, a declared or reserved variable that nothing sets
  goes in empty. It also has an optional `title`. `auth.schema.json` defines the
  scheme, `bearer`, `header` or `basic`. Forager checks the secrets when it reads a
  descriptor.
- The Claude Code descriptor declares its model credential: `ANTHROPIC_API_KEY`, set as
  `x-api-key`, or `CLAUDE_CODE_OAUTH_TOKEN`, set as a bearer, on `api.anthropic.com`
  under `/v1/`, one of the two required. It reserves `ANTHROPIC_AUTH_TOKEN`, denies the
  variables that move its requests, credential, shell, settings or TLS trust, and lists
  `~/.claude/.credentials.json`.
- A runtime declares its secrets in Go through `runtimes.Secrets`, an optional interface
  checked by type assertion, whose `Secrets` method returns `runtimes.Declarations`: the
  declarations, the `one_of` groups, and the reserved, denied and credential-file lists
  of a descriptor's `secrets`. A described runtime implements it with a copy of its
  descriptor's section, empty when the descriptor has none; a runtime without it
  declares nothing. `runtimes.Declaration`, `runtimes.Group` and `runtimes.Auth` are the
  parts.
- `runtimes.Attach` has `Placeholders`: behind a wall, the variables the enclosure gets
  the placeholder value in, a credential's and a tool's. `runtimes.Placeholder` is that
  value.
- Interactive Claude Code runs with an API key behind a wall. On a pseudo-terminal,
  Claude Code waits for a person to approve the key in `ANTHROPIC_API_KEY` unless its
  configuration lists the key's last 20 characters under
  `customApiKeyResponses.approved`. When the session is interactive and
  `ANTHROPIC_API_KEY` is a placeholder of the run, the `claude-settings` installer
  writes `approve-key.sh` into the run directory and starts Claude Code through it with
  `/bin/sh`, which such an image contains: the script adds the placeholder value's
  entry, `utside-the-enclosure`, to `~/.claude.json`, or to the file Claude Code reads
  in its place, inside the enclosure, and then starts Claude Code. A missing file
  becomes one with the entry alone, mode 0600; an empty one gets the entry and keeps its
  mode. A JSON object without `customApiKeyResponses` gets the entry as its first
  member, and keeps every member and the bytes before and after its opening brace,
  ending in one newline. Any other file, and a path that is neither a regular file nor
  missing, stays as it is. The script writes to a temporary file beside the
  configuration first and copies it over, through a link when the configuration is one;
  whatever fails, the configuration keeps its content and Claude Code starts. The OAuth
  credential, and every headless session, start Claude Code as before.
- No program Forager starts on the machine receives `QORY_ACCESS_KEY_SECRET`,
  `QORY_ACCESS_KEY_ID`, `QORY_APIARY_PUBLIC_KEY` or `QORY_RUN_KEY`, whatever brought
  them: not the `docker` command a wall runs or the credential helpers it starts, not a
  gateway's credential programs and tools, and not an agent, walled or not.
  `accesskey.WithoutVariables` leaves all four out, `accesskey.EnvRunKey` names the run
  key's, and `session.EnvRunKey` keeps its name and value.
- A walled run refuses a mount, or the workspace, that is, contains or lies inside one of
  Forager's files, `mount_contains_forager_files`, before it contacts the server and
  before anything starts, `Local` included. `session.Spec` has `ForagerFiles`, the
  absolute paths the caller lists as Forager's files, such as the directory of qory's
  `forager.yaml`. Beside them the session checks the directory of every credential and
  tool program the machine defines, the file a credential is read from, the private
  directories of every run's tool sockets, record sockets (`qory-run-*`) and Docker wall
  environment files (`qory-wall-*`) in the system's temporary directory, the pattern of
  every gateway's link directories there (`qory-link-*`), whatever the run's gateway, so
  a walled run behind a separate gateway refuses a mount that reaches one as a run on a
  local gateway does, and the files a wall lists
  through the new `wall.Filer`: `wall.Docker` lists the directory of the `docker` command,
  of the helper, and the command's configuration directory. The refusal's `Names` are the
  mount and Forager's file, in that order. `session.Overlap` returns how a mount and a
  path stand, `is`, `contains` or `lies inside`, after symbolic links and by whole
  components, with the filesystem judging which directories are the same, case and bind
  mounts included. A link whose target does not exist yet is followed to the target, a
  path that cannot be resolved is no run, and the check runs again just before the
  enclosure is built.
- No walled run binds from a place a walled agent of the same user can change: no name
  on the way to a bind source is looked up in a writable bind, the run's or another
  walled run's still going, or in a directory inside one. A walled run is refused with
  `mount_mode_conflict` when a mount, or the workspace, lies inside another one of the
  run's, or is the same, of the other mode; `Names` holds the inner path and the outer
  one, as passed. It is refused with `mount_through_link` when a mount, or the workspace,
  of either mode, goes through a link inside a writable place of the run's and does not
  resolve into it, since the agent that writes the link would choose what is bound;
  `Names` holds the place as passed, the link's path and the writable place as passed. It
  is refused with `mount_shared_with_run` when one of its binds lies inside a writable
  bind of another walled run still going, apart from the same root, or is reached through
  one; when one of its writable binds holds a bind of such a run, or a directory a name on
  the way to one is looked up in; or when one of its binds is, holds or lies inside such a
  run's run directory, whatever the modes. `Names` holds this run's path, the other run's
  id and the other run's path, each as its run passed it. Two runs that bind the same root
  run side by side, and two read-only binds never conflict. A run whose helper, or
  another directory of Forager's its wall binds, lies inside a writable bind of such a
  run, or is reached through one, does not start. The session keeps the walled runs
  still going in a separate registry, per user, `$XDG_STATE_HOME/qory-forager/walled`,
  else `~/.local/state/qory-forager/walled`, 0700: a file per run, named by its run id,
  with its process id and its binds, each as passed, as resolved, with the entries its
  names are looked up as, whether writable, and what it is when it is not a place; the
  file is held locked for the run's life and removed when it ends, kept when the wall
  could not be removed. A file whose lock is free is the run of a session that is gone:
  it is still going while the container engine its entry records holds a container
  labelled with its run id, in any state, and is removed when the engine holds none. A
  run that cannot ask that engine, whose engine answers with another id than the one
  recorded, or that reads such an entry that records no id for a command other than
  podman, neither a pinned selection nor an id for podman, no engine, or that cannot be
  read, is refused with `engine_unreachable`; `Names` holds the earlier run's id and
  then the absolute path of its registry entry, and the sentence reads "Docker could not
  be asked whether the walled run <id> is still going, so the run does not start: <the
  error>". A bind of another run's, or a directory on the way to it, that is gone is
  compared by its names, like a part that does not exist yet; any other failure to
  resolve one stops the run. A run checks its binds and adds its entry under a lock of
  the registry's, before it contacts the server, and again, with its wall's extra binds,
  just before the enclosure binds them. `events/run.refused.schema.json` lists the four
  codes.
- The session passes every bind's path clean, and a run whose working directory lies in
  none of its binds fails.
- A run refused with a code is a `session.Refusal`, with the code and the server's
  status: `apiary_public_key_missing` for a server without a pin, before any request;
  `unauthorized` for a `401`; `answer_unsigned` for an answer that does not verify; and
  `instance_limit` when the node's live instances are at its limit.
- `session.Spec.SocketGrace` sets how long the run socket keeps accepting after the
  runtime exits; zero keeps 200 ms. It is for tests.

#### Changed

- The session is `session`, with `session/runtimes/…` (from `runtimes/…`) and
  `session/internal/…`.
- `Spec.RunsDir` and the registry of walled runs are among Forager's files, so a
  walled run's mount, or workspace, that is, contains or lies inside either one is
  `mount_contains_forager_files`, and so is a writable one that holds a directory a name
  on the way to one of Forager's files is looked up in, a link say. A walled run's
  run directory lies outside every place it binds and is reached through none, and the
  agent can neither change nor move its record. The default runs directory,
  `.qory/runs` in the workspace, lies inside the workspace, so a walled run passes one
  outside it.
- The check of a walled run's places runs again just before the enclosure binds them,
  the registry included. A place that resolves otherwise than at the start, or whose
  names are looked up in other directories, fails the run with a sentence that says
  which.
- The registry of walled runs is `$XDG_STATE_HOME/qory-forager/walled`, else
  `~/.local/state/qory-forager/walled`. `session.Spec` has `ForagerVersion` and
  `ForagerFiles`. `runtimes.CheckStopSignal` checks a stop signal and
  `runtimes.StopSignal` returns the signal of its name; `session.CheckStopSignal` calls
  the first.

### e2e and CI

#### Upgrading

- An image passed to `e2e.Run` with `Docker` needs the `docker` command as well as
  `dockerd`: the suite starts a container with it as the agent's user.
- `e2e.Options` has `Recorders`: three `e2e.Recorder` values, each the helper started
  with `e2e.RecorderArgs` and `e2e.RecorderEnv()` in a separate container, in this
  order: the host of a runtime's API key, the host of its OAuth credential, then a host
  the policy allows with no credential. A `Recorder` holds the `Host` the proxy reaches
  it on and a `Recorded` function that returns the content of `e2e.RecorderFile` in its
  container. An adapter's test that passes none skips the checks of a runtime's key,
  `QORY_WALL_REQUIRE` turns those skips into failures, and a number other than none or
  three fails the suite. A recorder prints `e2e.RecorderReady` once it listens, and
  `e2e.AwaitRecorder` waits for that line in its container's log, and fails with the log
  at once when the container stops first; a recorder's container started without `--rm`
  keeps that log. With `Recorders`, `e2e.Run` points the roots of the process, and the
  programs it starts within `Run`, at the suite's authority alone, with `SSL_CERT_FILE`
  and `SSL_CERT_DIR`. The process reads its roots once, at its first verification of a
  certificate, so the test binary's first verification must come within `Run`; from
  then on, for the rest of the process, it trusts only the suite's authority.
  `TestDockerConforms` starts the recorders from `busybox:stable`.

#### Added

- The wall's conformance suite checks a runtime's two credentials from inside the
  enclosure, as Claude Code sends them: an API key in `x-api-key` and an OAuth
  credential as a bearer, each a fake key for a recorder that acts as its host. Each key
  reaches its host once, in its header and in place of the stand-in; another allowed
  host, plainly and through a tunnel, receives the stand-ins and no key; the probe's
  environment and every `/proc/*/environ` it reads contain the stand-ins and no key; and
  the run's directory, output and reports contain no key, after the interactive run as
  well. The suite points its process's roots at a separate authority with
  `SSL_CERT_FILE` and `SSL_CERT_DIR`, so the proxy verifies the recorders. The proxy's
  tests cover both schemes as well, with a request that carries both stand-ins.
- `TestDockerClaudeCodeThroughTheWall` runs Claude Code itself behind the Docker
  adapter, with `QORY_WALL_CLAUDE_IMAGE` set to an image with `claude` on its `PATH`:
  `ANTHROPIC_BASE_URL` points it at a recorder that answers as the Messages API, once
  with an API key and once with an OAuth credential. Claude Code prints the recorder's
  answer, each request carries the fake key in the credential's header and no stand-in,
  and the record lists one request through the proxy for each the recorder received,
  each to the recorder.
- `TestDockerClaudeCodeThroughTheWall` also runs Claude Code interactively, on a
  pseudo-terminal with a separate home whose configuration has the onboarding done and
  the workspace trusted, with the API key and with the OAuth credential. The test types
  a prompt once Claude Code shows its input and leaves with `/exit`; with the API key,
  Claude Code reaches its input with no approval prompt for the key, and the
  configuration then holds the placeholder value's entry and every member it held
  before. Every run sets `ANTHROPIC_AUTH_TOKEN` and the other credential's variable
  empty, and the recorder receives the chosen credential's header alone, so Claude Code
  reads an empty variable as unset and uses the placeholder.
- `session`'s tests run a real session behind a real separate gateway, end to end,
  against the test's server: the session, given the run key alone, binds every
  connection to the gateway's one address and checks every answer's signature; the
  gateway attaches the run and writes its record's first line with the labels the attach
  gave back; the session's batches are numbered and reach the server; and a change of
  the run's configuration during the run reaches the session as a reload, recorded in a
  second `dev.qory.run.policy_applied`, which the gateway numbers and the server
  receives.

#### Changed

- The wall's conformance suite is package `e2e`, from `wall/walltest`. CI runs gofmt,
  vet, the tests, the build and revive in one job per part, `core`, `gateway`, `wall`,
  `session` and `e2e`; the job named `Go tests` passes when they all pass; and the two
  wall conformance jobs run `./e2e`. A test in `internal/importrules` holds each part's
  imports to the rules: the core imports no part; the gateway and the wall import the
  core; the session imports the core and the wall, and its tests package `gateway`,
  using only its surface; and only `e2e` imports the session.

#### Fixed

- The wall's conformance suite missed that the agent's `docker` command could not read
  its configuration: the containers it starts through the Engine API receive the relay's
  address. It also starts one with the image's `docker` command, as the agent's user and
  with no proxy setting passed to it, and requires it to reach the origin through the
  proxy and nothing else, so the image of `TestDockerNestedConforms` contains the docker
  command as well as dockerd.

## [0.6.0] - 2026-09-28

### Upgrading

- `golang.org/x/sys` is a direct dependency.

### Added

- Images: `session.Spec.Images` defines the images of the machine's, a name, a
  reference, the container runtime the wall starts it under and whether the agent gets a
  Docker daemon of its own, and a policy's `image` selects one by name, as it selects
  credentials and tools. `Spec.Image` is the default when the policy selects none: the
  name of one of `Images`, or a reference. A name the machine does not define, a
  selection without a wall, an image defined twice and a daemon without a runtime are no
  run; a reload that selects another image is refused, where another image is the one
  the selection resolves to, so selecting the machine's default by name, or dropping
  that selection, is no change.
- `dev.qory.run.started` contains `image_name`, `container_runtime` and `docker`, and
  `dev.qory.run.policy_applied` contains `image`, when they apply; `image` in
  `run.started` is the reference the selection resolves to.
- `wall.Request` has `Runtime` and `Docker`, and `wall.Docker` has `NestArgs`, the
  helper's arguments for the mode that calls `wall.Nest`, beside the one that calls
  `wall.Relay`. The Docker adapter refuses an image with `Docker` when `NestArgs` is
  empty.
- A Docker of the agent's own, experimental because whether the enclosure's root reaches
  the mounts the run lists as the machine's root has not been verified: it may change or
  be withdrawn in a minor release. An image with `Docker` starts under its `Runtime`,
  `sysbox-runc`, whose root is a user of the machine's that is not root. The enclosure
  starts as that root, with `no-new-privileges` and a volume of the run's for the
  daemon's store; `wall.Nest`, the helper in a hidden mode, starts `dockerd` on its Unix
  socket alone with the socket in the agent's group, waits until it answers, writes the
  agent a docker configuration that points the containers it starts at the proxy's
  address, drops every capability, the bounding set included, and executes the launch as
  the agent's user, with the inheritable and ambient sets cleared. It refuses a runtime
  that maps the enclosure's root to the machine's, and looks for `dockerd` only in the
  image's system directories. The daemon's store is a volume of the run's, removed with
  the enclosure and bounded only by the engine's disk, and a daemon that exits stays
  stopped for the rest of the run. Docker in Docker with `--privileged` and the machine's
  socket stay refused.
- IP forwarding is off in the relay's namespace, for IPv4 and IPv6: the relay connects
  the enclosure's network to the ordinary one only through the proxy.
- The wall's conformance suite runs in an enclosure with a Docker of the agent's own,
  `TestDockerNestedConforms`, with the runtime set in `QORY_WALL_RUNTIME`; the CI job
  installs Sysbox and runs it.

- Tools: programs of the machine's that serve hosts, for what a run reaches that needs
  more than a secret in a header. `session.Spec.Tools` defines them, a name, a command
  with `${argument}`, the pattern the argument must match, the hosts the tool serves and
  its placeholders, and a policy's `tools` selects among them, by name and argument, as
  it selects credentials. Behind a wall the runner starts each selected tool outside the
  enclosure before the runtime, with `QORY_TOOL_LISTEN` set to the Unix socket it
  listens on, `QORY_RUN_ID` set to the run's id, and the runner's environment minus the
  variables the machine's credentials are read from, and stops its process group when
  the run ends. The proxy ends the session's TLS for the hosts a tool serves, decides
  the host and the path by the policy, and passes every request it lets through to the
  tool over the socket, streamed, with `Qory-Request-Id` and `Qory-Path-Rule` set,
  `none` for a path observed that no rule covers. Every header and trailer of the
  `Qory-` prefix the session sent, in any case or with an underscore, is taken off, and
  the proxy's headers stay on the request when the session lists them in `Connection`. A
  host a tool serves need not exist: the proxy never dials it, so a service with no host
  of its own, such as an MCP server, serves a name under `.internal`. A selection
  without a wall, a tool that does not listen within a minute, a host a tool and a
  credential both claim, and under enforce a host the allow list does not cover are no
  run; a reload that selects other tools is refused. The runner knows no protocol:
  signing a request to an object store is a tool's, not a scheme's.
- Every request to a tool's host is one `dev.qory.run.egress` with `tool`, the tool's
  name; an allowed one is a tool invocation. `dev.qory.run.policy_applied` lists the
  run's `tools` and their hosts among `terminated`.
- Every egress event that is one request, a plain one or one inside a terminated
  connection, contains `request_id`, the proxy's own id of it, and `status`, the status
  the host or the tool returned, when one returned.
- The wall's conformance suite reaches a tool from inside the enclosure: on its paths it
  receives the proxy's headers and not the ones the probe forged, and off them the proxy
  refuses.
- Each credential use and each tool in `dev.qory.run.policy_applied` contains
  `argument`, the argument the policy passed to the credential or the tool, when it
  passed one, so an audit of the record reads which repositories a secret was minted for
  and what each tool was started for.

### Changed

- Contract `v1` revision 1 is amended in place again, before any server relied on it:
  the policy may contain `tools` and `image`, and the events contain the fields listed
  under Added. The runner sends `X-Qory-Contract-Version: 1` and `contract_version: 1`,
  as before.
- The contract's wording is plainer: the README, the schemas' descriptions and the
  fixtures' notes use plain verbs in the present tense. The runner's behaviour is the
  same; where the text disagreed with the runner it now describes what the runner does.
- A wall points `AWS_CA_BUNDLE` at the run's bundle as well, beside `SSL_CERT_FILE`,
  `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`.
  The AWS CLI and botocore read `REQUESTS_CA_BUNDLE` only when neither `AWS_CA_BUNDLE`
  nor `ca_bundle` in the image's AWS configuration is set, so an image that sets a
  bundle of its own there did not trust a terminated host. A caller that sets its own
  variables in `Docker.CAEnv` gets those, as before.
- The contract states that a path rule reads the request's path alone: its query,
  headers and body are outside the rule. A subresource in the query, a listing's prefix,
  a copy's source in a header and a GraphQL body are outside what a rule checks.
- A policy's credential and tool `argument` may have up to 4096 characters, where it had
  256, so one argument can list several repositories, `acme/shop,acme/lib`. The cap
  bounds only the size of the run's record: what guards the argument is the definition's
  pattern, which must match it whole, and it reaches the program as one word, with no
  shell.

### Removed

- The paths kept for what a runner before 0.5.1 left: sending a record again no longer
  reads an `ai.qory.` type as `dev.qory.`, and a reap no longer looks for containers and
  networks labelled `ai.qory.run`. No runner or server is in use yet, so there is no
  such record or container to read.

### Fixed

- A request's trailer reaches the host of a terminated connection. The proxy passed on a
  copy of the trailer made before the body was read, which was empty, so a client that
  sent a checksum as a trailer sent none upstream.

## [0.5.1] - 2026-09-24

### Upgrading

- A receiver that matched on `ai.qory.*` matches `dev.qory.*`: every event type is
  renamed, `ai.qory.run.started` to `dev.qory.run.started` and so on, and its data is
  as it was. A server's configuration document names the types it wants in
  `events.types` under the new names, and a descriptor of your own names its session
  types `dev.qory.session.*`; the schemas refuse the old names.
- The contract stays `v1` revision 1, amended in place, and the runner sends
  `X-Qory-Contract-Version: 1` as before. Nothing else changes.

### Changed

- Contract `v1` revision 1 is amended in place again, before any server relied on it:
  every event type starts `dev.qory.`, where it started `ai.qory.`. A CloudEvents type
  is named under the reverse-DNS name of whoever defines it, and qory.dev roots every
  identifier of the contract, as it roots the schema URLs,
  `https://qory.dev/contracts/runner/v1/...`. The schemas, the fixtures and the Claude
  Code descriptor carry the new names, and the signed batch fixtures are signed again
  over their new bodies.
- The containers and the networks of a wall carry the label `dev.qory.run`, where they
  carried `ai.qory.run`.
- Sending again the record of a runner before 0.5.1 reads its `ai.qory.` types as
  `dev.qory.` ones: its `run.exited` is found, so the record is not closed twice, and
  the server gets each event under the type of today. The file keeps what was written.
  The reap that goes with it removes what carries either label.

## [0.5.0] - 2026-09-24

### Upgrading

- A caller in Go that serves the run configuration through `receiver.Handler` changes
  its hook: `RunConfiguration` is `func(labels map[string]string) ([]byte, string, bool)`,
  where it was `func(forge, repository string)`. The map is every label of the run, from
  the request's query or the run's `ai.qory.run.started`, and empty when there were
  none; where a hook read `forge` and `repository`, it reads `labels["forge"]` and
  `labels["repository"]`, which are empty when the run has no such label, as before.
- A server of your own finds every label of a run on the run configuration request,
  where it found `forge` and `repository`. One that reads only those two parameters
  needs no change; one that refused any other parameter accepts them now, or refuses
  the runs that carry more labels. A query of the longest labels is 13,343 bytes, which a front end that
  limits the request line to 8 KiB refuses.
- Nothing changes for the `qory` command, which labels a run with `forge` and
  `repository` and finds its policy chosen by them as before.

### Changed

- Contract `v1` revision 1 is amended in place, before any server relied on it: the run
  configuration request carries every label of the run as its query, one parameter per
  label, sorted by key and percent-encoded,
  `?forge=github.com&issue=77&repository=acme%2Fshop`, where 0.4 sent `forge` and
  `repository` alone. The change adds: a server that reads only those two finds them as
  before. Which labels name what a run works on is the server's to decide; the runner
  reads nothing into them. The contract states the bound, at most 13,343 bytes of query
  from sixteen labels, so a server knows the longest request line it can get. The
  revision stays 1. A signed fixture of the form with every label,
  `fixtures/signed/get-run-configuration-labels-valid.json`, beside the one of two.
- The runner sends the run's labels, all of them, on every run configuration request,
  at the start and at each reload, and a label with an empty value as `key=`.
- `receiver.Handler` reads the run configuration request's query as the run's labels
  and hands them all to `RunConfiguration`, and keeps each run's labels from its
  `ai.qory.run.started` whole, so the digest an answer to a delivery carries is the one
  for all of them. A query that is not labels, a key sent twice, a key outside the
  grammar, a value over 256 bytes or not UTF-8, or more than sixteen, is a `400` once
  the request verifies, and the hook does not see it.
- The rule for labels, `session.CheckLabels` and `session.MaxLabels`, is one definition
  the runner and the receiver share.

## [0.4.1] - 2026-09-21

### Fixed

- A policy reload that landed in the moment between a tunnel's `200 Connection
  Established` and the proxy's own list of open tunnels missed that tunnel, and left it
  open to a host the new policy denies. The tunnel is on the list before the client hears
  200.

## [0.4.0] - 2026-09-21

### Upgrading

- The server replaces the webhook. `session.Spec.Webhook` is gone; `Spec.Server` is a
  `*session.Server` with `Version`, `URL`, `AccessKey` and `Secret`, the document of
  `server.schema.json`: the server's origin and nothing after it, the key the server
  knows the runner by, and the secret that signs. `ResendSpec.Server` likewise. For
  `qory`, the file's `server` section replaces `webhook`, and `QORY_SERVER_SECRET`
  replaces `QORY_WEBHOOK_SECRET`. Where a webhook took an endpoint, a server is an
  origin: the runner fetches `/.well-known/qory-configuration` under it, signed, and
  learns the events URL and the filter there.
- A receiver of your own implements the contract's server section: discovery, the
  events endpoint, and the two headers on every request, `X-Qory-Access-Key` and
  `X-Qory-Contract-Version`. A `GET` is signed over a canonical string with a
  timestamp; a `POST` over its body as before. Every authentication failure is `401`
  with `{"error":"unauthorized"}`. `internal/receiver` is now the public package
  `receiver`; its `Handler` takes `Keys`, a lookup of an access key to its secrets,
  in place of `Secret`, and is replayed against `contracts/runner/v1/fixtures/signed/`.
- The contract is `v1` revision 1: `X-Qory-Contract-Version: 1` on every request and
  `contract_version: 1` in the ping's data, required. A runner that sends neither is
  revision 0.
- `ai.qory.run.policy_applied`: `declared` is renamed `harness_hosts`, and the narrowing
  is gone: `allow` is the policy's list, and a host the harness declared that the policy
  does not cover is denied under `enforce` like any other. `source` gains `fetched`,
  with `url` and `run_configuration`.
- `ai.qory.run.egress` requires `outcome`: `connected`, `dial_failed` or `refused`.
- A name that resolves to the runner's own machine or to the link-local range, through
  a guarded proxy, is now answered `403` and recorded as denied with the rule
  `wall:own-address`; it was a `502` recorded as allowed.
- `runtimes.Runtime` gains `Headless(args []string) bool`, so a `Runtime` of one's own
  adds the method; returning false keeps what the caller asked for.
- A receiver accepts one more type, `ai.qory.run.resized`, with `cols` and `rows`, and
  `terminal`, an object of `cols` and `rows`, on `ai.qory.run.started` when
  `interactive` is true. A receiver that replays the terminal takes the size from
  `run.started` and changes it at each `run.resized`. A receiver that cut the terminal
  stream into lines itself finds a chunk is now a redraw, not a line: it splits on
  nothing, or on what it wants to.

### Added

- The server, `session.Server`: the runner as a client of one server contract. At start
  it fetches the server's configuration document with a signed `GET`, posts the ping and
  every batch to the events URL the document names, with the access key beside the
  signature, and when the document names a `run` section, fetches the run configuration
  for the run's `forge` and `repository` labels and takes its `security_policy` as the
  run's policy, source `fetched`. A fetch that fails, a document the schema refuses or
  a ping not accepted is no run, and the error names the URL and the status. `--local`
  contacts no server.
- Reload. Every answer to a batch may carry `X-Qory-Configuration` and
  `X-Qory-Run-Configuration`; a digest that differs from what the run holds has the
  runner fetch the document again. A new run configuration takes effect for new
  connections at once, the record gets a second `ai.qory.run.policy_applied` at the
  sequence where it took effect, a tunnel open to a host the new policy denies is
  closed and recorded as a denied `ai.qory.run.egress` with `outcome: refused`, and a
  host the new policy terminates TLS for is terminated on its next connection. A new
  configuration document swaps the events URL and the filter for later batches. One
  reload runs at a time; answers during one are coalesced into the next.
- A reload is as strict as a start. The fetched policy's `credentials` are resolved
  again, as at the start, and go to the proxy in one step with the policy; a terminated
  connection whose credential changed is closed, so no later request carries one the
  new policy does not select. What a start refuses, a credential that does not resolve
  or one selected without a wall, fails the reload: it is reported and the policy in
  force stays. A run configuration the server answered is fetched once per answered
  digest: a document that is the one in force changes nothing, and one that was
  refused is not asked for again until the answer changes; a fetch the server did not
  answer is tried again on the next answer.
- The client follows no redirect, its own or a caller's `http.Client` alike: a 3xx is
  a status like any other, no run at discovery and a retry for a delivery, so the
  access key, the signature and the timestamp never reach a host a redirect names.
- `receiver.Handler` serves the three endpoints with `Configuration`,
  `RunConfiguration`, `Now`, `Window`, `EventsPath` and `RunPath`, answers the digest
  headers, verifies in constant time, looks a key up only after its shape is checked
  and logs nothing about the headers.
- The contract: `server.schema.json`, `configuration.schema.json`,
  `run-configuration.schema.json`; fixtures under `fixtures/server/`,
  `fixtures/configuration/`, `fixtures/run-configuration/` and `fixtures/signed/`, the
  last with real signatures under the published key `ak_f1xt0re000000000` and secret
  `fixture-secret-not-a-real-one`; the section §The server with the canonical string,
  its known answers, the failure rule, the documents, the reload rules and the modes
  of a run; `contracts.Revision`.
- The pseudo-terminal's size in the record, so a replay can lay the redraws of a
  full-screen program over each other: `terminal` on `ai.qory.run.started`, the columns
  and rows the runtime started on, the runner's own terminal's when it has one and 80 by
  24 otherwise; and `ai.qory.run.resized` with the new size at the sequence where the
  runner's terminal was resized and the pseudo-terminal followed, so the chunks after it
  were drawn on the new size. Neither on pipes. Behind the docker wall a resize reaches
  the container's terminal: the docker command runs on the runner's pseudo-terminal,
  takes the resize signal and resizes the container's. The schema
  `events/run.resized.schema.json`; the recorded run under `fixtures/run/` carries both.
- `egress.deny` in the policy: hosts the session may not reach, in `allow`'s grammar,
  in either mode. The proxy decides it first, after the wall's guard and before the
  mode and the allow list: a host an entry covers is refused with a `403`, not
  dialled, recorded as denied with the entry as its rule, under `observe` as under
  `enforce`, whatever `allow` says of it; `allow: ["*.example"]` with
  `deny: ["tracker.example"]` denies `tracker.example` and reaches `api.example`.
  Observe records every connection and denies only what `deny` names. A reload
  carries the list and closes an open tunnel to a host the new one names.
  `ai.qory.run.policy_applied` carries `deny` beside `allow`, the policy's entries.
  `session.PolicyEgress.Deny`; `Under` keeps the deny lists of a policy and its
  ceiling both, whatever their modes, since a deny narrows. Fixtures
  `fixtures/policy/observe-deny.yaml` and `fixtures/run-configuration/observe-deny.json`.
  Revision 1 of the contract is amended in place; it had not shipped.
- `headless` in the descriptor: `args`, the arguments that mean the runtime runs
  without an interface. When one of them is among the arguments the runtime is started
  with, the session runs on pipes even at a terminal, exactly as if the caller had
  asked for that: `ai.qory.run.started` carries `interactive: false` and no `terminal`,
  and the descriptor's `output` source is read. A short argument matches the whole
  token, a long one the token or its `--name=value` form, and nothing else is
  inferred; absent, the caller alone decides. Runtimes differ in how they say "no
  interface", so the descriptor defines the inference and not the command. The Claude
  Code descriptor names `-p` and `--print`, so `claude -p "…"` at a terminal is a
  headless session with no flag to say so. `session.Spec.Interactive` keeps its
  meaning, what the caller has; `runtimes.Runtime.Headless` is what the runtime says
  of the arguments, false from a bare runtime. The invalid fixture
  `descriptor-headless-empty.yaml`.

### Changed

- The terminal stream is chunked at 4096 bytes or at a quiet gap of 50 ms after the
  runtime's last write, whichever comes first, never inside a multibyte character, and a
  line break no longer cuts it. A full-screen program redraws on every keypress, and cut
  at line breaks an interactive session was thousands of `ai.qory.run.log` chunks of a
  few bytes each; now one redraw is one chunk. A stream that never pauses is cut at 4096
  bytes, and what is held when the runtime exits is the last chunk. Pipes keep the rule
  of one line or 4096 bytes. `chunk.NewTerminal` is the writer; `chunk.New` is the
  pipes'.

- The proxy records a connection once its outcome is known: an allowed connection when
  the dial succeeded or failed, a denied one at once. A request inside a terminated
  connection is recorded when its response's headers arrive.
- Behind a wall a run with a server always has its authority, made at the start and
  given to the enclosure, so a reload that brings path rules or credentials can
  terminate the hosts concerned. Without a wall the proxy cannot hold path rules: the
  hosts a reloaded policy holds to paths are taken out of its allow list, denied under
  `enforce` and recorded like any other, the event carries no `paths`, and a report
  line says why.
- `receiver.MaxBody` is 2 MiB, twice the size the contract cuts a batch at, since it
  is what the handler reads before it has verified anything; it was 16 MiB.
- The secret of a server document, and the key, never appear in an event or a log; the
  ping and the run's record hold the events URL and the run configuration URL only.

### Removed

- `webhook.schema.json`, `fixtures/webhook/`, `session.Webhook`, `Spec.Webhook`,
  `ResendSpec.Webhook`, `internal/webhook` and `internal/receiver`.
- The narrowing of the allow list by the harness's declared hosts, and
  `policy.Loaded.Narrow`.

## [0.3.0] - 2026-09-19

### Upgrading

- A caller in Go resolves the runtime before the run: `session.Spec.Runtime` is a
  `runtimes.Runtime`, not a name, and `Spec.Descriptors` is gone. Where a spec had
  `Runtime: "claude"` and `Descriptors: dir`, call `catalog.Lookup("claude", dir)` from
  `github.com/qoryai/runner/runtimes/catalog` and give the spec what it returns. A name
  nothing describes was an error and is now a bare runtime, run and recorded with no
  session events.
- A receiver that requires `runtime_version` in `ai.qory.run.started` no longer finds it
  for a bare runtime; for a described one it is there as before.
- Nothing else changes for a run that uses none of what this release adds: a run whose
  policy selects no credential and has no path rule makes no authority and terminates no
  TLS, and the events it produces only gained optional fields.

### Added

- `session.Spec.Timeout`: a time limit for the runtime. At the limit it is stopped as
  the context ending stops it, `ai.qory.run.exited` carries `reason: timeout`, and
  `Result.TimedOut` is set.
- `runtimes.Runtime`: the boundary between the runner and the program it runs, as
  `wall.Wall` is for an enclosure. A runtime says how a launch is prepared, what its
  records mean and how it is asked to leave; the session package knows no program.
  `runtimes.Described` is a runtime written as a descriptor, `runtimes.Bare` a program
  the runner runs and does not read, `runtimes/claude` Claude Code, and
  `runtimes/catalog.Lookup` resolves a name: the machine's descriptor, the contract's,
  or bare, so any program runs behind a wall. `runtimes/runtimetest` is the conformance
  suite, `Conforms` and `Replays`.
- The descriptor's `stop` section, `signal` and `grace`: how a runtime is asked to
  leave. A run's own `StopSignal` and `StopGrace` override it.
- `session.Spec.StopSignal` and `Spec.StopGrace`: how the runner stops a runtime, at the
  limit or when its context ends. The signal is one of SIGTERM, SIGINT, SIGHUP, SIGQUIT,
  SIGUSR1 and SIGUSR2, SIGTERM unless named, since a runtime may close its session on one
  and drop it on another; the grace is the time until SIGKILL, ten seconds unless named.
  `session.CheckStopSignal` is the check.
- `session.Spec.Labels`: the caller's own names for the run, reported as `labels` in
  `ai.qory.run.started` and nowhere else. At most 16, keys of `a-z`, `0-9`, `_`, `.`
  and `-`, values of at most 256 bytes.
- `session.Spec.Limits` and `wall.Limits`: processors, memory, processes and the size
  of `/dev/shm` for the agent's container, as `--cpus`, `--memory`, `--pids-limit` and
  `--shm-size` with the Docker adapter. The relay gets none.
- `session.ReadPolicy` and `Policy.Under`: a command reads a run's own policy file and
  puts it under the machine's, which it can only narrow.

- Credentials the session never holds. `Spec.Credentials` are the machine's: a secret
  from a variable of the runner's environment, from a file, or from an adapter, a
  program of the machine's that knows one kind of host and prints, as
  `credential.schema.json`, the secret, its expiry, and the hosts, the scheme and the
  paths it is for. A policy's new `credentials` selects among them by name, with an
  argument for an adapter, and defines none. Behind a wall the proxy sets each on the
  requests to its hosts; the enclosure gets placeholders, never a secret. An adapter is
  asked again before its secret expires and when a host answers 401.
- Path rules: `egress.paths` in the policy, and the `paths` of a credential. Of a host
  with paths the run reaches those and no other, so a repository's credential does not
  open another organization's on the same host. A path that could be read two ways is
  denied in either mode.
- TLS termination, for the hosts a credential is for and the hosts with path rules, and
  no other: the proxy answers as the host with a certificate of an authority made for
  the run, whose key never leaves the runner's memory. `wall.Launch.CA` gives a wall the
  certificate; the Docker adapter shows the enclosure one bundle, the image's own
  authorities and the run's, and sets `SSL_CERT_FILE`, `GIT_SSL_CAINFO`,
  `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`, or `Docker.CAEnv`.
  `ai.qory.run.policy_applied` lists `credentials`, `paths` and the `terminated` hosts,
  and on a terminated host `ai.qory.run.egress` is one event per request with
  `request_method`, `path`, `path_rule` and `credential`.
- Work in the background, in the Claude Code descriptor: `ai.qory.session.turn_finished`
  and `ai.qory.session.subagent_finished` carry `background_tasks`, the runtime's own
  list of what is still running, each with its id, type, status, description, and a
  shell's command or a subagent's type. A background command's start was already a
  `tool_started` with `run_in_background` in its input. The runtime reports no exit
  status and no duration for such a task, so the record has neither.
- The conformance suite checks, from inside the enclosure, that a host held to paths is
  held to them, that a terminated host is answered with the run's authority and held to
  its credential's paths, that the credential is set outside, and that no secret and no
  key is inside: not in the environment, not in the bundle, not in the record.
- `session.Resend`: completes and delivers the record of a run that is over, for a
  job's last step after a runner that died or a receiver that was away. The run
  directory gains `delivered.log`, a line per accepted batch written as the answer
  comes, and `lock`, held while the runner lives; a run that still goes is
  `ErrRunning`. A record with no `ai.qory.run.exited` gets one with `reason:
  runner_lost`, and the events no accepted batch named are posted in order.
- `wall.Reaper`, and `Docker.Reap`: removes the containers and networks that carry a
  run's label, what a runner that died left behind. `Resend` asks for it.

### Requirements

- The Docker adapter is tested on Linux with Docker Engine 28, in CI, and with Docker
  Engine 29 on OrbStack; the conformance suite passes on both. It may work on an earlier
  engine, and that is not tested. It depends on the bridge option
  `com.docker.network.bridge.inhibit_ipv4`, which is in the engine's source at 24.0 and
  was not looked for before it, and on the `host-gateway` address. On an engine nobody
  has tried, run the suite: `go test ./wall/walltest` with `QORY_WALL_HELPER` naming its
  Linux build.

### Changed

- **Breaking for a caller in Go.** `session.Spec.Runtime` is a `runtimes.Runtime`, not a
  name, and `Spec.Descriptors` is gone: `catalog.Lookup(name, dir)` gives the runtime a
  name and a descriptor directory gave before. A nil `Runtime` is a bare one named after
  the command. A name nothing describes was an error and is now a bare runtime, and
  `runtime_version` in `ai.qory.run.started` is absent for one.
- The contract's limit that the proxy never reads a TLS connection now has its one
  exception, stated in every run's record: a terminated host. A run whose policy selects
  no credential and has no path rule is as before, with no authority made at all.
- Behind a wall the proxy serves the run's relay alone. Its address was reached by
  other containers of the same engine, on a Linux host, and by other processes of the
  machine; the run's policy bounded what they did with it. Now the relay opens every
  connection it forwards with a secret of the run's, `Launch.ProxyToken`, given to the
  relay through a file and to nothing inside the enclosure, and the proxy closes
  unanswered whatever opens otherwise. An adapter of your own passes the secret to its
  relay, which is `wall.Relay` with `QORY_RELAY_TOKEN` in its environment.
- A `Spec.RunID` that is not a UUID in the canonical lower-case form is refused. It
  went unchecked into the run directory's path and into the events' `subject`, which
  the envelope's schema holds to a UUID.
- The Docker adapter refuses a mount that is a socket, or a directory holding a
  container runtime's socket.

### Fixed

- The contract's event table listed `path` in `ai.qory.run.policy_applied`, which no
  schema and no runner has had since the policy became a value, and said every session
  event may carry `agent_id`, which `ai.qory.session.result` cannot.

## [0.2.0] - 2026-09-17

### Added

- The wall, `wall.Wall`: an optional enclosure for the runtime whose only route out
  leads to the session runner's proxy, so a program that ignores the proxy variables
  reaches nothing instead of going unseen. The session runner stays outside with the
  policy and the webhook's secret, and the enclosure sees the run directory read-only. `session.Spec` gains `Wall`, `Image` and `Mounts`;
  under a wall a nil `Env` is nothing, not the process's own, and
  `ai.qory.run.started` carries `wall` and `image`.
- The Docker adapter, `wall.Docker`, through the `docker` command and no library: an
  `--internal` network for the agent whose bridge holds no address of the host's, a relay container on that network and an ordinary
  one, both containers as the caller's user with every capability dropped and no new
  privileges, the workspace at its own path, the runner's settings read-only, the
  environment through a file so no value is on a command line, and everything removed at
  exit. The proxy binds the network's gateway on a Linux host and stays on loopback where
  the engine is in a virtual machine.
- The guard: behind a wall, or with `ProxyBind` set, the proxy refuses the link-local
  range always, and the runner's own machine, loopback and every address it holds,
  unless an allow entry names the host itself, in either mode. The way around the wall
  is not through the proxy, and a local MCP server or model endpoint is reached through
  it when the policy names it. A refused literal address or `localhost` is a denied
  `ai.qory.run.egress` with the rule `wall:own-address`; a name that resolves to one is
  refused when dialled.
- `wall.Relay`, the one peer an enclosure reaches: it copies a fixed port to one address
  fixed when it starts. The caller's binary runs it in a mode of its own and is mounted
  into the enclosure as the relay and the hook forwarder, so the wall needs no image.
- The conformance suite, `wall/walltest`: the contract's guarantees checked from inside
  the enclosure with a real session behind the adapter. CI runs it against Docker on a
  Linux machine, where a skip is a failure; golden files pin the adapter's command lines
  everywhere else.
- `session.Spec.ProxyBind`, the address the proxy listens on, for a caller that builds
  an enclosure of its own; loopback stays the default.
- `session.Spec.Events`, a stream that gets every event as the JSON line `events.jsonl`
  holds: a run with no receiver is followed on standard output.
- The contract gains §The wall: the guarantees, what crosses, the relay, the suite and
  what ships; and under §Limits the three outcomes of a connection, the model credential
  inside the enclosure, the proxy's address on a Linux host, and hooks on an engine in a
  virtual machine.
- `QORY_RUN_SOCKET` is read as an address: a path, or `unix:` and a path, is the local
  socket, and another scheme is a transport the forwarder refuses by name, so a network
  transport can be added without an old forwarder misreading it.

## [0.1.0] - 2026-09-16

### Added

- The runner contract, `contracts/runner/v1/`: the policy document, the webhook
  configuration, the event types with a JSON schema per data type, the batch and
  signature rules, the runtime descriptor schema, and the Claude Code descriptor with its
  fixtures. The `contracts` package embeds the directory and its tests validate every
  fixture against the schemas.
- The session runner, `session.Run`: the policy, given by the caller as a value and
  validated against the schema, pinned with the digest of its canonical JSON, or observe
  with none; the webhook configuration given the same way; the loopback proxy in observe and enforce modes, one `run.egress` event per
  connection and a 403 for a denied one; the session on a pseudo-terminal when
  interactive and on pipes otherwise, its output chunked into `run.log`; the runtime's
  descriptor mapping its JSON lines and its hook calls to session events; the hook
  forwarder installed into the settings the launch passes, reporting over a local
  socket; a heartbeat; `run.exited` as the result; `events.jsonl` and `output.log`
  under `.qory/runs/<id>/`.
- The webhook sink: a ping the receiver must accept before the run starts when a
  webhook is configured, and none when it is not; signed batches with a delivery id;
  retries with backoff; 410 as stop; what is not accepted spooled under `undelivered/`
  and counted at exit.
- `internal/receiver`, the receiving side the tests run the webhook sink against: a
  handler that verifies the signature in constant time, deduplicates on event id and
  appends to a file that remembers its ids across restarts.
- The contract states that no declaration and an empty declaration differ: no list
  leaves the policy's allow list as it is, an empty list under enforce reaches nothing.
  It names the policy's `egress.allow` grammar as the one definition of a declared host,
  which the harness contract copies.

[Unreleased]: https://github.com/qoryai/forager/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/qoryai/forager/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/qoryai/runner/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/qoryai/runner/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/qoryai/runner/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/qoryai/runner/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/qoryai/runner/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/qoryai/runner/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/qoryai/runner/compare/v0.1.0...v0.2.0
