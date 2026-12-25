//! The supervisor against a fake worker host. No process, no pipe, no Windows API.

use hypervkit_broker::supervisor::fake::{BadTokens, FakeHost, FakeProcessTable, SequenceTokens};
use hypervkit_broker::supervisor::{Config, Pid, ProcEntry, Supervisor, VmState};
use hypervkit_protocol::error::ErrorCode;
use hypervkit_protocol::frame::Channel;
use hypervkit_protocol::handshake::hello_event;
use hypervkit_protocol::limits::{
    KILL_WAIT_MS, MAX_LIVE_WORKERS, MAX_PROCESS_SCAN, MAX_SHUTDOWN_WAIT_MS, MAX_TERMINATE_ATTEMPTS,
    MAX_VIEWERS, MAX_WORKERS,
};
use hypervkit_protocol::message::{
    Ending, Event, Message, P2_VERSIONS, Reply, ReplyBody, Request, StartSpec, State, Stats,
};

fn spec() -> StartSpec {
    StartSpec {
        kernel: "k".to_owned(),
        cpus: 1,
        mem_mib: 64,
        ..StartSpec::default()
    }
}

fn setup(config: Config) -> (Supervisor, FakeHost) {
    let host = FakeHost::new();
    let sup = Supervisor::new(
        config,
        Box::new(host.clone()),
        Box::new(SequenceTokens::default()),
    );
    (sup, host)
}

fn one() -> (Supervisor, FakeHost, String) {
    let (mut sup, host) = setup(Config::default());
    let vm = sup.define("a", spec()).unwrap();
    (sup, host, vm)
}

fn pid_of(sup: &Supervisor, vm: &str) -> Pid {
    sup.row(vm).unwrap().pid.unwrap()
}

/// The id of the last request the supervisor sent to a pid.
fn last_request(host: &FakeHost, pid: Pid) -> (u64, Request) {
    match host.sent_to(pid).pop() {
        Some(Message::Request { id, request }) => (id, request),
        other => panic!("no request, got {other:?}"),
    }
}

fn worker_hello() -> Message {
    hello_event("fake", &[], &[Channel::Control])
}

fn reply(id: u64, body: ReplyBody) -> Message {
    Message::Reply(Reply::ok(Some(id), body))
}

/// Drive the fake worker through the handshake until it reports `Running`.
fn run_handshake(sup: &mut Supervisor, host: &FakeHost, vm: &str, now: u64) {
    let pid = pid_of(sup, vm);
    sup.on_message(vm, &worker_hello(), now);
    let (id, req) = last_request(host, pid);
    assert!(matches!(req, Request::Hello { proto: 1, .. }));
    sup.on_message(
        vm,
        &reply(
            id,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        now,
    );
    let (id, req) = last_request(host, pid);
    assert!(matches!(req, Request::Start(_)));
    sup.on_message(vm, &reply(id, ReplyBody::Ack), now);
    sup.on_message(
        vm,
        &Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        now,
    );
}

#[test]
fn a_full_run_from_define_to_ended() {
    let (mut sup, host, vm) = one();
    assert_eq!(sup.row(&vm).unwrap().vm_state(), VmState::Off);
    sup.start(&vm, 100).unwrap();
    assert_eq!(sup.row(&vm).unwrap().vm_state(), VmState::Transitioning);
    assert_eq!(
        host.instance_of(pid_of(&sup, &vm)).as_deref(),
        Some(vm.as_str())
    );
    run_handshake(&mut sup, &host, &vm, 200);
    assert_eq!(sup.row(&vm).unwrap().vm_state(), VmState::Running);
    assert_eq!(sup.row(&vm).unwrap().started_ms, Some(100));
    let exit_pid = pid_of(&sup, &vm);
    sup.stop(&vm, Some(1000), 250).unwrap();
    assert_eq!(sup.row(&vm).unwrap().vm_state(), VmState::Transitioning);
    sup.on_message(
        &vm,
        &Message::Event(Event::Ended {
            ending: Ending::GuestPoweredOff,
            exit_code: 0,
        }),
        300,
    );
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.vm_state(), row.ending),
        (VmState::Off, Some(Ending::GuestPoweredOff))
    );
    sup.on_exit(&vm, exit_pid);
    assert!(sup.row(&vm).unwrap().pid.is_none());
    assert_eq!(sup.counters().worker_crashes, 0);
    // The handshake carried the token, which is a valid one and the only place it appears.
    let hello = host.sent_to(Pid(1000)).into_iter().find_map(|m| match m {
        Message::Request {
            request: Request::Hello { token, .. },
            ..
        } => Some(token),
        _ => None,
    });
    assert_eq!(hello.unwrap().expose(), "tok-0000000000000001");
}

#[test]
fn single_instance_rule() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    // Starting, then running: a second start is INVALID_STATE and spawns nothing.
    assert_eq!(sup.start(&vm, 1).unwrap_err().code, ErrorCode::InvalidState);
    run_handshake(&mut sup, &host, &vm, 2);
    assert_eq!(sup.start(&vm, 3).unwrap_err().code, ErrorCode::InvalidState);
    assert_eq!(host.alive().len(), 1);
    assert_eq!(sup.counters().spawned, 1);
    // A failed worker whose process could not be ended still counts as present.
    host.set_fail_terminate(true);
    sup.on_message(
        &vm,
        &Message::Event(Event::Hello {
            proto: vec![1],
            worker: String::new(),
            build: String::new(),
            caps: vec![],
            channels: vec![],
        }),
        4,
    );
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert!(sup.row(&vm).unwrap().pid.is_some());
    assert_eq!(sup.start(&vm, 5).unwrap_err().code, ErrorCode::InvalidState);
    // Once the process is gone it may start again.
    host.set_fail_terminate(false);
    sup.tick(6);
    assert!(sup.row(&vm).unwrap().pid.is_none());
    sup.start(&vm, 7).unwrap();
    assert_eq!(sup.counters().spawned, 2);
}

#[test]
fn the_live_cap_counts_and_refuses() {
    let (mut sup, _host) = setup(Config {
        live_cap: 2,
        ..Config::default()
    });
    let ids: Vec<String> = (0..3)
        .map(|i| sup.define(&format!("v{i}"), spec()).unwrap())
        .collect();
    sup.start(&ids[0], 0).unwrap();
    sup.start(&ids[1], 0).unwrap();
    let e = sup.start(&ids[2], 0).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied);
    assert_eq!((sup.live_count(), sup.counters().live_cap_refusals), (2, 1));
    assert_eq!(sup.row(&ids[2]).unwrap().vm_state(), VmState::Off);
}

#[test]
fn configuration_is_clamped_and_counted() {
    let (sup, _h) = setup(Config {
        silent_timeout_ms: 1,
        live_cap: 0,
        ..Config::default()
    });
    assert_eq!(
        (sup.config().silent_timeout_ms, sup.config().live_cap),
        (1_000, 1)
    );
    assert_eq!(sup.counters().config_clamped, 2);
    let (sup, _h) = setup(Config {
        silent_timeout_ms: u64::MAX,
        start_timeout_ms: u64::MAX,
        live_cap: 1000,
    });
    assert_eq!(
        (sup.config().silent_timeout_ms, sup.config().live_cap),
        (300_000, MAX_LIVE_WORKERS)
    );
    assert_eq!(sup.config().start_timeout_ms, 600_000);
    assert_eq!(sup.counters().config_clamped, 3);
    let (sup, _h) = setup(Config::default());
    assert_eq!(sup.counters().config_clamped, 0);
}

#[test]
fn the_table_is_capped_and_names_are_checked() {
    let (mut sup, _h) = setup(Config::default());
    for i in 0..MAX_WORKERS {
        sup.define(&format!("v{i}"), spec()).unwrap();
    }
    assert_eq!(
        sup.define("one-more", spec()).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(sup.counters().table_full_refusals, 1);
    assert_eq!(sup.rows().len(), MAX_WORKERS);
    assert_eq!(
        sup.define("v1", spec()).unwrap_err().code,
        ErrorCode::AlreadyExists
    );
    for bad in ["", "has space", "slash/", &"x".repeat(65)] {
        assert_eq!(
            sup.define(bad, spec()).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }
    // Removing a definition frees a row, and ids are never reused.
    let first = sup.resolve("v0").unwrap().to_owned();
    sup.remove(&first).unwrap();
    let again = sup.define("v0", spec()).unwrap();
    assert_ne!(first, again);
    assert_eq!(sup.resolve("v0"), Some(again.as_str()));
    assert_eq!(sup.resolve(&again), Some(again.as_str()));
    assert_eq!(sup.resolve("nobody"), None);
}

#[test]
fn a_silent_worker_is_failed_and_ended() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1_000);
    let pid = pid_of(&sup, &vm);
    sup.tick(1_000 + 10_000); // exactly the timeout: not yet
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
    // Any message refreshes the clock.
    sup.on_message(&vm, &Message::Event(Event::Stats(Stats::default())), 5_000);
    sup.tick(5_000 + 10_000);
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
    sup.tick(5_000 + 10_001);
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.vm_state(), row.pid),
        (State::Failed, VmState::Off, None)
    );
    assert_eq!(row.detail, Some("worker went silent"));
    assert_eq!(host.terminated(), vec![pid]);
    assert_eq!(sup.counters().silent_workers, 1);
    // A worker that never says hello is caught the same way.
    sup.start(&vm, 100_000).unwrap();
    sup.tick(100_000 + 10_001);
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(sup.counters().silent_workers, 2);
}

#[test]
fn a_worker_that_exits_mid_run_is_a_crash() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    let exit_pid = pid_of(&sup, &vm);
    host.crash(exit_pid);
    sup.on_exit(&vm, exit_pid);
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.vm_state(), row.pid),
        (State::Failed, VmState::Off, None)
    );
    assert_eq!(sup.counters().worker_crashes, 1);
    // Messages from a process already let go are ignored.
    sup.on_message(
        &vm,
        &Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        2,
    );
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
}

#[test]
fn a_forced_stop_is_followed_by_termination() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    let pid = pid_of(&sup, &vm);
    sup.kill(&vm, 1_000).unwrap();
    assert!(matches!(
        last_request(&host, pid).1,
        Request::Stop(hypervkit_protocol::message::StopMode::Force)
    ));
    // The worker keeps talking, so it is not silent; the deadline decides.
    sup.on_message(
        &vm,
        &Message::Event(Event::Stats(Stats::default())),
        1_000 + KILL_WAIT_MS - 1,
    );
    sup.tick(1_000 + KILL_WAIT_MS - 1);
    assert!(sup.row(&vm).unwrap().pid.is_some());
    assert_eq!(sup.counters().forced_terminations, 0);
    sup.tick(1_000 + KILL_WAIT_MS);
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.ending, row.pid),
        (State::Stopped, Some(Ending::HostStopped), None)
    );
    assert_eq!(host.terminated(), vec![pid]);
    assert_eq!(sup.counters().forced_terminations, 1);
}

#[test]
fn a_worker_that_ends_itself_after_a_forced_stop_is_left_alone() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.kill(&vm, 10).unwrap();
    sup.on_message(
        &vm,
        &Message::Event(Event::Ended {
            ending: Ending::HostStopped,
            exit_code: 0,
        }),
        20,
    );
    sup.tick(10 + KILL_WAIT_MS + 1);
    assert_eq!(sup.counters().forced_terminations, 0);
    // The leftover process of a run that has ended is cleaned up, but that is not a forced termination.
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.detail, row.pid),
        (State::Stopped, None, None)
    );
    assert_eq!(host.terminated().len(), 1);
}

#[test]
fn stop_and_kill_need_the_right_state() {
    let (mut sup, host, vm) = one();
    assert_eq!(
        sup.stop(&vm, None, 0).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(sup.kill(&vm, 0).unwrap_err().code, ErrorCode::InvalidState);
    assert_eq!(
        sup.stop("nope", None, 0).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(sup.start("nope", 0).unwrap_err().code, ErrorCode::NotFound);
    sup.start(&vm, 0).unwrap();
    // No graceful stop before the handshake is done; a kill is allowed and ends the process at the deadline.
    assert_eq!(
        sup.stop(&vm, None, 0).unwrap_err().code,
        ErrorCode::InvalidState
    );
    sup.kill(&vm, 0).unwrap();
    assert_eq!(host.sent_to(pid_of(&sup, &vm)), vec![]);
    sup.tick(KILL_WAIT_MS);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
    assert_eq!(sup.remove(&vm), Ok(()));
}

#[test]
fn hostile_messages_fail_the_worker() {
    // (what the fake worker does wrong, how it is described)
    type Wrong = fn(&mut Supervisor, &FakeHost, &str);
    let cases: [(&str, Wrong); 6] = [
        ("event before hello", |s, _, v| {
            s.on_message(
                v,
                &Message::Event(Event::State {
                    state: State::Running,
                    reason: None,
                }),
                1,
            );
        }),
        ("a request from a worker", |s, _, v| {
            s.on_message(
                v,
                &Message::Request {
                    id: 1,
                    request: Request::Pause,
                },
                1,
            );
        }),
        ("hello offering no common version", |s, _, v| {
            let m = Message::Event(Event::Hello {
                proto: vec![P2_VERSIONS[0] + 1],
                worker: String::new(),
                build: String::new(),
                caps: vec![],
                channels: vec![],
            });
            s.on_message(v, &m, 1);
        }),
        ("hello reply with a wrong id", |s, h, v| {
            s.on_message(v, &worker_hello(), 1);
            let (id, _) = last_request(h, Pid(1000));
            s.on_message(
                v,
                &reply(
                    id + 7,
                    ReplyBody::Hello {
                        proto: 1,
                        caps: vec![],
                    },
                ),
                1,
            );
        }),
        ("hello reply with another version", |s, h, v| {
            s.on_message(v, &worker_hello(), 1);
            let (id, _) = last_request(h, Pid(1000));
            s.on_message(
                v,
                &reply(
                    id,
                    ReplyBody::Hello {
                        proto: 9,
                        caps: vec![],
                    },
                ),
                1,
            );
        }),
        ("second hello", |s, h, v| {
            run_handshake(s, h, v, 1);
            s.on_message(v, &worker_hello(), 2);
        }),
    ];
    for (name, wrong) in cases {
        let (mut sup, host, vm) = one();
        sup.start(&vm, 0).unwrap();
        wrong(&mut sup, &host, &vm);
        let row = sup.row(&vm).unwrap();
        assert_eq!(row.state, State::Failed, "{name}");
        assert!(row.pid.is_none(), "{name}");
        assert_eq!(host.alive().len(), 0, "{name}");
        assert_eq!(sup.counters().violations, 1, "{name}");
    }
}

#[test]
fn a_worker_that_refuses_is_failed_with_its_error_counted() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    sup.on_message(&vm, &worker_hello(), 1);
    sup.on_message(
        &vm,
        &reply(
            1,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        1,
    );
    let (id, _) = last_request(&host, Pid(1000));
    sup.on_message(
        &vm,
        &Message::Reply(Reply::error(Some(id), ErrorCode::InvalidArgument, "no")),
        2,
    );
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(
        (sup.counters().worker_errors, sup.counters().violations),
        (1, 0)
    );
}

#[test]
fn a_worker_that_reports_failure_is_ended() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.on_message(
        &vm,
        &Message::Event(Event::State {
            state: State::Failed,
            reason: Some("x".into()),
        }),
        2,
    );
    assert_eq!(
        (sup.row(&vm).unwrap().state, sup.row(&vm).unwrap().pid),
        (State::Failed, None)
    );
    assert_eq!(host.alive().len(), 0);
}

#[test]
fn host_failures_fail_the_row_and_are_counted() {
    let (mut sup, host, vm) = one();
    host.set_fail_spawn(true);
    assert_eq!(
        sup.start(&vm, 0).unwrap_err().code,
        ErrorCode::BackendFailure
    );
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.pid, row.detail),
        (State::Failed, None, Some("spawn failed"))
    );
    assert_eq!(sup.counters().spawn_failures, 1);
    host.set_fail_spawn(false);
    sup.start(&vm, 1).unwrap();
    host.set_fail_send(true);
    sup.on_message(&vm, &worker_hello(), 2);
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(sup.counters().send_failures, 1);
}

#[test]
fn an_unusable_token_starts_nothing() {
    let host = FakeHost::new();
    let mut sup = Supervisor::new(
        Config::default(),
        Box::new(host.clone()),
        Box::new(BadTokens),
    );
    let vm = sup.define("a", spec()).unwrap();
    assert_eq!(
        sup.start(&vm, 0).unwrap_err().code,
        ErrorCode::BackendFailure
    );
    assert_eq!(host.alive(), vec![]);
    assert_eq!(sup.counters().spawned, 0);
}

#[test]
fn viewers_are_capped_and_closing_one_never_stops_a_worker() {
    let (mut sup, host, vm) = one();
    assert_eq!(
        sup.attach_viewer(&vm).unwrap_err().code,
        ErrorCode::InvalidState
    );
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    for _ in 0..MAX_VIEWERS {
        sup.attach_viewer(&vm).unwrap();
    }
    assert_eq!(
        sup.attach_viewer(&vm).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(sup.counters().viewer_refusals, 1);
    for _ in 0..MAX_VIEWERS + 3 {
        sup.detach_viewer(&vm).unwrap();
    }
    assert_eq!(sup.row(&vm).unwrap().viewers, 0);
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
    assert_eq!(
        sup.detach_viewer("nope").unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[test]
fn the_supervisor_going_away_ends_every_worker() {
    let (mut sup, host) = setup(Config {
        live_cap: 2,
        ..Config::default()
    });
    let a = sup.define("a", spec()).unwrap();
    let b = sup.define("b", spec()).unwrap();
    let c = sup.define("c", spec()).unwrap();
    sup.start(&a, 0).unwrap();
    sup.start(&b, 0).unwrap();
    run_handshake(&mut sup, &host, &b, 1);
    sup.shutdown();
    assert_eq!(host.alive(), vec![]);
    for v in [&a, &b] {
        let r = sup.row(v).unwrap();
        assert_eq!(
            (r.state, r.ending, r.pid),
            (State::Stopped, Some(Ending::HostStopped), None)
        );
    }
    assert_eq!(sup.row(&c).unwrap().state, State::Idle);
}

#[test]
fn orphans_are_found_in_a_fake_process_table_and_killed() {
    let (mut sup, host) = setup(Config::default());
    let a = sup.define("a", spec()).unwrap();
    sup.start(&a, 0).unwrap();
    let owned = pid_of(&sup, &a);
    let mut table = FakeProcessTable {
        entries: vec![
            ProcEntry {
                pid: owned,
                is_worker: true,
            }, // ours
            ProcEntry {
                pid: Pid(7),
                is_worker: true,
            }, // a leak
            ProcEntry {
                pid: Pid(8),
                is_worker: false,
            }, // somebody else's process
            ProcEntry {
                pid: Pid(9),
                is_worker: true,
            }, // a leak that will not die
        ],
        kill_fails: vec![Pid(9)],
        kill_gone: vec![],
        killed: vec![],
    };
    let report = sup.reap_orphans(&mut table);
    assert_eq!(
        (
            report.found,
            report.killed,
            report.kill_failures,
            report.not_scanned
        ),
        (2, 1, 1, 0)
    );
    assert_eq!(table.killed, vec![Pid(7)]);
    let c = sup.counters();
    assert_eq!(
        (c.orphans_found, c.orphans_killed, c.orphan_kill_failures),
        (2, 1, 1)
    );
    assert_eq!(
        host.alive(),
        vec![owned],
        "the supervisor's own worker is untouched"
    );
    // A second scan finds only the one that would not die.
    let again = sup.reap_orphans(&mut table);
    assert_eq!((again.found, again.killed, again.kill_failures), (1, 0, 1));
    assert_eq!(sup.counters().orphans_found, 3);
}

#[test]
fn a_worker_whose_process_would_not_end_is_not_an_orphan() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    host.set_fail_terminate(true);
    sup.on_message(
        &vm,
        &Message::Event(Event::State {
            state: State::Running,
            reason: None,
        }),
        1,
    ); // out of order
    let pid = pid_of(&sup, &vm);
    assert_eq!(sup.counters().terminate_failures, 1);
    let mut table = FakeProcessTable {
        entries: vec![ProcEntry {
            pid,
            is_worker: true,
        }],
        ..FakeProcessTable::default()
    };
    assert_eq!(sup.reap_orphans(&mut table).found, 0);
    host.set_fail_terminate(false);
    sup.tick(2);
    assert_eq!(host.terminated(), vec![pid]);
}

#[test]
fn the_orphan_scan_is_capped_and_the_rest_counted() {
    let (mut sup, _h) = setup(Config::default());
    let total = MAX_PROCESS_SCAN + 10;
    let mut table = FakeProcessTable {
        entries: (0..total)
            .map(|i| ProcEntry {
                pid: Pid(10_000 + u32::try_from(i).unwrap()),
                is_worker: true,
            })
            .collect(),
        ..FakeProcessTable::default()
    };
    let report = sup.reap_orphans(&mut table);
    assert_eq!(
        (report.found, report.not_scanned),
        (MAX_PROCESS_SCAN as u64, 10)
    );
    assert_eq!(
        table.entries.len(),
        10,
        "the ten past the cap were not examined"
    );
    assert_eq!(sup.counters().scan_truncated, 10);
}

#[test]
fn worker_states_map_to_the_five_client_states() {
    let cases = [
        (State::Idle, VmState::Off),
        (State::Starting, VmState::Transitioning),
        (State::Running, VmState::Running),
        (State::Paused, VmState::Paused),
        (State::Stopping, VmState::Transitioning),
        (State::Stopped, VmState::Off),
        (State::Failed, VmState::Off),
    ];
    for (worker, client) in cases {
        assert_eq!(VmState::from_worker(worker), client, "{worker:?}");
    }
    assert_eq!(VmState::ALL.len(), 5);
    for s in VmState::ALL {
        assert_eq!(VmState::from_name(s.name()), Some(s));
    }
    assert_eq!(VmState::from_name("running"), None);
}

fn stats_event() -> Message {
    Message::Event(Event::Stats(Stats::default()))
}

#[test]
fn a_lingering_process_still_counts_against_the_live_cap() {
    let (mut sup, host) = setup(Config::default()); // live cap 1
    let a = sup.define("a", spec()).unwrap();
    let b = sup.define("b", spec()).unwrap();
    sup.start(&a, 0).unwrap();
    run_handshake(&mut sup, &host, &a, 1);
    let ended = Message::Event(Event::Ended {
        ending: Ending::Halt,
        exit_code: 0,
    });
    sup.on_message(&a, &ended, 2);
    assert_eq!(sup.row(&a).unwrap().state, State::Stopped);
    assert!(
        sup.row(&a).unwrap().pid.is_some(),
        "the process has not been reaped yet"
    );
    assert_eq!(sup.start(&b, 3).unwrap_err().code, ErrorCode::PolicyDenied);
    assert_eq!(host.alive().len(), 1);
}

#[test]
fn an_ended_or_failed_row_cannot_be_revived_by_its_worker() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    let running = Message::Event(Event::State {
        state: State::Running,
        reason: None,
    });
    sup.on_message(
        &vm,
        &Message::Event(Event::Ended {
            ending: Ending::Halt,
            exit_code: 0,
        }),
        2,
    );
    sup.on_message(&vm, &running, 3);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
    // A failed worker whose process would not end stays failed.
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_fail_terminate(true);
    sup.on_message(&vm, &worker_hello(), 2); // second hello: a violation
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    sup.on_message(&vm, &running, 3);
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(sup.row(&vm).unwrap().detail, Some("second hello"));
}

#[test]
fn a_stale_exit_notice_does_not_touch_a_newer_worker() {
    let (mut sup, _host, vm) = one();
    sup.start(&vm, 0).unwrap();
    let old = pid_of(&sup, &vm);
    sup.kill(&vm, 0).unwrap();
    sup.tick(KILL_WAIT_MS);
    sup.start(&vm, KILL_WAIT_MS + 1).unwrap();
    let new = pid_of(&sup, &vm);
    assert_ne!(old, new);
    sup.on_exit(&vm, old);
    let row = sup.row(&vm).unwrap();
    assert_eq!((row.pid, row.state), (Some(new), State::Starting));
    assert_eq!(sup.counters().worker_crashes, 0);
}

#[test]
fn a_second_kill_does_not_push_the_deadline_back() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.kill(&vm, 1_000).unwrap();
    sup.on_message(&vm, &stats_event(), 5_000);
    sup.kill(&vm, 5_000).unwrap();
    sup.on_message(&vm, &stats_event(), 1_000 + KILL_WAIT_MS);
    sup.tick(1_000 + KILL_WAIT_MS);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
}

#[test]
fn a_forced_termination_that_fails_is_retried_and_not_counted_until_it_works() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_fail_terminate(true);
    sup.kill(&vm, 0).unwrap();
    sup.on_message(&vm, &stats_event(), KILL_WAIT_MS);
    sup.tick(KILL_WAIT_MS);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopping);
    assert_eq!(sup.counters().forced_terminations, 0);
    host.set_fail_terminate(false);
    sup.on_message(&vm, &stats_event(), KILL_WAIT_MS + 1);
    sup.tick(KILL_WAIT_MS + 1);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
    assert_eq!(sup.counters().forced_terminations, 1);
}

#[test]
fn a_worker_that_talks_but_never_finishes_starting_is_failed() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    let pid = pid_of(&sup, &vm);
    sup.on_message(&vm, &worker_hello(), 1);
    let (id, _) = last_request(&host, pid);
    sup.on_message(
        &vm,
        &reply(
            id,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        2,
    );
    // `start` is never acknowledged, but the worker keeps sending stats.
    // It is not silent, so the silence timeout (10 s) does not fail it; only the start timeout (30 s) does.
    for t in (3_000..=30_000).step_by(1_000) {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        assert_eq!(sup.row(&vm).unwrap().state, State::Starting, "{t}");
    }
    assert_eq!(sup.counters().silent_workers, 0);
    sup.on_message(&vm, &stats_event(), 30_001);
    sup.tick(30_001);
    assert_eq!(sup.counters().start_timeouts, 1);
    assert_eq!(sup.counters().silent_workers, 0);
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(host.alive().len(), 0);
}

#[test]
fn a_process_that_will_not_die_is_given_up_after_the_attempt_cap() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_fail_terminate(true);
    sup.kill(&vm, 0).unwrap();
    let mut t = KILL_WAIT_MS;
    for _ in 0..MAX_TERMINATE_ATTEMPTS - 1 {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        t += 1;
        assert_eq!(sup.row(&vm).unwrap().state, State::Stopping);
    }
    assert_eq!(sup.counters().terminate_abandoned, 0);
    let leaked = host.alive()[0];
    sup.on_message(&vm, &stats_event(), t);
    sup.tick(t);
    // The run is over and the row holds no pid, but the process may still be there: it was not terminated, so it
    // is not counted as a forced termination, it still counts against the live cap, and the VM cannot start a
    // second worker beside it.
    let row = sup.row(&vm).unwrap();
    assert_eq!((row.state, row.pid), (State::Failed, None));
    assert_eq!(row.detail, Some("process could not be ended"));
    assert_eq!(sup.counters().forced_terminations, 0);
    assert_eq!(sup.live_count(), 1);
    assert_eq!(
        sup.start(&vm, t + 1).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(sup.remove(&vm).unwrap_err().code, ErrorCode::InvalidState);
    assert_eq!(host.alive().len(), 1);
    assert_eq!(sup.counters().terminate_abandoned, 1);
    assert_eq!(
        sup.counters().terminate_failures,
        u64::from(MAX_TERMINATE_ATTEMPTS)
    );
    sup.tick(t + 1);
    assert_eq!(
        sup.counters().terminate_failures,
        u64::from(MAX_TERMINATE_ATTEMPTS),
        "no more attempts"
    );
    // The host sees the process go: the VM can start again.
    sup.on_exit(&vm, leaked);
    assert_eq!(sup.live_count(), 0);
    sup.start(&vm, t + 2).unwrap();
}

#[test]
fn a_process_that_is_already_gone_ends_the_run_at_once() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_terminate_finds_no_process(true);
    sup.kill(&vm, 0).unwrap();
    sup.tick(KILL_WAIT_MS);
    let row = sup.row(&vm).unwrap();
    assert_eq!((row.state, row.pid), (State::Stopped, None));
    assert_eq!(sup.counters().terminate_failures, 0);
    assert_eq!(sup.counters().forced_terminations, 1);
}

/// A worker that completes the handshake but then only sends `Stats`, never `Running`.
fn chatty_until_acked(sup: &mut Supervisor, host: &FakeHost, vm: &str, now: u64) {
    let pid = pid_of(sup, vm);
    sup.on_message(vm, &worker_hello(), now);
    let (id, _) = last_request(host, pid);
    sup.on_message(
        vm,
        &reply(
            id,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        now,
    );
    let (id, _) = last_request(host, pid);
    sup.on_message(vm, &reply(id, ReplyBody::Ack), now);
}

#[test]
fn a_worker_that_acks_the_start_but_never_runs_is_failed() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    chatty_until_acked(&mut sup, &host, &vm, 1);
    for t in (2_000..=30_000).step_by(1_000) {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        assert_eq!(sup.row(&vm).unwrap().state, State::Starting, "{t}");
    }
    sup.on_message(&vm, &stats_event(), 30_001);
    sup.tick(30_001);
    assert_eq!(sup.counters().start_timeouts, 1);
    assert_eq!(sup.row(&vm).unwrap().state, State::Failed);
    assert_eq!(host.alive().len(), 0);
}

#[test]
fn a_state_reply_to_the_start_sets_the_row_state() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    let pid = pid_of(&sup, &vm);
    sup.on_message(&vm, &worker_hello(), 1);
    let (id, _) = last_request(&host, pid);
    sup.on_message(
        &vm,
        &reply(
            id,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        1,
    );
    let (id, _) = last_request(&host, pid);
    sup.on_message(&vm, &reply(id, ReplyBody::State(State::Running)), 2);
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
    // Running is not subject to the start timeout.
    sup.on_message(&vm, &stats_event(), 40_000);
    sup.tick(40_000);
    assert_eq!(sup.counters().start_timeouts, 0);
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
}

#[test]
fn a_graceful_stop_has_a_deadline_whatever_the_worker_says() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.stop(&vm, Some(1_000), 100).unwrap();
    let deadline = 100 + 1_000 + KILL_WAIT_MS;
    for t in (2_000..deadline).step_by(1_000) {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        assert_eq!(sup.row(&vm).unwrap().state, State::Stopping, "{t}");
    }
    sup.on_message(&vm, &stats_event(), deadline);
    sup.tick(deadline);
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.ending),
        (State::Stopped, Some(Ending::HostStopped))
    );
    assert_eq!(sup.counters().forced_terminations, 1);
    assert_eq!(host.alive().len(), 0);
}

#[test]
fn a_stop_without_a_grace_waits_the_longest_and_a_longer_grace_is_refused() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    assert_eq!(
        sup.stop(&vm, Some(MAX_SHUTDOWN_WAIT_MS + 1), 0)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(sup.row(&vm).unwrap().state, State::Running);
    sup.stop(&vm, None, 0).unwrap();
    let deadline = MAX_SHUTDOWN_WAIT_MS + KILL_WAIT_MS;
    sup.on_message(&vm, &stats_event(), deadline - 1);
    sup.tick(deadline - 1);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopping);
    sup.on_message(&vm, &stats_event(), deadline);
    sup.tick(deadline);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
}

#[test]
fn a_worker_that_says_it_is_stopping_gets_a_deadline_too() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.on_message(
        &vm,
        &Message::Event(Event::State {
            state: State::Stopping,
            reason: None,
        }),
        500,
    );
    let deadline = 500 + MAX_SHUTDOWN_WAIT_MS + KILL_WAIT_MS;
    sup.on_message(&vm, &stats_event(), deadline - 1);
    sup.tick(deadline - 1);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopping);
    sup.on_message(&vm, &stats_event(), deadline);
    sup.tick(deadline);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
}

#[test]
fn a_kill_after_a_graceful_stop_pulls_the_deadline_in() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    sup.stop(&vm, Some(20_000), 0).unwrap();
    sup.kill(&vm, 1_000).unwrap();
    let t = 1_000 + KILL_WAIT_MS;
    sup.on_message(&vm, &stats_event(), t);
    sup.tick(t);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
}

#[test]
fn a_kill_on_a_quiet_worker_ends_as_a_forced_stop_not_as_silence() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    // Quiet since t=1; the kill comes after more than the silence timeout would allow.
    sup.kill(&vm, 9_000).unwrap();
    // Past the silence timeout, before the kill deadline: still waiting for the forced stop.
    sup.tick(11_001);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopping);
    sup.tick(9_000 + KILL_WAIT_MS);
    let row = sup.row(&vm).unwrap();
    assert_eq!(
        (row.state, row.ending),
        (State::Stopped, Some(Ending::HostStopped))
    );
    assert_eq!(sup.counters().silent_workers, 0);
    assert_eq!(sup.counters().forced_terminations, 1);
}

#[test]
fn a_stale_attempt_count_does_not_carry_into_a_new_run() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_fail_terminate(true);
    sup.kill(&vm, 0).unwrap();
    let mut t = KILL_WAIT_MS;
    for _ in 0..MAX_TERMINATE_ATTEMPTS / 2 {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        t += 1;
    }
    // The process then exits on its own, and a new run starts and has the same trouble.
    let pid = pid_of(&sup, &vm);
    sup.on_exit(&vm, pid);
    sup.start(&vm, t).unwrap();
    run_handshake(&mut sup, &host, &vm, t + 1);
    sup.kill(&vm, t + 2).unwrap();
    for u in (t + 2 + KILL_WAIT_MS..).take(MAX_TERMINATE_ATTEMPTS as usize - 1) {
        sup.on_message(&vm, &stats_event(), u);
        sup.tick(u);
    }
    assert_eq!(
        sup.counters().terminate_abandoned,
        0,
        "the new run gets its full allowance of attempts"
    );
}

#[test]
fn an_orphan_that_is_gone_by_the_scan_counts_as_ended() {
    let (mut sup, _host) = setup(Config::default());
    let mut table = FakeProcessTable {
        entries: vec![ProcEntry {
            pid: Pid(7),
            is_worker: true,
        }],
        kill_fails: vec![],
        kill_gone: vec![Pid(7)],
        killed: vec![],
    };
    let report = sup.reap_orphans(&mut table);
    assert_eq!(
        (report.found, report.killed, report.kill_failures),
        (1, 1, 0)
    );
    assert_eq!(sup.counters().orphan_kill_failures, 0);
}

#[test]
fn the_orphan_scan_clears_a_process_that_was_given_up_on() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    run_handshake(&mut sup, &host, &vm, 1);
    host.set_fail_terminate(true);
    sup.kill(&vm, 0).unwrap();
    let mut t = KILL_WAIT_MS;
    for _ in 0..MAX_TERMINATE_ATTEMPTS {
        sup.on_message(&vm, &stats_event(), t);
        sup.tick(t);
        t += 1;
    }
    let leaked = host.alive()[0];
    assert_eq!(sup.start(&vm, t).unwrap_err().code, ErrorCode::InvalidState);
    let mut table = FakeProcessTable {
        entries: vec![ProcEntry {
            pid: leaked,
            is_worker: true,
        }],
        kill_fails: vec![],
        kill_gone: vec![],
        killed: vec![],
    };
    let report = sup.reap_orphans(&mut table);
    assert_eq!((report.found, report.killed), (1, 1));
    assert_eq!(sup.live_count(), 0);
    host.set_fail_terminate(false);
    sup.start(&vm, t + 1).unwrap();
}

#[test]
fn a_kill_during_the_handshake_never_starts_the_guest() {
    let (mut sup, host, vm) = one();
    sup.start(&vm, 0).unwrap();
    let pid = pid_of(&sup, &vm);
    sup.on_message(&vm, &worker_hello(), 1);
    let (id, _) = last_request(&host, pid);
    sup.kill(&vm, 2).unwrap();
    sup.on_message(
        &vm,
        &reply(
            id,
            ReplyBody::Hello {
                proto: 1,
                caps: vec![],
            },
        ),
        3,
    );
    assert!(
        !host.sent_to(pid).iter().any(|m| matches!(
            m,
            Message::Request {
                request: Request::Start(_),
                ..
            }
        )),
        "start was sent to a killed VM"
    );
    sup.tick(2 + KILL_WAIT_MS);
    assert_eq!(sup.row(&vm).unwrap().state, State::Stopped);
    assert_eq!(sup.counters().violations, 0);
}

#[test]
fn a_name_that_reads_as_an_id_is_refused() {
    // Ids are never reused, so a request for a removed VM must find nothing, not a later VM named like it.
    let (mut sup, _, vm) = one();
    sup.remove(&vm).unwrap();
    assert_eq!(
        sup.define(&vm, spec()).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(sup.resolve(&vm), None);
    assert_eq!(
        sup.define("vm-77", spec()).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    for name in ["vm-", "vm-a1", "vm1", "my-vm-1"] {
        sup.define(name, spec()).unwrap();
    }
}
