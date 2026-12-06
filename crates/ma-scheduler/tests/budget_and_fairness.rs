use std::time::{Duration, Instant};

use ma_core::config::SchedulerConfig;
use ma_core::ids::InvocationId;
use ma_core::traits::HostResourceSnapshot;
use ma_scheduler::breaker::{BreakerState, SpawnBreaker};
use ma_scheduler::budget::{
    BudgetTracker, PriorityTier, QueuedCandidate, ResourceRequest, select_next_admissible,
};

fn host(memory_mib: u64, cpu_cores: u32, disk_mib: u64) -> HostResourceSnapshot {
    HostResourceSnapshot {
        total_memory_bytes: memory_mib * 1024 * 1024,
        available_memory_bytes: memory_mib * 1024 * 1024,
        cpu_cores,
        disk_free_bytes: disk_mib * 1024 * 1024,
        pressure_brake_active: false,
    }
}

#[test]
fn normal_saturation_preserves_reserved_consultation_headroom_floor() {
    let config = SchedulerConfig {
        vcpu_oversubscription: 2.0,
        reserved_consult_ratio: 0.20,
        reserved_consult_min_memory_mib: 1024,
        reserved_consult_min_vcpus: 2,
        max_sandboxes: 8,
        ..SchedulerConfig::default()
    };
    // Host: 4096 MiB RAM, 4 cores (= 8 vCPUs at 2.0x), 10240 MiB disk.
    // Consult floor: max(20% of 4096 = 820, 1024) = 1024 MiB RAM; max(20% of 8 = 2, 2) = 2 vCPUs.
    // Normal ceiling: 3072 MiB RAM, 6 vCPUs, 8192 MiB disk, 6 sandboxes.
    let snap = host(4096, 4, 10_240);
    let mut tracker = BudgetTracker::new(&config);

    let normal_req = ResourceRequest {
        vcpus: 2,
        memory_mib: 1024,
        scratch_disk_mib: 1024,
    };

    // Admit 3 normal invocations -> uses 3072 MiB RAM, 6 vCPUs (100% of normal ceiling).
    for _ in 0..3 {
        assert!(tracker.can_admit(&snap, "pr-review", PriorityTier::Normal, normal_req));
        tracker.reserve("pr-review", normal_req);
    }

    // A 4th normal invocation must be denied even though 1024 MiB RAM & 2 vCPUs remain free.
    assert!(!tracker.can_admit(
        &snap,
        "pr-review",
        PriorityTier::Normal,
        ResourceRequest {
            vcpus: 1,
            memory_mib: 256,
            scratch_disk_mib: 256,
        }
    ));

    // A consultation invocation using the reserved headroom floor MUST be admitted!
    assert!(tracker.can_admit(&snap, "pr-review", PriorityTier::Consult, normal_req));
    tracker.reserve("pr-review", normal_req);
    assert_eq!(tracker.active_sandboxes(), 4);
    assert_eq!(tracker.used_memory_mib(), 4096);
    assert_eq!(tracker.used_vcpus(), 8);
}

#[test]
fn enforces_strict_disk_budget_vcpu_oversubscription_and_per_flow_cap() {
    let config = SchedulerConfig {
        vcpu_oversubscription: 2.0,
        reserved_consult_ratio: 0.0,
        reserved_consult_min_memory_mib: 0,
        reserved_consult_min_vcpus: 0,
        max_sandboxes: 10,
        ..SchedulerConfig::default()
    };
    let snap = host(8192, 2, 2048); // 4 vCPUs with 2.0x oversubscription, 2048 MiB disk
    let mut tracker = BudgetTracker::with_per_flow_cap(&config, Some(2));

    let req = ResourceRequest {
        vcpus: 2,
        memory_mib: 512,
        scratch_disk_mib: 1024,
    };

    assert!(tracker.can_admit(&snap, "flow-a", PriorityTier::Normal, req));
    tracker.reserve("flow-a", req);
    assert!(tracker.can_admit(&snap, "flow-a", PriorityTier::Normal, req));
    tracker.reserve("flow-a", req);

    // 4 vCPUs used (2.0x of 2 cores) and 2048 MiB disk used (1:1). Next fails even for flow-b.
    assert!(!tracker.can_admit(
        &snap,
        "flow-b",
        PriorityTier::Normal,
        ResourceRequest {
            vcpus: 1,
            memory_mib: 256,
            scratch_disk_mib: 128,
        }
    ));

    // Releasing one frees 2 vCPUs and 1024 MiB disk; flow-a still has 1 active (< per-flow cap 2).
    tracker.release("flow-a", req);
    assert!(tracker.can_admit(&snap, "flow-a", PriorityTier::Normal, req));
    tracker.reserve("flow-a", req);

    // Increase disk/CPU to verify per-flow cap blocks flow-a at 2 while allowing flow-b.
    let big_snap = host(16_384, 8, 16_384);
    assert!(!tracker.can_admit(&big_snap, "flow-a", PriorityTier::Normal, req));
    assert!(tracker.can_admit(&big_snap, "flow-b", PriorityTier::Normal, req));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end fairness and aged-backfilling timeline scenario"
)]
fn round_robin_fairness_and_starvation_threshold_aged_backfilling() {
    let config = SchedulerConfig {
        vcpu_oversubscription: 2.0,
        reserved_consult_ratio: 0.20,
        reserved_consult_min_memory_mib: 512,
        reserved_consult_min_vcpus: 1,
        max_sandboxes: 8,
        starvation_threshold: Duration::from_secs(30),
        ..SchedulerConfig::default()
    };
    // Host 4096 MiB, consult floor = max(820, 512) = 820 -> normal ceiling = 3276 MiB.
    let snap = host(4096, 4, 20_480);
    let mut tracker = BudgetTracker::new(&config);
    let now = Instant::now();

    // 1. Round-robin across flows when multiple flows are queued
    let a1 = InvocationId::new();
    let a2 = InvocationId::new();
    let b1 = InvocationId::new();
    let small = ResourceRequest {
        vcpus: 1,
        memory_mib: 512,
        scratch_disk_mib: 256,
    };
    let queue = vec![
        QueuedCandidate {
            invocation_id: a1.clone(),
            flow_name: "flow-a".to_owned(),
            priority: PriorityTier::Normal,
            resources: small,
            enqueued_at: now,
        },
        QueuedCandidate {
            invocation_id: a2.clone(),
            flow_name: "flow-a".to_owned(),
            priority: PriorityTier::Normal,
            resources: small,
            enqueued_at: now,
        },
        QueuedCandidate {
            invocation_id: b1.clone(),
            flow_name: "flow-b".to_owned(),
            priority: PriorityTier::Normal,
            resources: small,
            enqueued_at: now,
        },
    ];

    let first = select_next_admissible(
        &tracker,
        &snap,
        &queue,
        None,
        now,
        config.starvation_threshold,
    )
    .unwrap();
    assert_eq!(first, a1);
    let second = select_next_admissible(
        &tracker,
        &snap,
        &queue[1..],
        Some("flow-a"),
        now,
        config.starvation_threshold,
    )
    .unwrap();
    // Must rotate to flow-b rather than giving flow-a a second consecutive slot!
    assert_eq!(second, b1);

    // 2. Aged backfilling: occupy 2048 MiB so 1228 MiB normal RAM remains.
    // A large 2048 MiB invocation cannot fit yet; a small 512 MiB invocation fits.
    let occ = ResourceRequest {
        vcpus: 2,
        memory_mib: 2048,
        scratch_disk_mib: 512,
    };
    tracker.reserve("flow-x", occ);

    let large_id = InvocationId::new();
    let small_id = InvocationId::new();
    let consult_id = InvocationId::new();
    let large = ResourceRequest {
        vcpus: 2,
        memory_mib: 2048,
        scratch_disk_mib: 512,
    };

    // Before starvation_threshold: small backfills ahead of large!
    let fresh_queue = vec![
        QueuedCandidate {
            invocation_id: large_id.clone(),
            flow_name: "flow-large".to_owned(),
            priority: PriorityTier::Normal,
            resources: large,
            enqueued_at: now,
        },
        QueuedCandidate {
            invocation_id: small_id.clone(),
            flow_name: "flow-small".to_owned(),
            priority: PriorityTier::Normal,
            resources: small,
            enqueued_at: now,
        },
    ];
    let backfilled = select_next_admissible(
        &tracker,
        &snap,
        &fresh_queue,
        None,
        now + Duration::from_secs(5),
        config.starvation_threshold,
    );
    assert_eq!(backfilled, Some(small_id.clone()));

    // Past starvation_threshold: small backfill MUST be blocked so large does not starve!
    let blocked = select_next_admissible(
        &tracker,
        &snap,
        &fresh_queue,
        None,
        now + Duration::from_secs(35),
        config.starvation_threshold,
    );
    assert_eq!(blocked, None);

    // Even while normal backfill is blocked for a starved large job, a Consult invocation MUST still be admitted!
    let mut with_consult = fresh_queue.clone();
    with_consult.push(QueuedCandidate {
        invocation_id: consult_id.clone(),
        flow_name: "flow-consult".to_owned(),
        priority: PriorityTier::Consult,
        resources: small,
        enqueued_at: now + Duration::from_secs(35),
    });
    let chosen_consult = select_next_admissible(
        &tracker,
        &snap,
        &with_consult,
        None,
        now + Duration::from_secs(35),
        config.starvation_threshold,
    );
    assert_eq!(chosen_consult, Some(consult_id));

    // Once occupied lease releases, the starved large invocation is admitted immediately.
    tracker.release("flow-x", occ);
    let admitted_large = select_next_admissible(
        &tracker,
        &snap,
        &fresh_queue,
        None,
        now + Duration::from_secs(36),
        config.starvation_threshold,
    );
    assert_eq!(admitted_large, Some(large_id));
}

#[test]
fn spawn_breaker_trips_after_consecutive_vmm_boot_faults_and_recovers_after_cooldown() {
    let mut breaker = SpawnBreaker::new(3, Duration::from_secs(10));
    let t0 = Instant::now();

    assert_eq!(breaker.state(), BreakerState::Closed);
    assert!(breaker.allow_spawn(t0));

    assert!(!breaker.record_vmm_boot_failure(t0));
    assert!(!breaker.record_vmm_boot_failure(t0));
    // 3rd consecutive VMM boot failure trips open!
    assert!(breaker.record_vmm_boot_failure(t0));
    assert_eq!(breaker.state(), BreakerState::Open);
    assert!(!breaker.allow_spawn(t0 + Duration::from_secs(5)));

    // After cooldown, transitions to HalfOpen and allows one probe.
    assert!(breaker.allow_spawn(t0 + Duration::from_secs(11)));
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
    // Second concurrent probe denied while half-open probe is in flight.
    assert!(!breaker.allow_spawn(t0 + Duration::from_secs(11)));

    // Success resets and closes breaker.
    breaker.record_vmm_boot_success();
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert!(breaker.allow_spawn(t0 + Duration::from_secs(12)));
}
