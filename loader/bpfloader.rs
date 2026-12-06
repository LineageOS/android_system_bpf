/*
 * Copyright (C) 2024 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! BPF loader for system and vendor applications

#[allow(dead_code, missing_docs)]
pub mod wattson_luts {
    include!(concat!(env!("OUT_DIR"), "/wattson_luts.rs"));
}

use android_ids::{AID_GRAPHICS, AID_MEDIA_RW, AID_ROOT, AID_SYSTEM};
use android_logger::AndroidLogger;
use anyhow::{anyhow, ensure};
use libbpf_rs::{
    AsRawLibbpf, MapCore, ObjectBuilder, OpenObject, OpenProgramMut, PrintLevel, ProgramType,
    set_print,
};
use libbpf_sys::{bpf_map__autocreate, bpf_program__set_type};
use libc::{
    S_IRGRP, S_IROTH, S_IRUSR, S_IRWXG, S_IRWXO, S_IRWXU, S_ISVTX, S_IWGRP, S_IWOTH, S_IWUSR,
    mode_t, uname, utsname,
};
use log::{Level, LevelFilter, Log, Metadata, Record, SetLoggerError, debug, error, info, warn};
use rustutils::android::system_properties;
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::{
    cmp::max,
    env, fs,
    fs::{File, Permissions},
    io::{LineWriter, Write},
    os::fd::FromRawFd,
    os::unix::fs::{PermissionsExt, chown},
    panic,
    path::Path,
    sync::{Arc, Mutex},
};

const fn kver(a: u32, b: u32, c: u32) -> u32 {
    (a << 24) + (b << 16) + c
}

const KVER_NONE: u32 = kver(0, 0, 0);
const KVER_6_1: u32 = kver(6, 1, 0);
const KVER_6_12: u32 = kver(6, 12, 0);
const KVER_INF: u32 = 0xFFFFFFFF;

enum KernelLevel {
    // Commented out unused due to rust complaining...
    // EMERG = 0,
    // ALERT = 1,
    // CRIT = 2,
    ERR = 3,
    WARNING = 4,
    // NOTICE = 5,
    INFO = 6,
    DEBUG = 7,
}

fn level_to_kern_level(level: &Level) -> u8 {
    let result = match level {
        Level::Error => KernelLevel::ERR,
        Level::Warn => KernelLevel::WARNING,
        Level::Info => KernelLevel::INFO,
        Level::Debug => KernelLevel::DEBUG,
        Level::Trace => KernelLevel::DEBUG,
    };
    result as u8
}

/// A logger implementation to enable bpfloader to write to kmsg on error as
/// bpfloader runs at early init prior to the availability of standard Android
/// logging. If a crash were to occur, we can disrupt boot, and therefore we
/// need the ability to access the logs on the serial port.
pub struct BpfKmsgLogger {
    log_level: LevelFilter,
    tag: String,
    kmsg_writer: Arc<Mutex<Box<dyn Write + Send>>>,
    a_logger: AndroidLogger,
}

impl Log for BpfKmsgLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.log_level || self.a_logger.enabled(metadata)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }

        if record.metadata().level() <= self.log_level {
            let mut writer = self.kmsg_writer.lock().unwrap();
            write!(
                writer,
                "<{}>{}: {}",
                level_to_kern_level(&record.level()),
                self.tag,
                record.args()
            )
            .unwrap();
            let _ = writer.flush();
        }
        self.a_logger.log(record);
    }

    fn flush(&self) {}
}

impl BpfKmsgLogger {
    /// Initialize the logger
    pub fn init(kmsg_file: File) -> Result<(), SetLoggerError> {
        let alog_level = LevelFilter::Info;
        let kmsg_level = LevelFilter::Error;

        let log_config = android_logger::Config::default()
            .with_tag("BpfLoader-rs")
            .with_max_level(alog_level)
            .with_log_buffer(android_logger::LogId::Main)
            .format(|buf, record| writeln!(buf, "{}", record.args()));

        let writer = Box::new(LineWriter::new(kmsg_file)) as Box<dyn Write + Send>;
        log::set_max_level(max(alog_level, kmsg_level));
        log::set_boxed_logger(Box::new(BpfKmsgLogger {
            log_level: kmsg_level,
            tag: "BpfLoader-rs".to_string(),
            kmsg_writer: Arc::new(Mutex::new(writer)),
            a_logger: AndroidLogger::new(log_config),
        }))
    }
}

fn libbpf_print(level: PrintLevel, mut msg: String) {
    if msg.ends_with('\n') {
        msg.pop();
    }
    match level {
        PrintLevel::Debug => debug!("{msg}"),
        PrintLevel::Info => info!("{msg}"),
        PrintLevel::Warn => warn!("{msg}"),
    }
}

struct MapDesc {
    name: &'static str,
    perms: mode_t,
    owner: u32,
    group: u32,
    // Map is loaded if kernel_version() is >= min_kver and < max_kver
    min_kver: u32,
    max_kver: u32,
}

impl MapDesc {
    pub const fn new(group: u32, perms: mode_t, name: &'static str) -> Self {
        MapDesc { name, perms, owner: AID_ROOT, group, min_kver: KVER_NONE, max_kver: KVER_INF }
    }

    pub const fn new_kver(group: u32, perms: mode_t, min_kver: u32, name: &'static str) -> Self {
        MapDesc { name, perms, owner: AID_ROOT, group, min_kver, max_kver: KVER_INF }
    }
}

struct ProgDesc {
    name: &'static str,
    owner: u32,
    group: u32,
    // Prog is loaded if kernel_version() is >= min_kver and < max_kver
    min_kver: u32,
    max_kver: u32,
    auto_attach: bool,
}

impl ProgDesc {
    pub const fn new(group: u32, name: &'static str) -> Self {
        ProgDesc {
            name,
            owner: AID_ROOT,
            group,
            min_kver: KVER_NONE,
            max_kver: KVER_INF,
            auto_attach: false,
        }
    }

    pub const fn new_kver(group: u32, min_kver: u32, name: &'static str) -> Self {
        ProgDesc { name, owner: AID_ROOT, group, min_kver, max_kver: KVER_INF, auto_attach: false }
    }
}

#[derive(Clone)]
struct BpfFileDesc {
    filename: &'static str,
    // Maps and Progs are pinned under /sys/fs/bpf/<prefix>.
    prefix: &'static str,
    // Warning: setting this to 'true' will cause the system to boot loop if there are any issues
    // loading the bpf program.
    critical: bool,
    // If this is true, maps and programs in the bpf object file are not loaded.
    skip_on_user: bool,
    // If this is true, the file is allowed to be missing.
    allow_missing: bool,
    maps: &'static [MapDesc],
    progs: &'static [ProgDesc],
}

const PERM_GRW: mode_t = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP;
const PERM_GRO: mode_t = S_IRUSR | S_IWUSR | S_IRGRP;
const PERM_GWO: mode_t = S_IRUSR | S_IWUSR | S_IWGRP;
const PERM_UGR: mode_t = S_IRUSR | S_IRGRP;
const PERM_ORW: mode_t = PERM_GRW | S_IROTH | S_IWOTH;
const PERM_ORO: mode_t = PERM_GRO | S_IROTH;
const PERM_OWO: mode_t = PERM_GWO | S_IWOTH;

const GID_ROOT: u32 = AID_ROOT;
const GID_SYSTEM: u32 = AID_SYSTEM;
const GID_GRAPHICS: u32 = AID_GRAPHICS;
const GID_MEDIA_RW: u32 = AID_MEDIA_RW;

const BPF_FILE_DESC_DEFAULT: BpfFileDesc = BpfFileDesc {
    filename: "",
    prefix: "",
    critical: false,
    skip_on_user: false,
    allow_missing: false,
    maps: &[],
    progs: &[],
};

// Sections like .rodata, .rodata.str1.1, etc. do not require pinning
const OPTIONAL_SEC: &[&str] = &[".data", ".kconfig", ".rodata", ".inner"];

const CPUSTATS_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/cpustats/cpustats.bpf",
    prefix: "cpustats/",
    critical: false,
    skip_on_user: false,
    allow_missing: true,
    maps: &[
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_enabled_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRO, "cpustats_ringbuf_reserve_failures_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_x86_perf_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRO, "cpu_stat_events_percpu"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_0"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_1"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_2"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_3"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_4"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_5"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_6"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_7"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_8"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_9"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_10"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_11"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_12"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_13"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_14"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpustats_ringbuf_15"),
    ],
    progs: &[
        ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "bpf_prog_sched_switch_arm64") },
        ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "bpf_prog_cpu_frequency") },
        ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "bpf_prog_sched_switch_x86") },
        ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "bpf_prog_sched_process_free") },
        ProgDesc::new(GID_SYSTEM, "bpf_prog_test_inject"),
    ],
};

const FILE_ARR: &[BpfFileDesc] = &[
    BpfFileDesc {
        filename: "/system/etc/bpf/cputimeinstate/timeInState.bpf",
        prefix: "cputimeinstate/",
        maps: &[
            MapDesc::new(GID_SYSTEM, PERM_OWO, "cpu_last_pid_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "cpu_last_update_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "cpu_policy_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "freq_to_idx_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "nr_active_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "pid_task_aggregation_map"),
            MapDesc::new(GID_SYSTEM, PERM_ORO, "pid_time_in_state_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "pid_tracked_hash_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "pid_tracked_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "policy_freq_idx_map"),
            MapDesc::new(GID_SYSTEM, PERM_OWO, "policy_nr_active_map"),
            MapDesc::new(GID_SYSTEM, PERM_ORW, "total_time_in_state_map"),
            MapDesc::new(GID_SYSTEM, PERM_ORW, "uid_concurrent_times_map"),
            MapDesc::new(GID_SYSTEM, PERM_ORW, "uid_last_update_map"),
            MapDesc::new(GID_SYSTEM, PERM_ORW, "uid_time_in_state_map"),
        ],
        progs: &[
            ProgDesc::new(GID_SYSTEM, "tracepoint_power_cpu_frequency"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_sched_sched_process_free"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_sched_sched_switch"),
        ],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/fuseMedia.bpf",
        progs: &[ProgDesc::new(GID_MEDIA_RW, "fuse_media")],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/gpuMem.bpf",
        maps: &[MapDesc::new(GID_GRAPHICS, PERM_GRO, "gpu_mem_total_map")],
        progs: &[ProgDesc::new(GID_GRAPHICS, "tracepoint_gpu_mem_gpu_mem_total")],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/gpuWork.bpf",
        maps: &[
            MapDesc::new(GID_GRAPHICS, PERM_GRW, "gpu_work_map"),
            MapDesc::new(GID_GRAPHICS, PERM_GRW, "gpu_work_global_data"),
        ],
        progs: &[ProgDesc::new(GID_GRAPHICS, "tracepoint_power_gpu_work_period")],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/memevents/bpfMemEvents.bpf",
        prefix: "memevents/",
        maps: &[
            MapDesc::new(GID_SYSTEM, PERM_GRW, "ams_rb"),
            MapDesc::new(GID_SYSTEM, PERM_GRW, "lmkd_rb"),
        ],
        progs: &[
            ProgDesc::new(GID_SYSTEM, "tracepoint_oom_mark_victim_ams"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_vmscan_mm_vmscan_direct_reclaim_begin_lmkd"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_vmscan_mm_vmscan_direct_reclaim_end_lmkd"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_vmscan_mm_vmscan_kswapd_wake_lmkd"),
            ProgDesc::new(GID_SYSTEM, "tracepoint_vmscan_mm_vmscan_kswapd_sleep_lmkd"),
            ProgDesc::new_kver(
                GID_SYSTEM,
                KVER_6_1,
                "tracepoint_android_vendor_lmk_android_trigger_vendor_lmk_kill_lmkd",
            ),
            ProgDesc::new_kver(
                GID_SYSTEM,
                KVER_6_1,
                "tracepoint_kmem_mm_calculate_totalreserve_pages_lmkd",
            ),
        ],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/memevents/bpfMemEventsTest.bpf",
        prefix: "memevents/",
        skip_on_user: true,
        maps: &[MapDesc::new(GID_SYSTEM, PERM_GRW, "rb")],
        progs: &[
            ProgDesc::new(GID_SYSTEM, "tracepoint_oom_mark_victim"),
            ProgDesc::new(GID_ROOT, "skfilter_oom_kill"),
            ProgDesc::new(GID_ROOT, "skfilter_direct_reclaim_begin"),
            ProgDesc::new(GID_ROOT, "skfilter_direct_reclaim_end"),
            ProgDesc::new(GID_ROOT, "skfilter_kswapd_wake"),
            ProgDesc::new(GID_ROOT, "skfilter_kswapd_sleep"),
            ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "skfilter_android_trigger_vendor_lmk_kill"),
            ProgDesc::new_kver(GID_ROOT, KVER_6_1, "skfilter_calculate_totalreserve_pages"),
        ],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/bpfRingbufProg.bpf",
        critical: true,
        skip_on_user: true,
        maps: &[MapDesc::new(GID_ROOT, PERM_GRW, "test_ringbuf")],
        progs: &[ProgDesc::new(GID_ROOT, "skfilter_ringbuf_test")],
        ..BPF_FILE_DESC_DEFAULT
    },
    BpfFileDesc {
        filename: "/system/etc/bpf/dmabuf/dmabufIter.bpf",
        prefix: "dmabuf/",
        progs: &[ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "iter_dmabuf") }],
        ..BPF_FILE_DESC_DEFAULT
    },
];

#[cfg(target_arch = "x86_64")]
const CYCLE_PER_UID_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/cpucycleperuid/cyclePerUid.bpf",
    prefix: "cpucycleperuid/",
    critical: false,
    skip_on_user: false,
    maps: &[
        MapDesc::new(GID_SYSTEM, PERM_GRW, "last_recorded_cycle_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "last_running_pid_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "uid_cpu_cycle_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "tsc_events"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "desync_counter"),
    ],
    progs: &[ProgDesc::new(GID_SYSTEM, "tp_sched_switch")],
    ..BPF_FILE_DESC_DEFAULT
};

const KERNEL_WAKELOCK_DURATION_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/kernelWakelockDuration.bpf",
    prefix: "kernelwakelockduration/",
    maps: &[MapDesc::new(GID_SYSTEM, PERM_GRO, "program_state")],
    progs: &[
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new(GID_SYSTEM, "tracepoint_power_wakeup_source_activate")
        },
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new(GID_SYSTEM, "tracepoint_power_wakeup_source_deactivate")
        },
    ],
    ..BPF_FILE_DESC_DEFAULT
};

const KERNEL_WAKELOCK_DURATION_TEST_FILE: BpfFileDesc = BpfFileDesc {
    filename: "system/etc/bpf/kernelWakelockDurationTest.bpf",
    prefix: "kernelwakelockduration/",
    skip_on_user: true,
    maps: &[MapDesc::new(GID_SYSTEM, PERM_GRO, "program_state")],
    progs: &[
        ProgDesc::new(GID_SYSTEM, "tracepoint_power_wakeup_source_activate"),
        ProgDesc::new(GID_SYSTEM, "tracepoint_power_wakeup_source_deactivate"),
    ],
    ..BPF_FILE_DESC_DEFAULT
};

const LOCK_CONTENTION_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/lock_contention/bpfLockContention.bpf",
    prefix: "lock_contention/",
    maps: &[
        // Readonly - This is used as a temporary store for calculating latencies,
        // userspace doesn't need to write here.
        MapDesc::new_kver(GID_SYSTEM, PERM_GRO, KVER_6_1, "contention_start_map"),
        // Needs write permission to be cleared by userspace.
        MapDesc::new_kver(GID_SYSTEM, PERM_GRW, KVER_6_1, "contention_latency_map"),
    ],
    progs: &[
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "tracepoint_lock_contention_begin")
        },
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "tracepoint_lock_contention_end")
        },
    ],
    ..BPF_FILE_DESC_DEFAULT
};
const WAKEUPSOURCES_ITERATOR_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/wakeupsources/wakeupsourcesIter.bpf",
    prefix: "wakeupsources/",
    maps: &[MapDesc::new(GID_SYSTEM, PERM_GRW, "rb")],
    progs: &[ProgDesc::new_kver(GID_SYSTEM, KVER_6_12, "iterate_wakeupsources")],
    ..BPF_FILE_DESC_DEFAULT
};

const WATTSON_FILE: BpfFileDesc = BpfFileDesc {
    filename: "/system/etc/bpf/wattson/wattson.bpf",
    prefix: "wattson/",
    maps: &[
        MapDesc::new(GID_SYSTEM, PERM_GRW, "global_soc_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "cpu_state_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "process_attribution_map"),
        MapDesc::new(GID_SYSTEM, PERM_GRW, "processes_cache_map"),
    ],
    progs: &[
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "btf_cpu_frequency")
        },
        ProgDesc { auto_attach: true, ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "btf_cpu_idle") },
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "btf_devfreq_frequency")
        },
        ProgDesc {
            auto_attach: true,
            ..ProgDesc::new_kver(GID_SYSTEM, KVER_6_1, "btf_sched_switch")
        },
    ],
    ..BPF_FILE_DESC_DEFAULT
};

// TODO: Remove this code when fuse-bpf is upstreamed
fn set_fuse_prog_type(prog: OpenProgramMut) -> Result<(), anyhow::Error> {
    let path = Path::new("/sys/fs/fuse/bpf_prog_type_fuse");
    let prog_type_str =
        fs::read_to_string(path).map_err(|e| anyhow!("Failed to read fuse prog type: {e}"))?;
    let prog_type = prog_type_str
        .trim()
        .parse::<u32>()
        .map_err(|e| anyhow!("Failed to parse fuse prog type {prog_type_str}: {e}"))?;
    // SAFETY: If the return value is 0, program type should be updated correctly.
    // prog.set_prog_type can not be used because ProgramType does not contain BPF_PROG_TYPE_FUSE
    if unsafe { bpf_program__set_type(prog.as_libbpf_object().as_ptr(), prog_type) } != 0 {
        return Err(anyhow!("Failed to set fuse prog type {prog_type}"));
    }
    Ok(())
}

fn set_prog_types(open_file: &mut OpenObject) -> Result<(), anyhow::Error> {
    for mut prog in open_file.progs_mut() {
        let section_name =
            prog.section().to_str().ok_or_else(|| anyhow!("Failed to parse prog section name"))?;
        if section_name.starts_with("skfilter/") {
            prog.set_prog_type(ProgramType::SocketFilter);
        } else if section_name.starts_with("fuse/") {
            set_fuse_prog_type(prog)?;
        }
    }
    Ok(())
}

fn create_dir(dir_path: &Path) -> Result<(), anyhow::Error> {
    if dir_path.exists() {
        return Ok(());
    }
    fs::create_dir(dir_path)
        .map_err(|e| anyhow!("Failed to create {}: {e}", dir_path.display()))?;
    // The cast is not unnecessary on all platforms.
    #[allow(clippy::unnecessary_cast)]
    fs::set_permissions(
        dir_path,
        Permissions::from_mode((S_ISVTX | S_IRWXU | S_IRWXG | S_IRWXO) as u32),
    )
    .map_err(|e| anyhow!("Failed to set permissions for {}: {e}", dir_path.display()))?;
    Ok(())
}

fn leading_number(str: &str) -> u32 {
    let mut num_str = String::new();
    for c in str.chars() {
        if c.is_ascii_digit() {
            num_str.push(c);
        } else {
            break;
        }
    }
    num_str.parse().unwrap_or(0)
}

// Parses a kernel release string into a tuple of (major, minor, sub) version numbers.
// Examples:
// - "6.1.128-android14" returns (6, 1, 128)
// - "6.1.128android14" returns (6, 1, 128)
// - "6.1" returns (6, 1, 0)
fn parse_release(release: &str) -> (u32, u32, u32) {
    let mut iter = release.splitn(3, '.');
    let major = leading_number(iter.next().unwrap_or(""));
    let minor = leading_number(iter.next().unwrap_or(""));
    let sub = leading_number(iter.next().unwrap_or(""));
    (major, minor, sub)
}

fn kernel_version() -> Result<u32, anyhow::Error> {
    if let Some(kver_override) = system_properties::read("ro.bpf.kver_override")? {
        let (major, minor, sub) = parse_release(&kver_override);
        return Ok(kver(major, minor, sub));
    }
    let mut buf: MaybeUninit<utsname> = MaybeUninit::zeroed();
    // SAFETY: If uname returns 0, the buf should be properly initialized.
    if unsafe { uname(buf.as_mut_ptr()) } != 0 {
        return Err(anyhow!("Failed to call uname system call."));
    }
    // SAFETY: `uname` returned 0, so the buf should be properly initialized.
    let buf = unsafe { buf.assume_init() };
    // SAFETY: buf.release is part of the utsname struct populated by uname.
    let release_cstr = unsafe { CStr::from_ptr(buf.release.as_ptr()) };
    let release = release_cstr
        .to_str()
        .map_err(|e| anyhow!("utsname release string is not valid UTF-8: {}", e))?;

    let (major, minor, sub) = parse_release(release);
    Ok(kver(major, minor, sub))
}

fn set_skip_loading(
    open_file: &mut OpenObject,
    file_desc: &BpfFileDesc,
    kvers: u32,
) -> Result<(), anyhow::Error> {
    for mut map in open_file.maps_mut() {
        let name =
            map.name().to_str().ok_or_else(|| anyhow!("Failed to parse map name into UTF-8"))?;
        for map_desc in file_desc.maps {
            if map_desc.name == name {
                if kvers < map_desc.min_kver || kvers >= map_desc.max_kver {
                    info!(
                        "skipping map {} min_kver:{:x} max_kver:{:x} kvers:{:x}",
                        name, map_desc.min_kver, map_desc.max_kver, kvers
                    );
                    map.set_autocreate(false)?;
                }
                break;
            }
        }
    }

    for mut prog in open_file.progs_mut() {
        let name =
            prog.name().to_str().ok_or_else(|| anyhow!("Failed to parse prog name into UTF-8"))?;
        for prog_desc in file_desc.progs {
            if prog_desc.name == name {
                if kvers < prog_desc.min_kver || kvers >= prog_desc.max_kver {
                    info!(
                        "skipping program {} min_kver:{:x} max_kver:{:x} kvers:{:x}",
                        name, prog_desc.min_kver, prog_desc.max_kver, kvers
                    );
                    prog.set_autoload(false);
                }
                break;
            }
        }
    }

    Ok(())
}

fn get_sanitized_soc_model() -> Result<String, anyhow::Error> {
    let soc_model = system_properties::read("ro.soc.model")?.unwrap_or_default();
    Ok(soc_model.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect::<String>())
}

fn get_num_possible_cpus() -> u32 {
    if let Ok(content) = std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        let content = content.trim();
        if let Some(pos) = content.find('-') {
            if let Ok(max_id) = content[pos + 1..].parse::<u32>() {
                return max_id + 1;
            }
        } else if let Ok(single_id) = content.parse::<u32>() {
            return single_id + 1;
        }
    }
    32
}

fn populate_wattson_lut(
    open_file: &mut OpenObject,
    model_sanitized: String,
) -> Result<(), anyhow::Error> {
    let lut = match wattson_luts::get_lut(&model_sanitized) {
        Some(l) => l,
        None => return Ok(()),
    };

    for mut map in open_file.maps_mut() {
        let name = match map.name().to_str() {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name.ends_with(".rodata") {
            if let Some(val) = map.initial_value_mut() {
                let lut_size = std::mem::size_of::<wattson_luts::SocLut>();
                if val.len() >= lut_size {
                    // SAFETY: lut is a valid autogenerated SocLut structure
                    let lut_bytes = unsafe {
                        std::slice::from_raw_parts(
                            lut as *const wattson_luts::SocLut as *const u8,
                            lut_size,
                        )
                    };
                    val[..lut_size].copy_from_slice(lut_bytes);

                    let num_possible_cpus = get_num_possible_cpus();
                    let offset = std::mem::offset_of!(wattson_luts::SocLut, num_cpus_in_system);
                    val[offset..offset + 4].copy_from_slice(&num_possible_cpus.to_ne_bytes());
                    info!(
                        "Populated {} gWattsonLut (size: {}) with curves for {}, num_cpus: {}",
                        name, lut_size, model_sanitized, num_possible_cpus
                    );
                } else {
                    warn!(
                        "Skipping unexpected section size for {}: {} bytes (expected >= {})",
                        name,
                        val.len(),
                        lut_size
                    );
                }
            }
        }
    }
    Ok(())
}

fn is_user_build() -> Result<bool, anyhow::Error> {
    if let Some(build_string) = system_properties::read("ro.build.type")? {
        Ok(build_string == "user")
    } else {
        Ok(false)
    }
}

fn libbpf_worker(file_desc: &BpfFileDesc, kvers: u32, is_user: bool) -> Result<(), anyhow::Error> {
    info!("Loading {}", file_desc.filename);
    let is_wattson = file_desc.filename.contains("wattson");
    let mut opt_wattson_model: Option<String> = None;
    if is_wattson {
        let model_sanitized = get_sanitized_soc_model()?;
        if wattson_luts::get_lut(&model_sanitized).is_none() {
            info!(
                "No Wattson LUT found for SoC model: {}. Skipping Wattson loading completely.",
                model_sanitized
            );
            return Ok(());
        }
        opt_wattson_model = Some(model_sanitized);
    }

    if file_desc.skip_on_user && is_user {
        info!("Skip loading {} on user build", file_desc.filename);
        return Ok(());
    }
    let filepath = Path::new(file_desc.filename);
    if !filepath.exists() {
        if file_desc.allow_missing {
            info!("Skipping load of {} as it does not exist", filepath.display());
            return Ok(());
        } else {
            return Err(anyhow!("File {} does not exist", filepath.display()));
        }
    }
    let filename =
        filepath.file_stem().ok_or_else(|| anyhow!("Failed to parse stem from filename"))?;
    let filename = filename.to_str().ok_or_else(|| anyhow!("Failed to parse filename"))?;

    let mut ob = ObjectBuilder::default();
    let mut open_file = ob.open_file(filepath)?;
    // libbpf's open_file attempts to infer the prog type based on the section name. But, some
    // section names are not recognized, so the program type must be set explicitly for them.
    set_prog_types(&mut open_file)?;
    set_skip_loading(&mut open_file, file_desc, kvers)?;
    if is_wattson {
        populate_wattson_lut(&mut open_file, opt_wattson_model.unwrap())?;
    }

    let mut loaded_file = open_file.load()?;

    let is_kernelstats = file_desc.prefix == "kernelstats/";
    let bpffs_path = "/sys/fs/bpf/".to_owned() + file_desc.prefix;
    create_dir(Path::new(&bpffs_path))?;

    for mut map in loaded_file.maps_mut() {
        let mut desc_found = false;
        let name =
            map.name().to_str().ok_or_else(|| anyhow!("Failed to parse map name into UTF-8"))?;
        let name = String::from(name);
        let default_kernelstats_map = [MapDesc::new(GID_SYSTEM, PERM_GRW, "")];
        let maps: &[MapDesc] = if is_kernelstats && file_desc.maps.is_empty() {
            &default_kernelstats_map
        } else {
            file_desc.maps
        };
        for map_desc in maps {
            if map_desc.name.is_empty() || map_desc.name == name {
                desc_found = true;
                // SAFETY: bpf_map__autocreate just returns the field value of libbpf struct
                let autocreate = unsafe { bpf_map__autocreate(map.as_libbpf_object().as_ptr()) };
                if !autocreate {
                    // This map is not loaded
                    continue;
                }

                let pinpath_str = bpffs_path.clone() + "map_" + filename + "_" + &name;

                // bpffs disallows periods in path names, so replace them with underscores
                // to align with libbpf's sanitize_pin_path() behavior.
                let pinpath_sanitized_str = pinpath_str.replace('.', "_");

                let pinpath = Path::new(&pinpath_sanitized_str);
                debug!("Pinning: {}", pinpath.display());
                map.pin(pinpath).map_err(|e| anyhow!("Failed to pin map {name}: {e}"))?;
                fs::set_permissions(pinpath, Permissions::from_mode(map_desc.perms as _)).map_err(
                    |e| {
                        anyhow!(
                            "Failed to set permissions: {} on pinned map {}: {e}",
                            map_desc.perms,
                            pinpath.display()
                        )
                    },
                )?;
                chown(pinpath, Some(map_desc.owner), Some(map_desc.group)).map_err(|e| {
                    anyhow!(
                        "Failed to chown {} with owner: {} group: {} err: {e}",
                        pinpath.display(),
                        map_desc.owner,
                        map_desc.group
                    )
                })?;
                break;
            }
        }
        if !desc_found && OPTIONAL_SEC.iter().any(|&section| name.contains(section)) {
            info!("Optional map descriptor for {name} not found, ignoring");
            continue;
        }

        ensure!(desc_found, "Map descriptor for {name} not found!");
    }

    for mut prog in loaded_file.progs_mut() {
        let mut desc_found = false;
        let name =
            prog.name().to_str().ok_or_else(|| anyhow!("Failed to parse prog name into UTF-8"))?;
        let name = String::from(name);
        let default_kernelstats_prog =
            [ProgDesc { auto_attach: true, ..ProgDesc::new(GID_SYSTEM, "") }];
        let progs: &[ProgDesc] = if is_kernelstats && file_desc.progs.is_empty() {
            &default_kernelstats_prog
        } else {
            file_desc.progs
        };
        for prog_desc in progs {
            if prog_desc.name.is_empty() || prog_desc.name == name {
                desc_found = true;
                if !prog.autoload() {
                    // This program is not loaded
                    continue;
                }
                let pinpath_str = bpffs_path.clone() + "prog_" + filename + "_" + &name;

                // bpffs disallows periods in path names, so replace them with underscores
                // to align with libbpf's sanitize_pin_path() behavior.
                let pinpath_sanitized_str = pinpath_str.replace('.', "_");

                let pinpath = Path::new(&pinpath_sanitized_str);
                if prog_desc.auto_attach {
                    debug!("Auto-attaching program: {}", name);
                    let mut link =
                        prog.attach().map_err(|e| anyhow!("Failed to attach prog {name}: {e}"))?;
                    debug!("Pinning link for {}: {}", name, pinpath.display());
                    link.pin(pinpath).map_err(|e| anyhow!("Failed to pin link for {name}: {e}"))?;
                    info!("Successfully attached and pinned program {}", name);
                    // The Link object's destructor calls bpf_link__destroy(), which
                    // would normally detach the program when the object goes out of scope.
                    // By calling disconnect() here, we modify the link so that the
                    // subsequent bpf_link__destroy() call does not detach the BPF
                    // resource. This, combined with pinning, ensures the attachment
                    // persists after the bpfloader process exits.
                    link.disconnect();
                } else {
                    debug!("Pinning program {}: {}", name, pinpath.display());
                    prog.pin(pinpath).map_err(|e| anyhow!("Failed to pin prog {name}: {e}"))?;
                }
                fs::set_permissions(pinpath, Permissions::from_mode(PERM_UGR as _)).map_err(
                    |e| {
                        anyhow!(
                            "Failed to set permissions on pinned prog {}: {e}",
                            pinpath.display()
                        )
                    },
                )?;
                chown(pinpath, Some(prog_desc.owner), Some(prog_desc.group)).map_err(|e| {
                    anyhow!(
                        "Failed to chown {} with owner: {} group: {} err: {e}",
                        pinpath.display(),
                        prog_desc.owner,
                        prog_desc.group
                    )
                })?;
                break;
            }
        }
        ensure!(desc_found, "Prog descriptor for {name} not found!");
    }
    Ok(())
}

fn get_file_vec() -> Vec<BpfFileDesc> {
    let mut file_vec = FILE_ARR.to_vec();

    if android_bpfprogs_flags::kernel_wakelock_duration() {
        file_vec.push(KERNEL_WAKELOCK_DURATION_FILE);
        file_vec.push(KERNEL_WAKELOCK_DURATION_TEST_FILE);
    }

    if android_bpfprogs_flags::load_bpf_lock_contention() {
        file_vec.push(LOCK_CONTENTION_FILE);
    }

    #[cfg(target_arch = "x86_64")]
    if backstage_power_flags::x86_cpu_energy_attribution() {
        file_vec.push(CYCLE_PER_UID_FILE);
    }

    if android_bpfprogs_flags::use_bpf_wakeup_sources() {
        file_vec.push(WAKEUPSOURCES_ITERATOR_FILE);
    }

    if android_bpfprogs_flags::wattson_on_device() {
        let wattson_disabled =
            system_properties::read_bool("persist.bpf.wattson.disable", false).unwrap_or(false);
        if !wattson_disabled {
            file_vec.push(WATTSON_FILE);
        } else {
            info!("Wattson BPF programs disabled via property");
        }
    }

    if cpustats_flags::cpu_stats_migration_infra_enabled() {
        file_vec.push(CPUSTATS_FILE);
    }

    // Automatically discover and load all BPF files under /system/etc/bpf/kernelstats/
    if android_bpfprogs_flags::load_kernel_telemetry_bpf() {
        if let Ok(entries) = fs::read_dir("/system/etc/bpf/kernelstats") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "bpf") {
                    if let Some(filename) = path.to_str() {
                        file_vec.push(BpfFileDesc {
                            filename: Box::leak(filename.to_string().into_boxed_str()),
                            prefix: "kernelstats/",
                            ..BPF_FILE_DESC_DEFAULT
                        });
                    }
                }
            }
        }
    }

    file_vec
}

fn load_libbpf_progs() {
    info!("Loading libbpf programs");

    let kvers = kernel_version().unwrap_or(KVER_NONE);
    let is_user = is_user_build().unwrap_or(false);
    let file_vec = get_file_vec();

    for file_desc in file_vec {
        if let Err(e) = libbpf_worker(&file_desc, kvers, is_user) {
            if file_desc.critical {
                panic!("Error when loading {0}: {e}", file_desc.filename);
            } else {
                error!("Error when loading {0}: {e}", file_desc.filename);
            }
        };
    }
}

fn main() {
    let kmsg_fd = env::var("ANDROID_FILE__dev_kmsg").unwrap().parse::<i32>().unwrap();
    // SAFETY: The init script opens this file for us
    let kmsg_file = unsafe { File::from_raw_fd(kmsg_fd) };

    if let Err(logger) = BpfKmsgLogger::init(kmsg_file) {
        error!("BpfLoader-rs: log::setlogger failed: {logger}");
    }

    // Redirect panic messages to both logcat and serial port
    panic::set_hook(Box::new(|panic_info| {
        error!("{panic_info}");
    }));

    // Enable logging from libbpf
    set_print(Some((PrintLevel::Debug, libbpf_print)));

    load_libbpf_progs();
    info!("Loading legacy BPF progs");

    if let Err(e) = create_dir(Path::new("/sys/fs/bpf/vendor")) {
        panic!("Error during mkdir /sys/fs/bpf/vendor: {e}");
    };

    // SAFETY: Linking in the existing legacy vendor bpfloader functionality.
    // The following bindgen function can abort() or exit() on failure,
    // but will usually execve().
    unsafe {
        bpf_android_bindgen::vendorBpfLoader();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_parse_release() {
        assert_eq!(parse_release("6.1.128-android14-11-g213d628eb429-ab13297919"), (6, 1, 128));
        assert_eq!(parse_release("6.1.128_android14"), (6, 1, 128));
        assert_eq!(parse_release("6.1.128.4"), (6, 1, 128));
        assert_eq!(parse_release("6.1.android14"), (6, 1, 0));
        assert_eq!(parse_release("6.1-android14"), (6, 1, 0));
        assert_eq!(parse_release("6.1"), (6, 1, 0));
        assert_eq!(parse_release("6"), (6, 0, 0));
        assert_eq!(parse_release("android14"), (0, 0, 0));
    }
}
