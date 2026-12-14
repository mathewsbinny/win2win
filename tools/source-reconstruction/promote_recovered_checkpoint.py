"""Build a recovered startup project twice and verify it through the native PE entry."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

import pefile

from assemble_recovered_project import assemble


def digest(data):
    return sha256(data).hexdigest()


def run(command, log):
    with log.open("wb") as stream:
        process = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=180)
    if process.returncode:
        raise ValueError(f"command failed with status {process.returncode}; see {log.name}")


def verify_image_inputs(manifest, original_image):
    ranges = manifest.get("image_ranges", {})
    if not ranges:
        return None
    if original_image is None:
        raise ValueError("checkpoint requires --original-image to bind its image ranges")
    original_image = original_image.resolve(strict=True)
    data = original_image.read_bytes()
    image_sha256 = digest(data)
    if image_sha256 != manifest["original_image_sha256"]:
        raise ValueError("checkpoint input image digest differs from recovery evidence")
    with pefile.PE(data=data, fast_load=True) as pe:
        for name, binding in ranges.items():
            rva = binding["va"] - pe.OPTIONAL_HEADER.ImageBase
            offset = pe.get_offset_from_rva(rva)
            size = binding["size"]
            if (offset != binding["file_offset"] or size <= 0 or offset < 0 or offset + size > len(data)
                    or digest(data[offset:offset + size]) != binding["sha256"]):
                raise ValueError(f"checkpoint image range differs: {name}")
    return {"path": str(original_image), "image_sha256": image_sha256, "ranges": ranges}



def record_startup_failure(executable, env, out, build, launch, process, expected_slot):
    """Keep the original observation and replay with generated PE-slot tracing."""
    replay_dir = out / f"{build}-launch-{launch}-replay"
    replay_dir.mkdir()
    command = [str(executable)]
    trace_environment = dict(env, WIN2WIN_CHECKPOINT_TRACE_INITIALIZERS="1")
    receipt = {
        "command": command,
        "working_directory": str(Path.cwd()),
        "expected_unresolved_initializer": expected_slot,
        "observed_exit_code": process.returncode,
        "environment": {key: value for key, value in trace_environment.items()
                        if key in ("WIN2WIN_CHECKPOINT_IMAGE", "WIN2WIN_CHECKPOINT_TRACE_INITIALIZERS")},
    }
    (replay_dir / "original-stdout.txt").write_bytes(process.stdout)
    (replay_dir / "original-stderr.txt").write_bytes(process.stderr)
    try:
        replay = subprocess.run(command, env=trace_environment, capture_output=True, timeout=15)
        receipt["replay_exit_code"] = replay.returncode
        stdout, stderr = replay.stdout, replay.stderr
    except subprocess.TimeoutExpired as error:
        receipt["replay_timed_out"] = True
        stdout, stderr = error.stdout or b"", error.stderr or b""
    except OSError as error:
        receipt["replay_error"] = str(error)
        stdout, stderr = b"", b""
    (replay_dir / "replay-stdout.txt").write_bytes(stdout)
    (replay_dir / "initializer-trace.txt").write_bytes(stderr)
    entered = list(re.finditer(rb"^initializer enter ([0-9a-f]{8}) ([0-9a-f]{8})$", stderr, re.MULTILINE))
    completed = list(re.finditer(rb"^initializer complete ([0-9a-f]{8}) ([0-9a-f]{8})$", stderr, re.MULTILINE))
    for label, records in (("last_entered", entered), ("last_completed", completed)):
        if records:
            receipt[label] = {"slot_va": int(records[-1][1], 16), "target_va": int(records[-1][2], 16)}
    (replay_dir / "replay.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return (replay_dir / "replay.json").relative_to(out).as_posix()


def verify_cleanup_replay(executable, env, expected_stdout, log, runs, build, *, native_policy_clock=False):
    replay_env = env | {"WIN2WIN_CHECKPOINT_REPLAY_CLEANUP": "1"}
    process = subprocess.run([executable], capture_output=True, timeout=30, env=replay_env)
    log.write_bytes(process.stderr)
    lines = process.stderr.splitlines()
    receipt = {"build": build, "exit_code": process.returncode, "trace": log.name,
               "trace_sha256": digest(process.stderr)}
    runs.append(receipt)
    consistent_observation = process.stdout == expected_stdout
    if native_policy_clock:
        actual, expected = (json.loads(value) for value in (process.stdout, expected_stdout))
        if not isinstance(actual, dict) or not isinstance(expected, dict):
            raise ValueError(f"{build} cleanup replay did not report native policy observations")
        measured = actual.pop("winmain_cpu_megahertz", None)
        reference = expected.pop("winmain_cpu_megahertz", None)
        if any(type(value) is not int or value < 0 or value > 0xFFFFFFFF for value in (measured, reference)):
            raise ValueError(f"{build} cleanup replay did not report the measured DWORD clock speed")
        receipt["winmain_cpu_megahertz"] = measured
        consistent_observation = actual == expected
    if process.returncode != 64 or not consistent_observation or not lines:
        raise ValueError(f"{build} cleanup replay diverged; see {log.name}")
    completion = re.fullmatch(rb"cleanup-complete ([0-9]+)", lines[-1])
    entries = [re.fullmatch(rb"cleanup ([0-9]+) ([0-9a-f]{8})", line) for line in lines[:-1]]
    if not completion or any(entry is None for entry in entries):
        raise ValueError(f"{build} cleanup replay did not complete; see {log.name}")
    count = int(completion[1])
    sequence = [int(entry[1]) for entry in entries]
    if not count or sequence != list(range(count - 1, -1, -1)) or any(int(entry[2], 16) == 0 for entry in entries):
        raise ValueError(f"{build} cleanup replay did not execute the registered reverse order; see {log.name}")
    receipt.update(callbacks=count, passed=True)
    return process.stderr


def promote(args):
    suite = json.loads(args.batch_report.read_bytes())
    if (suite.get("verification_mode_passed") is not True or not suite.get("batches")
            or any(row.get("passed") is not True for row in suite["batches"])):
        raise ValueError("checkpoint promotion requires passing reconstruction batches and Verification Mode")
    summaries = []
    for row in suite["batches"]:
        path = args.batch_report.parent / row["report"]
        report_file = json.loads(path.read_bytes())
        if report_file.get("batch_passed") is not True:
            raise ValueError("a referenced reconstruction batch did not pass")
        summaries.append({"name": report_file["name"], "sha256": digest(path.read_bytes())})
    manifest = assemble(args.out, (args.startup, args.c_initializers, args.cpp_initializers, args.game_handoff),
                        args.platform_initializer, args.lifetime_initializers, args.shared_manager_initializer,
                        args.clock_initializer, args.object_initializers, args.lookup_initializers, args.pool_initializers,
                        args.bucket_initializers, args.resource_initializers, args.registry_initializers,
                        args.composite_initializers, args.copy_registry_initializers, args.release_crc_initializers,
                        args.image_buffer_initializers, args.config_initializers, args.tree_pool_initializers,
                        args.record_pool_initializers, args.registry_variants, args.derived_registry,
                        args.startup_reserve_pool, args.prime_bucket_table, args.inline_registry, args.x87_lifecycle,
                        args.value_factory_registry, args.startup_triplets, args.base_registry_group,
                        args.lock_cleanup_startup, args.binding_range_startup, args.mixed_frontier_startup,
                        args.reset_tree_startup, args.paired_pool_startup, args.registry_math_startup,
                        args.owned_cell_startup, args.composite_manager_startup, args.ordered_lock_registry_startup,
                        args.triplet_registry_startup, args.pointer_registry_startup, args.mixed_pool_registry_startup,
                        args.reference_timer_startup, args.scalar_registry_startup, args.vc80_string_startup,
                        args.repeat_composite_startup, args.registry_before_lock_startup, args.settings_registry_startup,
                        args.string_cleanup_startup, args.registry_triplet_frontier, args.game_soot_startup, args.event_handoff,
                        args.owned_settings_triple, args.event_adjacent_registry,
                        args.following_pool_startup, args.following_base_rows, args.small_startup_pool, args.post_small_pool, args.post_cleanup_registry,
                        args.deferred_registry_factory, args.fallback_string_tree, args.nonlinear_registry, args.late_registry_vector, args.token_list_startup, args.after_list_registry, args.simd_defaults_startup, args.after_simd_registry,
                        args.release_cell_startup, args.between_release_first, args.between_release_second, args.after_release_registry, args.collision_startup, args.before_collision_registry, args.havok_reflection, args.registry_bound_factory,
                        args.havok_reflection_mixed, args.startup_pools_tls, args.tail_startup_lock, args.havok_reflection_late, args.tail_token_records, args.late_deferred_registry_factory, args.shared_config_factory, args.embedded_image,
                        args.final_startup_scalars, args.between_lock_registry, args.post_scalar_lock_registry, args.havok_member_lookup, args.alternate_text_factory, args.nested_text_factory, args.startup_records_modes, args.post_three_slot_registry, args.shared_live_registry,
                        args.late_startup_token_lock, args.post_6330_registry, args.post_6570_registry, args.shared_post_6570_registry, args.token_vector_tail,
                        args.soot_instance_startup, args.post_6700_split_registry, args.shared_post_6700_registry, args.simd_tls_bridge, args.expanded_havok_reflection, args.expanded_havok_members, args.configuration_factory_runtime,
                        args.interleaved_havok_reflection, args.expanded_havok_member_storage, args.havok_table_handoff, args.tls_mutable_handoff, args.mixed_type_info_handoff, args.havok_shared_patches, args.ordered_havok_handoff, args.late_havok_publications, args.late_havok_reflection, args.next_havok_mutable, args.next_havok_reflection, args.terrain_havok_handoff, args.terrain_havok_reflection, args.inherited_havok_members, args.havok_publication_series, args.havok_publication_descriptors, args.post_series_havok_patches, args.post_series_havok_descriptors, args.havok_publication_run_two, args.havok_run_two_descriptors, args.havok_publication_run_three, args.late_havok_distinct, args.havok_run_three_descriptors, args.final_havok_copies, args.final_havok_descriptors, args.simd_spin_startup, args.post_simd_scalar_copies, args.plasma_startup, args.post_c130_registry, args.configuration_factory_key_runtime, args.obstacle_startup, args.unknown_startup, args.post_plasma_registry_continuation, args.late_startup_defaults, args.kynapse_registration, args.named_accessor_startup, args.first_later_registry, args.detached_registry_startup, args.post_5007c0_registry, args.animation_startup, args.post_dee0_registry, args.late_singleton_locks, args.post_physics_registry, args.game_entry_prefix, args.late_token_bridges, args.post_e120_registry, args.game_runtime_settings, args.late_object_startup, args.post_array_registry, args.late_token_tail, args.nav_accessor_group, args.kynapse_bank_continuation, args.typed_ai_tail, args.kynapse_builder, args.reused_named_banks, args.kynapse_builder_ef30, args.late_accessor_tail, args.startup_scalar, args.kynapse_builder_f330, args.extended_accessor_startup, args.final_named_banks, args.kynapse_builder_fe20, args.startup_scalar_pair, args.final_registry_late, args.post_kynapse_data, args.startup_inline_names, args.complete_crt_tail, args.crt_tls_notification, args.real_process_startup, args.winmain_instance_gate, args.command_options_phase, args.argv_descriptor_registration, args.policy_bootstrap, args.policy_option_lookup, args.data_mount, args.policy_options, args.config_root, args.core_config, args.policy_wrapper_handoff, args.wrapper_checkpoint, args.runtime_profile_handoff, args.dxgi_adapter_continuation, args.window_profile, args.defaults_persistence, args.second_apply, args.package_provider, args.heartbeat_core, args.core_main, args.package_core, args.frontend_bootstrap, args.live_forced_profile, args.early_registry_headers, args.frontend_type_ranges, args.registry_parent_inventory, args.registry_original_order, args.registry_original_seal, args.local_mount_reacquire, args.published_package_mount, args.frontend_resource_prefix, args.installed_overlay_provider, args.secure_profile_prelude, args.primary_overlay_publication, args.secure_profile_return, args.build_overlay_continuation, args.normal_profile_return, args.derived_config_prefix, args.normal_scratch_handoff, args.secure_scratch_handoff, args.live_config_registry, args.secure_config_registry, args.forced_secure_registry, args.live_game_guid, args.live_settings_sequence, args.secure_live_settings, args.temporary_server, args.secure_temporary_server, args.startup_settings_tail, args.startup_scratch_cleanup, args.secure_startup_scratch_cleanup, args.ea_jobs_startup, args.ea_jobs_backend, args.ea_jobs_arrays, args.ea_worker_request, args.ea_worker_suspended, args.ea_startup_registration, args.runtime_argv_snapshot, args.runtime_argv_format, args.runtime_resource_prefix, args.runtime_resource_manager_secure, args.runtime_resource_manager, args.resource_auxiliary_prefix, args.resource_read_ahead, args.resource_read_ahead_retained, args.resource_read_ahead_pair, args.resource_job_queue, args.resource_database_provider, args.resource_manifest_xml, args.resource_database_publication, args.resource_platform_publication, args.resource_async_loader)
    result = {"schema": "win2win.checkpoint-promotion.v1", "batch_report_sha256": digest(args.batch_report.read_bytes()),
              "verified_batches": summaries, "promoted": False}
    builds = []
    runs = []
    reference_bytes = None
    cleanup_runs = []
    reference_cleanup = None
    try:
        source_image = args.embedded_image if args.embedded_image is not None else args.original_image
        verified_input = verify_image_inputs(manifest, source_image)
        env = os.environ.copy()
        env.pop("WIN2WIN_CHECKPOINT_REPLAY_CLEANUP", None)
        env.pop("WIN2WIN_CHECKPOINT_TRACE_INITIALIZERS", None)
        env.pop("WIN2WIN_CHECKPOINT_FORCE_NO_DXGI", None)
        env.pop("WIN2WIN_CHECKPOINT_PROFILE_ROOT", None)
        env.pop("WIN2WIN_CHECKPOINT_TRACE_REGISTRY", None)
        if verified_input is not None:
            result["image_input"] = verified_input
            if args.embedded_image is None:
                env["WIN2WIN_CHECKPOINT_IMAGE"] = verified_input["path"]
            else:
                env.pop("WIN2WIN_CHECKPOINT_IMAGE", None)
        result["image_input_storage"] = manifest["image_input_storage"]
        for name in ("first", "repeat"):
            build = args.out / name
            run([args.cmake, "-S", args.out, "-B", build, "-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
                 "-DCMAKE_BUILD_TYPE=Release"], args.out / f"{name}-configure.log")
            run([args.cmake, "--build", build], args.out / f"{name}-build.log")
            executable = build / "startup_checkpoint.exe"
            payload = executable.read_bytes()
            with pefile.PE(data=payload, fast_load=True) as pe:
                if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
                    raise ValueError("checkpoint was not built as i386 PE32")
            builds.append({"sha256": digest(payload), "size": len(payload)})
            if reference_bytes is None:
                reference_bytes = payload
            elif payload != reference_bytes:
                raise ValueError("independent checkpoint PE builds differ")
            initializer_boundary = manifest["first_unresolved_initializer"]
            first_open_target = (initializer_boundary or {}).get("target_va", 0)
            for index in range(args.launches):
                process = subprocess.run([executable], capture_output=True, timeout=15, env=env)
                lines = process.stdout.decode("utf-8", errors="replace")
                try:
                    observation = json.loads(lines)
                except ValueError:
                    observation = {"unparsed_output": lines}
                row = {"build": name, "launch": index + 1, "exit_code": process.returncode, "observed": observation}
                runs.append(row)
                if (process.returncode != 64 or not isinstance(observation, dict)
                        or observation.get("first_unresolved_initializer") != first_open_target
                        or observation.get("c_initializers") is not True
                        or observation.get("first_cpp_initializer") is not True
                        or observation.get("platform_initializer") is not bool(args.platform_initializer)
                        or observation.get("lifetime_initializers") is not bool(args.lifetime_initializers)
                        or observation.get("shared_manager_initializer") is not bool(args.shared_manager_initializer)
                        or observation.get("clock_initializer") is not bool(args.clock_initializer)
                        or observation.get("object_initializers") is not bool(args.object_initializers)
                        or observation.get("lookup_initializers") is not bool(args.lookup_initializers)
                        or observation.get("pool_initializers") is not bool(args.pool_initializers)
                        or observation.get("bucket_initializers") is not bool(args.bucket_initializers)
                        or observation.get("resource_initializers") is not bool(args.resource_initializers)
                        or observation.get("registry_initializers") is not bool(args.registry_initializers)
                        or observation.get("composite_initializers") is not bool(args.composite_initializers)
                        or observation.get("copy_registry_initializers") is not bool(args.copy_registry_initializers)
                        or observation.get("release_crc_initializers") is not bool(args.release_crc_initializers)
                        or observation.get("image_buffer_initializers") is not bool(args.image_buffer_initializers)
                        or observation.get("config_initializers") is not bool(args.config_initializers)
                        or observation.get("tree_pool_initializers") is not bool(args.tree_pool_initializers)
                        or observation.get("record_pool_initializers") is not bool(args.record_pool_initializers)
                        or observation.get("registry_variants", False) is not bool(args.registry_variants)
                        or observation.get("derived_registry", False) is not bool(args.derived_registry)
                        or observation.get("startup_reserve_pool", False) is not bool(args.startup_reserve_pool)
                        or observation.get("prime_bucket_table", False) is not bool(args.prime_bucket_table)
                        or observation.get("inline_registry", False) is not bool(args.inline_registry)
                        or observation.get("x87_lifecycle", False) is not bool(args.x87_lifecycle)
                        or observation.get("value_factory_registry", False) is not bool(args.value_factory_registry)
                        or observation.get("startup_triplets", False) is not bool(args.startup_triplets)
                        or observation.get("base_registry_group", False) is not bool(args.base_registry_group)
                        or observation.get("lock_cleanup_startup", False) is not bool(args.lock_cleanup_startup)
                        or observation.get("binding_range_startup", False) is not bool(args.binding_range_startup)
                        or observation.get("mixed_frontier_startup", False) is not bool(args.mixed_frontier_startup)
                        or observation.get("reset_tree_startup", False) is not bool(args.reset_tree_startup)
                        or observation.get("paired_pool_startup", False) is not bool(args.paired_pool_startup)
                        or observation.get("registry_math_startup", False) is not bool(args.registry_math_startup)
                        or observation.get("owned_cell_startup", False) is not bool(args.owned_cell_startup)
                        or observation.get("composite_manager_startup", False) is not bool(args.composite_manager_startup)
                        or observation.get("ordered_lock_registry_startup", False) is not bool(args.ordered_lock_registry_startup)
                        or observation.get("triplet_registry_startup", False) is not bool(args.triplet_registry_startup)
                        or observation.get("pointer_registry_startup", False) is not bool(args.pointer_registry_startup)
                        or observation.get("mixed_pool_registry_startup", False) is not bool(args.mixed_pool_registry_startup)
                        or observation.get("reference_timer_startup", False) is not bool(args.reference_timer_startup)
                        or observation.get("scalar_registry_startup", False) is not bool(args.scalar_registry_startup)
                        or observation.get("vc80_string_startup", False) is not bool(args.vc80_string_startup)
                        or observation.get("repeat_composite_startup", False) is not bool(args.repeat_composite_startup)
                        or observation.get("registry_before_lock_startup", False) is not bool(args.registry_before_lock_startup)
                        or observation.get("settings_registry_startup", False) is not bool(args.settings_registry_startup)
                        or observation.get("string_cleanup_startup", False) is not bool(args.string_cleanup_startup)
                        or observation.get("registry_triplet_frontier", False) is not bool(args.registry_triplet_frontier)
                        or observation.get("game_soot_startup", False) is not bool(args.game_soot_startup)
                        or observation.get("event_handoff", False) is not bool(args.event_handoff)
                        or observation.get("following_pool_startup", False) is not bool(args.following_pool_startup)
                        or observation.get("following_base_rows", False) is not bool(args.following_base_rows)
                        or observation.get("small_startup_pool", False) is not bool(args.small_startup_pool)
                        or observation.get("fallback_string_tree", False) is not bool(args.fallback_string_tree)
                        or observation.get("nonlinear_registry", False) is not bool(args.nonlinear_registry)
                        or observation.get("late_registry_vector", False) is not bool(args.late_registry_vector)
                        or observation.get("token_list_startup", False) is not bool(args.token_list_startup)
                        or observation.get("after_list_registry", False) is not bool(args.after_list_registry)
                        or observation.get("simd_defaults_startup", False) is not bool(args.simd_defaults_startup)
                        or observation.get("soot_instance_startup", False) is not bool(args.soot_instance_startup)
                        or observation.get("post_6700_split_registry", False) is not bool(args.post_6700_split_registry)
                        or observation.get("simd_tls_bridge", False) is not bool(args.simd_tls_bridge)
                        or observation.get("ordered_havok_handoff", False) is not bool(args.ordered_havok_handoff)
                        or observation.get("late_havok_publications", False) is not bool(args.late_havok_publications)
                        or observation.get("next_havok_mutable", False) is not bool(args.next_havok_mutable)
                        or observation.get("terrain_havok_handoff", False) is not bool(args.terrain_havok_handoff)
                        or observation.get("inherited_havok_members", False) is not bool(args.inherited_havok_members)
                        or observation.get("havok_publication_series", False) is not bool(args.havok_publication_series)
                        or observation.get("post_series_havok_patches", False) is not bool(args.post_series_havok_patches)
                        or observation.get("havok_publication_run_two", False) is not bool(args.havok_publication_run_two)
                        or observation.get("havok_publication_run_three", False) is not bool(args.havok_publication_run_three)
                        or observation.get("final_havok_simd", False) is not bool(args.simd_spin_startup)
                        or observation.get("post_simd_scalar_copies", False) is not bool(args.post_simd_scalar_copies)
                        or observation.get("configuration_factory_key_runtime", False) is not bool(args.configuration_factory_key_runtime)
                        or observation.get("game_entry_prefix_available", False) is not bool(args.game_entry_prefix)
                        or observation.get("game_runtime_settings_available", False) is not bool(args.game_runtime_settings)
                        or observation.get("plasma_and_registry", False) is not bool(args.plasma_startup)
                        or observation.get("obstacle_registry", False) is not bool(args.obstacle_startup)
                        or observation.get("kynapse_registry", False) is not bool(args.kynapse_registration)
                        or observation.get("detached_registry_animation", False) is not bool(args.detached_registry_startup)
                        or observation.get("physics_registry", False) is not bool(args.post_physics_registry)
                        or observation.get("late_token_registry", False) is not bool(args.late_token_bridges)
                        or observation.get("late_objects", False) is not bool(args.late_object_startup)
                        or observation.get("expanded_havok_members", False) is not bool(args.expanded_havok_members)
                        or observation.get("configuration_factory_runtime", False) is not bool(args.configuration_factory_runtime)
                        or observation.get("expanded_havok_reflection", False) is not bool(args.expanded_havok_reflection)
                        or observation.get("token_vector_tail", False) is not bool(args.token_vector_tail)
                        or observation.get("late_startup_token_lock", False) is not bool(args.late_startup_token_lock)
                        or observation.get("post_6330_registry", False) is not bool(args.post_6330_registry)
                        or observation.get("post_6570_registry", False) is not bool(args.post_6570_registry)
                        or observation.get("startup_records_modes", False) is not bool(args.startup_records_modes)
                        or observation.get("post_three_slot_registry", False) is not bool(args.post_three_slot_registry)
                        or observation.get("final_startup_scalars", False) is not bool(args.final_startup_scalars)
                        or observation.get("between_lock_registry", False) is not bool(args.between_lock_registry)
                        or observation.get("post_scalar_lock_registry", False) is not bool(args.post_scalar_lock_registry)
                        or observation.get("havok_member_lookup", False) is not bool(args.havok_member_lookup)
                        or observation.get("alternate_text_factory", False) is not bool(args.alternate_text_factory)
                        or observation.get("nested_text_factory", False) is not bool(args.nested_text_factory)
                        or observation.get("havok_reflection_mixed", False) is not bool(args.havok_reflection_mixed)
                        or observation.get("startup_pools_tls", False) is not bool(args.startup_pools_tls)
                        or observation.get("tail_startup_lock", False) is not bool(args.tail_startup_lock)
                        or observation.get("havok_reflection_late", False) is not bool(args.havok_reflection_late)
                        or observation.get("tail_token_records", False) is not bool(args.tail_token_records)
                        or observation.get("shared_config_factory", False) is not bool(args.shared_config_factory)
                        or observation.get("late_deferred_registry_factory", False) is not bool(args.late_deferred_registry_factory)
                        or observation.get("havok_reflection", False) is not bool(args.havok_reflection)
                        or observation.get("registry_bound_factory", False) is not bool(args.registry_bound_factory)
                        or observation.get("release_cohort", False) is not bool(args.release_cell_startup)
                        or observation.get("collision_cohort", False) is not bool(args.collision_startup)
                        or observation.get("after_simd_registry", False) is not bool(args.after_simd_registry)
                        or observation.get("post_cleanup_registry", False) is not bool(args.post_cleanup_registry)
                        or observation.get("post_small_pool", False) is not bool(args.post_small_pool)
                        or observation.get("event_adjacent_registry", False) is not bool(args.event_adjacent_registry)
                        or observation.get("owned_settings_triple", False) is not bool(args.owned_settings_triple)
                        or (initializer_boundary is None and (
                            observation.get("crt_state") != 2 or observation.get("startup_lock_released") is not True))
                        or observation.get("crt_tls_notification_finished", False) is not bool(args.crt_tls_notification)
                        or (args.crt_tls_notification is not None and observation.get("crt_tls_notification_result") != 1)
                        or observation.get("winmain_abi_dispatched", False) is not bool(args.real_process_startup)
                        or observation.get("winmain_ownership_entered", False) is not bool(args.winmain_instance_gate)
                        or (args.winmain_instance_gate is not None and (
                            observation.get("winmain_phase") != (11 if args.runtime_profile_handoff else 10 if args.wrapper_checkpoint else 9 if args.core_config else 8 if args.policy_options else 7 if args.data_mount else 6 if args.policy_bootstrap else 4 if args.argv_descriptor_registration else 2) or
                            observation.get("winmain_options_copied") != observation.get("argc") or
                            observation.get("winmain_token_pending") is not (args.argv_descriptor_registration is None)))
                        or (args.argv_descriptor_registration is not None and (
                            observation.get("argv_descriptor_registered") is not True or
                            observation.get("winmain_options_published") is not True or
                            observation.get("winmain_token_owned") is not True))
                        or (args.policy_bootstrap is not None and (
                            observation.get("winmain_policy_clock_initialized") is not True or
                            (args.runtime_profile_handoff is None and observation.get("winmain_next_boundary") !=
                             (0x570410 if args.wrapper_checkpoint else 0xBDB186 if args.core_config else 0x5023D7 if args.policy_options else 0x502182 if args.data_mount else 0x4FA200))))
                        or (args.data_mount is not None and (
                            observation.get("winmain_mount_completed") is not True or
                            observation.get("winmain_mount_local_references") != 1 or
                            observation.get("winmain_mount_path_references") != 1))
                        or (args.policy_options is not None and (
                            observation.get("winmain_policy_options_completed") is not True
                            or observation.get("winmain_policy_option_flags") != 2
                            or observation.get("winmain_policy_argv_rows") != observation.get("argc")))
                        or (args.core_config is not None and (
                            observation.get("winmain_core_published") is not True
                            or observation.get("winmain_startup_tracker_size") != 3
                            or observation.get("winmain_startup_tracker_buckets") != 5
                            or observation.get("winmain_config_provider_buckets") != 5))
                        or (args.wrapper_checkpoint is not None and (
                            observation.get("winmain_wrapper_reached") is not True
                            or observation.get("winmain_wrapper_owners_intact") is not True
                            or observation.get("winmain_wrapper_timer_balanced") is not True))
                        or (args.runtime_profile_handoff is not None and (
                            observation.get("winmain_runtime_published") is not True
                            or observation.get("winmain_runtime_resources_released") is not True
                            or observation.get("winmain_runtime_cold_fixture") is not False
                            or (observation.get("winmain_next_boundary"), observation.get("winmain_runtime_profile_receiver"))
                                not in ((0x570430, True), (0x7E1E94, False))))
                        or (args.dxgi_adapter_continuation is not None and (
                            observation.get("winmain_next_boundary") != 0x570430
                            or observation.get("winmain_runtime_profile_receiver") is not True
                            or type(observation.get("winmain_runtime_adapters_described")) is not int
                            or observation.get("winmain_runtime_adapters_described") < 0))
                        or observation.get("game_entry_called") is not False):
                    row["replay"] = record_startup_failure(
                        executable, env, args.out, name, index + 1, process,
                        first_open_target,
                    )
                    raise ValueError(f"{name} native launch {index + 1} did not reach the declared checkpoint")
            if args.replay_cleanup:
                trace = verify_cleanup_replay(executable, env, process.stdout, args.out / f"{name}-cleanup.log",
                                              cleanup_runs, name, native_policy_clock=args.policy_bootstrap is not None)
                if reference_cleanup is None:
                    reference_cleanup = trace
                elif trace != reference_cleanup:
                    raise ValueError("independent checkpoint builds produced different cleanup traces")
        for path, expected in manifest["sources_sha256"].items():
            if digest((args.out / path).read_bytes()) != expected:
                raise ValueError(f"assembled source changed during the build: {path}")
        if verified_input is not None:
            verify_image_inputs(manifest, source_image)
        result["promoted"] = True
    except (OSError, ValueError, subprocess.SubprocessError, pefile.PEFormatError) as error:
        result["error"] = str(error)
    result["builds"] = builds
    result["launches"] = runs
    if args.replay_cleanup:
        result["cleanup_replays"] = cleanup_runs
    (args.out / "promotion.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "cmake", "ninja", "batch-report", "startup", "c-initializers", "cpp-initializers", "game-handoff"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("platform-initializer", "lifetime-initializers", "shared-manager-initializer", "clock-initializer",
                 "object-initializers", "lookup-initializers", "pool-initializers", "bucket-initializers",
                 "resource-initializers", "registry-initializers", "composite-initializers",
                 "copy-registry-initializers", "release-crc-initializers", "image-buffer-initializers", "config-initializers",
                 "tree-pool-initializers", "record-pool-initializers", "registry-variants", "derived-registry",
                 "startup-reserve-pool", "prime-bucket-table", "inline-registry", "x87-lifecycle",
                 "value-factory-registry", "startup-triplets", "base-registry-group", "lock-cleanup-startup",
                 "binding-range-startup", "mixed-frontier-startup", "reset-tree-startup", "paired-pool-startup", "registry-math-startup",
                 "owned-cell-startup", "composite-manager-startup", "ordered-lock-registry-startup", "triplet-registry-startup",
                 "pointer-registry-startup", "mixed-pool-registry-startup", "reference-timer-startup", "scalar-registry-startup",
                 "vc80-string-startup", "repeat-composite-startup", "registry-before-lock-startup", "settings-registry-startup",
                 "string-cleanup-startup", "registry-triplet-frontier", "game-soot-startup", "event-handoff", "owned-settings-triple", "event-adjacent-registry",
                 "following-pool-startup", "following-base-rows", "small-startup-pool", "post-small-pool", "post-cleanup-registry",
                 "deferred-registry-factory", "fallback-string-tree", "nonlinear-registry", "late-registry-vector", "token-list-startup", "after-list-registry", "simd-defaults-startup", "after-simd-registry",
                 "release-cell-startup", "between-release-first", "between-release-second", "after-release-registry", "collision-startup", "before-collision-registry", "havok-reflection", "registry-bound-factory",
                 "havok-reflection-mixed", "startup-pools-tls", "tail-startup-lock", "havok-reflection-late", "tail-token-records", "late-deferred-registry-factory", "shared-config-factory",
                 "original-image", "embedded-image",
                 "final-startup-scalars", "between-lock-registry", "post-scalar-lock-registry", "havok-member-lookup", "alternate-text-factory", "nested-text-factory", "startup-records-modes", "post-three-slot-registry", "shared-live-registry", "late-startup-token-lock", "post-6330-registry", "post-6570-registry", "shared-post-6570-registry", "token-vector-tail",
                 "soot-instance-startup", "post-6700-split-registry", "shared-post-6700-registry", "simd-tls-bridge", "expanded-havok-reflection", "expanded-havok-members", "configuration-factory-runtime", "configuration-factory-key-runtime", "game-entry-prefix", "game-runtime-settings", "late-token-bridges", "post-e120-registry", "late-object-startup", "post-array-registry", "late-token-tail", "nav-accessor-group", "kynapse-bank-continuation", "typed-ai-tail", "kynapse-builder", "reused-named-banks", "kynapse-builder-ef30", "late-accessor-tail", "startup-scalar", "kynapse-builder-f330", "extended-accessor-startup", "final-named-banks", "kynapse-builder-fe20", "startup-scalar-pair", "final-registry-late", "post-kynapse-data", "startup-inline-names", "complete-crt-tail", "crt-tls-notification", "real-process-startup", "winmain-instance-gate", "command-options-phase", "argv-descriptor-registration", "policy-bootstrap", "policy-option-lookup", "data-mount", "policy-options", "config-root", "core-config", "policy-wrapper-handoff", "wrapper-checkpoint", "runtime-profile-handoff", "dxgi-adapter-continuation", "window-profile", "defaults-persistence", "second-apply", "package-provider", "heartbeat-core", "core-main", "package-core", "frontend-bootstrap", "live-forced-profile", "early-registry-headers", "frontend-type-ranges", "registry-parent-inventory", "registry-original-order", "registry-original-seal", "local-mount-reacquire", "published-package-mount", "frontend-resource-prefix", "installed-overlay-provider", "secure-profile-prelude", "primary-overlay-publication", "secure-profile-return", "build-overlay-continuation", "normal-profile-return", "derived-config-prefix", "normal-scratch-handoff", "secure-scratch-handoff", "live-config-registry", "secure-config-registry", "forced-secure-registry", "live-game-guid", "live-settings-sequence", "secure-live-settings", "temporary-server", "secure-temporary-server", "startup-settings-tail", "startup-scratch-cleanup", "secure-startup-scratch-cleanup", "ea-jobs-startup", "ea-jobs-backend", "ea-jobs-arrays", "ea-worker-request", "ea-worker-suspended", "ea-startup-registration", "runtime-argv-snapshot", "runtime-argv-format", "runtime-resource-prefix", "runtime-resource-manager-secure", "runtime-resource-manager", "resource-auxiliary-prefix", "resource-read-ahead", "resource-read-ahead-retained", "resource-read-ahead-pair", "resource-job-queue", "resource-database-provider", "resource-manifest-xml", "resource-database-publication", "resource-platform-publication", "resource-async-loader",
                 "interleaved-havok-reflection", "expanded-havok-member-storage", "havok-table-handoff", "tls-mutable-handoff", "mixed-type-info-handoff", "havok-shared-patches", 'ordered-havok-handoff', 'late-havok-publications', 'late-havok-reflection', 'next-havok-mutable', 'next-havok-reflection', 'terrain-havok-handoff', 'terrain-havok-reflection', 'inherited-havok-members', 'havok-publication-series', 'havok-publication-descriptors', 'post-series-havok-patches', 'post-series-havok-descriptors', 'havok-publication-run-two', 'havok-run-two-descriptors', 'havok-publication-run-three', 'late-havok-distinct', 'havok-run-three-descriptors', 'final-havok-copies', 'final-havok-descriptors', 'simd-spin-startup', 'post-simd-scalar-copies', 'plasma-startup', 'post-c130-registry', 'obstacle-startup', 'unknown-startup', 'post-plasma-registry-continuation', 'late-startup-defaults', 'kynapse-registration', 'named-accessor-startup', 'first-later-registry', 'detached-registry-startup', 'post-5007c0-registry', 'animation-startup', 'post-dee0-registry', 'late-singleton-locks', 'post-physics-registry'):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--replay-cleanup", action="store_true")
    parser.add_argument("--launches", type=int, default=5)
    args = parser.parse_args()
    if args.launches < 1:
        parser.error("expected at least one native launch per independent build")
    try:
        result = promote(args)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Checkpoint promotion passed={result['promoted']}; report: {args.out / 'promotion.json'}")
    return int(not result["promoted"])


if __name__ == "__main__":
    raise SystemExit(main())
