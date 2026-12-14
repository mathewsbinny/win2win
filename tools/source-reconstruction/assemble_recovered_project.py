"""Assemble independently verified startup sources into one reproducible Win32 project."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil

from checkpoint_image_inputs import embed_image_inputs


MODULES = (
    ("startup", "startup-lock-manifest.json",
     ("startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp", "startup_lock.hpp", "startup_begin.cpp")),
    ("c_runtime", "c-initializer-manifest.json", ("c_initializers.cpp", "c_initializers.hpp")),
    ("cpp_runtime", "cpp-initializer-manifest.json", ("cpp_initializers.cpp", "cpp_initializers.hpp")),
    ("game_entry", "game-handoff-manifest.json", ("game_handoff.cpp", "game_handoff.hpp")),
)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()



def extend_interleaved_order(prefix, table, parts):
    """Verify each declared group against the actual PE table before merging."""
    physical = [(row["target_va"], row["slot_va"]) for row in table]
    physical_indices = {slot: i for i, (_, slot) in enumerate(physical)}
    original = [entry for entry in physical if entry[0] is not None]
    indices = {slot: i for i, (_, slot) in enumerate(original)}
    selected = []
    for part in parts:
        groups = part.get("ordered_groups", (part,))
        if [row for group in groups for row in group["ordered_slots"]] != part["ordered_slots"]:
            raise ValueError("interleaved startup manifest does not enumerate its declared slots")
        for group in groups:
            rows = [(row["target_va"], row["slot_va"]) for row in group["ordered_slots"]]
            previous = group["predecessor"]
            following = group["next_initializer"]
            window = [(previous["target_va"], previous["slot_va"]), *rows]
            if following is not None:
                window.append((following["target_va"], following["slot_va"]))
            if any(target is None for target, _ in window):
                start = physical_indices[previous["slot_va"]]
                reference = physical
            else:
                start = indices[previous["slot_va"]]
                reference = original
            if (reference[start:start + len(window)] != window or
                    (following is None and start + len(window) != len(reference))):
                raise ValueError("interleaved startup group does not match its original neighbors")
            selected.extend(entry for entry in rows if entry[0] is not None)
    start = indices[prefix[-1][1]] + 1
    selected.sort(key=lambda row: row[1])
    if selected != original[start:start + len(selected)]:
        raise ValueError("interleaved startup has duplicate slots or an unresolved gap")
    prefix.extend(selected)


def make_havok_dispatch(ordered, descriptors, publications, publication_calls,
                        descriptor_runner="run_expanded_havok_reflection_with_member_storage"):
    """Bind verified PE slots to their recovered native entry points in PE order."""
    descriptor_calls = {
        row["slot_va"]: f"{descriptor_runner}({index});"
        for row, index in zip(descriptors["ordered_slots"], descriptors["ordered_binding_indices"], strict=True)
    }
    if set(publication_calls) != {row["target_va"] for row in publications["ordered_slots"]}:
        raise ValueError("Havok publication dispatch does not match the verified targets")
    calls = descriptor_calls | {
        row["slot_va"]: publication_calls[row["target_va"]] + ";" for row in publications["ordered_slots"]
    }
    if set(calls) != {slot for _, slot in ordered} or len(calls) != len(ordered):
        raise ValueError("Havok dispatch does not cover the verified startup slots")
    return "".join(
        f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n"
        f"    {calls[slot]}\n"
        f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"
        for target, slot in ordered
    )


def assemble(out, verified, platform=None, lifetime=None, shared_manager=None, clock=None, objects=None, lookups=None,
             pool=None, buckets=None, resources=None, registry=None, composite=None, copy_registry=None,
             release_crc=None, image_buffer=None, config_resource=None, tree_pool=None, record_pool=None,
             registry_variants=None, derived_registry=None, startup_reserve_pool=None, prime_bucket_table=None,
             inline_registry=None, x87_lifecycle=None, value_factory_registry=None, startup_triplets=None,
             base_registry_group=None, lock_cleanup_startup=None, binding_range_startup=None, mixed_frontier_startup=None,
             reset_tree_startup=None, paired_pool_startup=None, registry_math_startup=None, owned_cell_startup=None,
             composite_manager_startup=None, ordered_lock_registry_startup=None, triplet_registry_startup=None,
             pointer_registry_startup=None, mixed_pool_registry_startup=None, reference_timer_startup=None,
             scalar_registry_startup=None, vc80_string_startup=None, repeat_composite_startup=None, registry_before_lock_startup=None,
             settings_registry_startup=None, string_cleanup_startup=None, registry_triplet_frontier=None, game_soot_startup=None,
             event_handoff=None, owned_settings_triple=None, event_adjacent_registry=None,
             following_pool_startup=None, following_base_rows=None, small_startup_pool=None, post_small_pool=None, post_cleanup_registry=None,
             deferred_registry_factory=None, fallback_string_tree=None, nonlinear_registry=None, late_registry_vector=None, token_list_startup=None, after_list_registry=None, simd_defaults_startup=None, after_simd_registry=None,
             release_cell_startup=None, between_release_first=None, between_release_second=None, after_release_registry=None, collision_startup=None, before_collision_registry=None,
             havok_reflection=None, registry_bound_factory=None,
             havok_reflection_mixed=None, startup_pools_tls=None, tail_startup_lock=None, havok_reflection_late=None, tail_token_records=None, late_deferred_registry_factory=None, shared_config_factory=None, embedded_image=None,
             final_startup_scalars=None, between_lock_registry=None, post_scalar_lock_registry=None, havok_member_lookup=None, alternate_text_factory=None, nested_text_factory=None, startup_records_modes=None, post_three_slot_registry=None, shared_live_registry=None,
             late_startup_token_lock=None, post_6330_registry=None, post_6570_registry=None, shared_post_6570_registry=None, token_vector_tail=None,
             soot_instance_startup=None, post_6700_split_registry=None, shared_post_6700_registry=None, simd_tls_bridge=None, expanded_havok_reflection=None, expanded_havok_members=None, configuration_factory_runtime=None,
             interleaved_havok_reflection=None, expanded_havok_member_storage=None, havok_table_handoff=None, tls_mutable_handoff=None, mixed_type_info_handoff=None, havok_shared_patches=None, ordered_havok_handoff=None, late_havok_publications=None, late_havok_reflection=None, next_havok_mutable=None, next_havok_reflection=None, terrain_havok_handoff=None, terrain_havok_reflection=None, inherited_havok_members=None, havok_publication_series=None, havok_publication_descriptors=None, post_series_havok_patches=None, post_series_havok_descriptors=None, havok_publication_run_two=None, havok_run_two_descriptors=None, havok_publication_run_three=None, late_havok_distinct=None, havok_run_three_descriptors=None, final_havok_copies=None, final_havok_descriptors=None, simd_spin_startup=None, post_simd_scalar_copies=None, plasma_startup=None, post_c130_registry=None, configuration_factory_key_runtime=None, obstacle_startup=None, unknown_startup=None, post_plasma_registry_continuation=None, late_startup_defaults=None, kynapse_registration=None, named_accessor_startup=None, first_later_registry=None, detached_registry_startup=None, post_5007c0_registry=None, animation_startup=None, post_dee0_registry=None, late_singleton_locks=None, post_physics_registry=None, game_entry_prefix=None, late_token_bridges=None, post_e120_registry=None, game_runtime_settings=None, late_object_startup=None, post_array_registry=None, late_token_tail=None, nav_accessor_group=None, kynapse_bank_continuation=None, typed_ai_tail=None, kynapse_builder=None, reused_named_banks=None, kynapse_builder_ef30=None, late_accessor_tail=None, startup_scalar=None, kynapse_builder_f330=None, extended_accessor_startup=None, final_named_banks=None, kynapse_builder_fe20=None, startup_scalar_pair=None, final_registry_late=None, post_kynapse_data=None, startup_inline_names=None, complete_crt_tail=None, crt_tls_notification=None, real_process_startup=None, winmain_instance_gate=None, command_options_phase=None, argv_descriptor_registration=None, policy_bootstrap=None, policy_option_lookup=None, data_mount=None, policy_options=None, config_root=None, core_config=None, policy_wrapper_handoff=None, wrapper_checkpoint=None, runtime_profile_handoff=None, dxgi_adapter_continuation=None, window_profile=None, defaults_persistence=None, second_apply=None, package_provider=None, heartbeat_core=None, core_main=None, package_core=None, frontend_bootstrap=None, live_forced_profile=None, early_registry_headers=None, frontend_type_ranges=None, registry_parent_inventory=None, registry_original_order=None, registry_original_seal=None, local_mount_reacquire=None, published_package_mount=None, frontend_resource_prefix=None, installed_overlay_provider=None, secure_profile_prelude=None, primary_overlay_publication=None, secure_profile_return=None, build_overlay_continuation=None, normal_profile_return=None, derived_config_prefix=None, normal_scratch_handoff=None, secure_scratch_handoff=None, live_config_registry=None, secure_config_registry=None, forced_secure_registry=None, live_game_guid=None, live_settings_sequence=None, secure_live_settings=None, temporary_server=None, secure_temporary_server=None, startup_settings_tail=None, startup_scratch_cleanup=None, secure_startup_scratch_cleanup=None, ea_jobs_startup=None, ea_jobs_backend=None, ea_jobs_arrays=None, ea_worker_request=None, ea_worker_suspended=None, ea_startup_registration=None, runtime_argv_snapshot=None, runtime_argv_format=None, runtime_resource_prefix=None, runtime_resource_manager_secure=None, runtime_resource_manager=None, resource_auxiliary_prefix=None, resource_read_ahead=None, resource_read_ahead_retained=None, resource_read_ahead_pair=None, resource_job_queue=None, resource_database_provider=None, resource_manifest_xml=None, resource_database_publication=None, resource_platform_publication=None, resource_async_loader=None):
    source_dirs = []
    binary_hash = None
    manifests = {}
    files = {}
    modules = MODULES
    if platform is not None:
        modules += (("platform", "platform-initializer-manifest.json",
                     ("platform_initializer.cpp", "platform_initializer.hpp")),)
        verified += (platform,)
    if lifetime is not None:
        if platform is None:
            raise ValueError("lifetime initialization requires the preceding platform initializer")
        modules += (("lifetime", "lifetime-initializers-manifest.json",
                     ("lifetime_initializers.cpp", "lifetime_initializers.hpp")),)
        verified += (lifetime,)
    if shared_manager is not None:
        if lifetime is None:
            raise ValueError("shared manager requires the preceding lifetime initializers")
        modules += (("shared_manager", "shared-manager-initializer-manifest.json",
                     ("shared_manager_initializer.cpp", "shared_manager_initializer.hpp")),)
        verified += (shared_manager,)
    if clock is not None:
        if shared_manager is None:
            raise ValueError("clock calibration requires the preceding shared manager")
        modules += (("clock", "clock-initializer-manifest.json", ("clock_initializer.cpp", "clock_initializer.hpp")),)
        verified += (clock,)
    if objects is not None:
        if clock is None:
            raise ValueError("object initialization requires the preceding clock calibration")
        modules += (("objects", "object-initializers-manifest.json",
                     ("object_initializers.cpp", "object_initializers.hpp")),)
        verified += (objects,)
    if lookups is not None:
        if objects is None:
            raise ValueError("lookup initialization requires the preceding object constructors")
        modules += (("lookups", "lookup-initializers-manifest.json",
                     ("lookup_initializers.cpp", "lookup_initializers.hpp")),)
        verified += (lookups,)
    if pool is not None:
        if lookups is None:
            raise ValueError("pool initialization requires the preceding lookup initializers")
        modules += (("pool", "pool-initializers-manifest.json",
                     ("pool_initializers.cpp", "pool_initializers.hpp")),)
        verified += (pool,)
    if buckets is not None:
        if pool is None:
            raise ValueError("bucket initialization requires the preceding pool initializers")
        modules += (("buckets", "bucket-initializers-manifest.json",
                     ("bucket_initializers.cpp", "bucket_initializers.hpp")),)
        verified += (buckets,)
    if resources is not None:
        if buckets is None:
            raise ValueError("resource initialization requires the preceding bucket initializers")
        modules += (("resources", "resource-initializers-manifest.json",
                     ("resource_initializers.cpp", "resource_initializers.hpp")),)
        verified += (resources,)
    if registry is not None:
        if resources is None:
            raise ValueError("registry initialization requires the preceding resource initializers")
        modules += (("registry", "registry-initializers-manifest.json",
                     ("registry_initializers.cpp", "registry_initializers.hpp")),)
        verified += (registry,)
    if composite is not None:
        if registry is None:
            raise ValueError("composite initialization requires the preceding registry initializers")
        modules += (("composite", "composite-initializers-manifest.json",
                     ("composite_initializers.cpp", "composite_initializers.hpp")),)
        verified += (composite,)
    if copy_registry is not None:
        if composite is None:
            raise ValueError("copy registry initialization requires the preceding composite initializers")
        modules += (("copy_registry", "copy-registry-initializers-manifest.json",
                     ("copy_registry_initializers.cpp", "copy_registry_initializers.hpp")),)
        verified += (copy_registry,)
    if release_crc is not None:
        if copy_registry is None:
            raise ValueError("release/CRC initialization requires the preceding copy registry initializers")
        modules += (("release_crc", "release-crc-initializers-manifest.json",
                     ("release_crc_initializers.cpp", "release_crc_initializers.hpp")),)
        verified += (release_crc,)
    if image_buffer is not None:
        if release_crc is None:
            raise ValueError("image buffer initialization requires the preceding release/CRC initializers")
        modules += (("image_buffer", "image-buffer-initializers-manifest.json",
                     ("image_buffer_initializers.cpp", "image_buffer_initializers.hpp")),)
        verified += (image_buffer,)
    if config_resource is not None:
        if image_buffer is None:
            raise ValueError("configuration initialization requires the preceding image buffer initializers")
        modules += (("config_resource", "config-initializers-manifest.json",
                     ("config_initializers.cpp", "config_initializers.hpp")),)
        verified += (config_resource,)
    if tree_pool is not None:
        if config_resource is None:
            raise ValueError("tree pool initialization requires the preceding configuration initializer")
        modules += (("tree_pool", "tree-pool-initializers-manifest.json",
                     ("tree_pool_initializers.cpp", "tree_pool_initializers.hpp")),)
        verified += (tree_pool,)
    if record_pool is not None:
        if tree_pool is None:
            raise ValueError("record pool initialization requires the preceding tree pool initializer")
        modules += (("record_pool", "record-pool-initializers-manifest.json",
                     ("record_pool_initializers.cpp", "record_pool_initializers.hpp")),)
        verified += (record_pool,)
    if registry_variants is not None:
        if record_pool is None:
            raise ValueError("registry variants require the preceding record pool initializers")
        modules += (("registry_variants", "registry-variants-manifest.json",
                     ("registry_variants.cpp", "registry_variants.hpp")),)
        verified += (registry_variants,)
    if derived_registry is not None:
        if registry_variants is None:
            raise ValueError("derived registry requires the preceding registry variants")
        modules += (("derived_registry", "derived-registry-manifest.json",
                     ("derived_registry.cpp", "derived_registry.hpp")),)
        verified += (derived_registry,)
    if startup_reserve_pool is not None:
        if derived_registry is None:
            raise ValueError("startup reserve pool requires the preceding derived registry")
        modules += (("startup_reserve_pool", "startup-reserve-pool-manifest.json",
                     ("startup_reserve_pool.cpp", "startup_reserve_pool.hpp")),)
        verified += (startup_reserve_pool,)
    if prime_bucket_table is not None:
        if startup_reserve_pool is None:
            raise ValueError("prime bucket table requires the preceding startup reserve pool")
        modules += (("prime_bucket_table", "prime-bucket-table-manifest.json",
                     ("prime_bucket_table.cpp", "prime_bucket_table.hpp")),)
        verified += (prime_bucket_table,)
    if inline_registry is not None:
        if prime_bucket_table is None:
            raise ValueError("inline registry initialization requires the preceding prime bucket table")
        modules += (("inline_registry", "inline-registry-manifest.json",
                     ("inline_registry.cpp", "inline_registry.hpp")),)
        verified += (inline_registry,)
    if x87_lifecycle is not None:
        if inline_registry is None:
            raise ValueError("x87 lifecycle requires the preceding inline registry initializers")
        modules += (("x87_lifecycle", "x87-lifecycle-manifest.json",
                     ("x87_lifecycle.cpp", "x87_lifecycle.hpp")),)
        verified += (x87_lifecycle,)
    if value_factory_registry is not None:
        if x87_lifecycle is None:
            raise ValueError("value factory registry requires the preceding x87 lifecycle")
        modules += (("value_factory_registry", "value-factory-registry-manifest.json",
                     ("value_factory_registry.cpp", "value_factory_registry.hpp")),)
        verified += (value_factory_registry,)
    if startup_triplets is not None:
        if value_factory_registry is None:
            raise ValueError("startup triplets require the preceding value factory registry")
        modules += (("startup_triplets", "startup-triplets-manifest.json",
                     ("startup_triplets.cpp", "startup_triplets.hpp")),)
        verified += (startup_triplets,)
    if base_registry_group is not None:
        if startup_triplets is None or copy_registry is None:
            raise ValueError("base registry group requires the triplet and copy-registry startup groups")
        modules += (("base_registry_group", "base-registry-group-manifest.json",
                     ("base_registry_group.cpp", "base_registry_group.hpp")),)
        verified += (base_registry_group,)
    if lock_cleanup_startup is not None:
        if base_registry_group is None or resources is None or release_crc is None:
            raise ValueError("lock cleanup startup group requires its registry, lock and range dependencies")
        modules += (("lock_cleanup_startup", "lock-cleanup-startup-manifest.json",
                     ("lock_cleanup_startup.cpp", "lock_cleanup_startup.hpp")),)
        verified += (lock_cleanup_startup,)
    if binding_range_startup is not None:
        if lock_cleanup_startup is None or image_buffer is None or release_crc is None:
            raise ValueError("binding-range startup requires the preceding locks, image buffer and range support")
        modules += (("binding_range_startup", "binding-range-startup-manifest.json",
                     ("binding_range_startup.cpp", "binding_range_startup.hpp")),)
        verified += (binding_range_startup,)
    if mixed_frontier_startup is not None:
        if binding_range_startup is None or base_registry_group is None or startup_triplets is None:
            raise ValueError("mixed startup requires the preceding ranges, registry owner, and triplet support")
        modules += (("mixed_frontier_startup", "mixed-frontier-startup-manifest.json",
                     ("mixed_frontier_startup.cpp", "mixed_frontier_startup.hpp")),)
        verified += (mixed_frontier_startup,)
    if reset_tree_startup is not None:
        if mixed_frontier_startup is None or binding_range_startup is None:
            raise ValueError("reset-tree startup requires the preceding registry and binding groups")
        modules += (("reset_tree_startup", "reset-tree-startup-manifest.json",
                     ("reset_tree_startup.cpp", "reset_tree_startup.hpp")),)
        verified += (reset_tree_startup,)
    if paired_pool_startup is not None:
        if reset_tree_startup is None or base_registry_group is None or tree_pool is None:
            raise ValueError("paired pools require the preceding reset group, registry and pool support")
        modules += (("paired_pool_startup", "paired-pool-startup-manifest.json",
                     ("paired_pool_startup.cpp", "paired_pool_startup.hpp")),)
        verified += (paired_pool_startup,)
    if registry_math_startup is not None:
        if paired_pool_startup is None or startup_triplets is None or base_registry_group is None:
            raise ValueError("registry math requires the preceding pools, triplets and registry base")
        modules += (("registry_math_startup", "registry-math-startup-manifest.json",
                     ("registry_math_startup.cpp", "registry_math_startup.hpp")),)
        verified += (registry_math_startup,)
    if owned_cell_startup is not None:
        if registry_math_startup is None:
            raise ValueError("owned-cell startup requires the preceding registry math group")
        modules += (("owned_cell_startup", "owned-cell-startup-manifest.json",
                     ("owned_cell_startup.cpp", "owned_cell_startup.hpp")),)
        verified += (owned_cell_startup,)
    if composite_manager_startup is not None:
        if owned_cell_startup is None:
            raise ValueError("composite manager requires the preceding owned-cell initializer")
        modules += (("composite_manager_startup", "composite-manager-startup-manifest.json",
                     ("composite_manager_startup.cpp", "composite_manager_startup.hpp")),)
        verified += (composite_manager_startup,)
    if ordered_lock_registry_startup is not None:
        if composite_manager_startup is None:
            raise ValueError("ordered lock and registry startup requires the preceding composite manager")
        modules += (("ordered_lock_registry_startup", "ordered-lock-registry-startup-manifest.json",
                     ("ordered_lock_registry_startup.hpp",)),)
        verified += (ordered_lock_registry_startup,)
    if triplet_registry_startup is not None:
        if ordered_lock_registry_startup is None:
            raise ValueError("triplet and registry startup requires the preceding lock and registry group")
        modules += (("triplet_registry_startup", "triplet-registry-startup-manifest.json",
                     ("triplet_registry_startup.hpp",)),)
        verified += (triplet_registry_startup,)
    if pointer_registry_startup is not None:
        if triplet_registry_startup is None:
            raise ValueError("pointer and registry startup requires the preceding triplet and registry group")
        modules += (("pointer_registry_startup", "pointer-registry-startup-manifest.json",
                     ("pointer_registry_startup.cpp", "pointer_registry_startup.hpp", "pointer_registry_bindings.hpp")),)
        verified += (pointer_registry_startup,)
    if mixed_pool_registry_startup is not None:
        if pointer_registry_startup is None:
            raise ValueError("mixed-pool registry startup requires the preceding pointer registry group")
        modules += (("mixed_pool_registry_startup", "mixed-pool-registry-startup-manifest.json",
                     ("mixed_pool_registry_startup.cpp", "mixed_pool_registry_startup.hpp", "mixed_pool_registry_bindings.hpp")),)
        verified += (mixed_pool_registry_startup,)
    if reference_timer_startup is not None:
        if mixed_pool_registry_startup is None:
            raise ValueError("reference and timer startup requires the preceding mixed-pool registry group")
        modules += (("reference_timer_startup", "reference-timer-startup-manifest.json",
                     ("reference_timer_startup.cpp", "reference_timer_startup.hpp", "reference_timer_bindings.hpp")),)
        verified += (reference_timer_startup,)
    if scalar_registry_startup is not None:
        if reference_timer_startup is None:
            raise ValueError("scalar and registry startup requires the preceding reference and timer group")
        modules += (("scalar_registry_startup", "scalar-registry-startup-manifest.json",
                     ("scalar_registry_startup.cpp", "scalar_registry_startup.hpp", "scalar_registry_bindings.hpp")),)
        verified += (scalar_registry_startup,)
    if vc80_string_startup is not None:
        if scalar_registry_startup is None:
            raise ValueError("VC80 string startup requires the preceding scalar and registry group")
        modules += (("vc80_string_startup", "vc80-string-startup-manifest.json",
                     ("vc80_string_startup.cpp", "vc80_string_startup.hpp", "vc80_string_bindings.hpp")),)
        verified += (vc80_string_startup,)
    if repeat_composite_startup is not None:
        if vc80_string_startup is None or composite is None:
            raise ValueError("repeated composite startup requires its shared composite state and ordered predecessor")
        modules += (("repeat_composite_startup", "repeat-composite-startup-manifest.json", ()),)
        verified += (repeat_composite_startup,)
    if registry_before_lock_startup is not None:
        if repeat_composite_startup is None or paired_pool_startup is None:
            raise ValueError("registry before lock requires repeated composite and paired-pool owner state")
        modules += (("registry_before_lock_startup", "registry-before-lock-startup-manifest.json", ()),)
        verified += (registry_before_lock_startup,)
    if settings_registry_startup is not None:
        if any(dependency is None for dependency in (registry_before_lock_startup, registry_variants, derived_registry,
                                                   inline_registry, value_factory_registry, binding_range_startup)):
            raise ValueError("settings startup requires the previous registry and module bindings")
        modules += (("settings_registry_startup", "settings-registry-startup-manifest.json",
                     ("settings_reflection.cpp", "settings_reflection.hpp", "settings_reflection_bindings.cpp",
                      "settings_reflection_bindings.hpp", "registry_factory_construction.cpp",
                      "registry_factory_construction.hpp", "inline_registry_factory.cpp",
                      "inline_registry_factory.hpp", "registry_factory_dispatch.hpp", "settings_startup_rows.hpp")),)
        verified += (settings_registry_startup,)
    if string_cleanup_startup is not None:
        if any(dependency is None for dependency in (settings_registry_startup, release_crc, registry, composite)):
            raise ValueError("string cleanup startup requires the earlier settings and borrowed string storage")
        modules += (("string_cleanup_startup", "string-cleanup-startup-manifest.json",
                     ("string_cleanup_startup.cpp", "string_cleanup_startup.hpp", "string_cleanup_bindings.hpp")),)
        verified += (string_cleanup_startup,)
    if registry_triplet_frontier is not None:
        if any(dependency is None for dependency in (string_cleanup_startup, startup_triplets, registry,
                                                     scalar_registry_startup, registry_before_lock_startup)):
            raise ValueError("registry triplet startup requires the earlier owner bindings and arithmetic support")
        modules += (("registry_triplet_frontier", "registry-triplet-frontier-manifest.json",
                     ("registry_triplet_frontier.cpp", "registry_triplet_frontier_bindings.hpp")),)
        verified += (registry_triplet_frontier,)
    if game_soot_startup is not None:
        if registry_triplet_frontier is None or settings_registry_startup is None:
            raise ValueError("GameSootSettings requires the earlier reflected registries and arithmetic prefix")
        modules += (("game_soot_startup", "game-soot-startup-manifest.json",
                     ("game_soot_factory.cpp", "game_soot_reflection.cpp", "game_soot_bindings.hpp")),)
        verified += (game_soot_startup,)
    if event_handoff is not None:
        if game_soot_startup is None or platform is None:
            raise ValueError("event startup requires the GameSootSettings prefix and platform TLS bindings")
        modules += (("event_handoff", "event-handoff-manifest.json",
                     ("startup_event_registry.cpp", "startup_event_registry.hpp")),)
        verified += (event_handoff,)
    if owned_settings_triple is not None:
        if event_handoff is None or string_cleanup_startup is None or registry is None or release_crc is None:
            raise ValueError("owned settings triple requires the event handoff and shared range cleanup functions")
        modules += (("owned_settings_triple", "owned-settings-triple-manifest.json",
                     ("owned_settings_triple.cpp", "owned_settings_triple.hpp", "owned_settings_triple_bindings.hpp")),)
        verified += (owned_settings_triple,)
    if event_adjacent_registry is not None:
        if owned_settings_triple is None or startup_triplets is None or base_registry_group is None:
            raise ValueError("adjacent event startup requires the triple, registry, and triplet modules")
        modules += (("event_adjacent_registry", "event-adjacent-registry-manifest.json",
                     ("event_adjacent_registry_bindings.hpp",)),)
        verified += (event_adjacent_registry,)
    if following_pool_startup is not None:
        if event_adjacent_registry is None:
            raise ValueError("following-pool-startup requires the preceding verified startup module")
        modules += (("following_pool_startup", "following-pool-startup-manifest.json",
                     ('following_pool_startup.cpp', 'following_pool_startup.hpp', 'following_pool_bindings.hpp')),)
        verified += (following_pool_startup,)
    if following_base_rows is not None:
        if following_pool_startup is None:
            raise ValueError("following-base-rows requires the preceding verified startup module")
        modules += (("following_base_rows", "following-base-rows-manifest.json",
                     ('following_base_rows_bindings.hpp',)),)
        verified += (following_base_rows,)
    if small_startup_pool is not None:
        if following_base_rows is None:
            raise ValueError("small-startup-pool requires the preceding verified startup module")
        modules += (("small_startup_pool", "small-startup-pool-manifest.json",
                     ('small_startup_pool.cpp', 'small_startup_pool.hpp')),)
        verified += (small_startup_pool,)
    if post_small_pool is not None:
        if small_startup_pool is None:
            raise ValueError("post-small-pool requires the preceding verified startup module")
        modules += (("post_small_pool", "post-small-pool-manifest.json",
                     ('post_small_pool_bindings.hpp',)),)
        verified += (post_small_pool,)
    if post_cleanup_registry is not None:
        if post_small_pool is None:
            raise ValueError("post-cleanup registry requires the verified post-pool registry")
        modules += (("post_cleanup_registry", "post-cleanup-registry-manifest.json",
                     ("post_cleanup_registry_bindings.hpp",)),)
        verified += (post_cleanup_registry,)
    if deferred_registry_factory is not None:
        if post_cleanup_registry is None:
            raise ValueError("deferred factory integration requires the prior ordered checkpoint")
        modules += (("deferred_registry_factory", "deferred-registry-factory-manifest.json", ('deferred_registry_factories.cpp', 'deferred_registry_factories.hpp', 'deferred_registry_factory_bindings.hpp')),)
        verified += (deferred_registry_factory,)
    if fallback_string_tree is not None:
        if post_cleanup_registry is None:
            raise ValueError("fallback-string-tree requires the preceding ordered startup module")
        modules += (("fallback_string_tree", "fallback-string-tree-manifest.json", ('fallback_string_tree.cpp', 'fallback_string_tree.hpp', 'fallback_string_tree_bindings.hpp')),)
        verified += (fallback_string_tree,)
    if nonlinear_registry is not None:
        if fallback_string_tree is None:
            raise ValueError("nonlinear-registry requires the preceding ordered startup module")
        if deferred_registry_factory is None:
            raise ValueError("nonlinear registry requires the verified executable factory bindings")
        modules += (("nonlinear_registry", "nonlinear-registry-manifest.json", ('nonlinear_registry_bindings.hpp',)),)
        verified += (nonlinear_registry,)
    if late_registry_vector is not None:
        if nonlinear_registry is None:
            raise ValueError("late-registry-vector requires the preceding ordered startup module")
        modules += (("late_registry_vector", "late-registry-vector-manifest.json", ('late_registry_vector.cpp', 'late_registry_vector_bindings.hpp')),)
        verified += (late_registry_vector,)
    if token_list_startup is not None:
        if late_registry_vector is None:
            raise ValueError("token-list-startup requires the preceding ordered startup module")
        modules += (("token_list_startup", "token-list-startup-manifest.json", ('token_list_startup.cpp', 'token_list_startup.hpp')),)
        verified += (token_list_startup,)
    if after_list_registry is not None:
        if token_list_startup is None:
            raise ValueError("after-list-registry requires the preceding ordered startup module")
        modules += (("after_list_registry", "after-list-registry-manifest.json", ('after_list_registry_bindings.hpp',)),)
        verified += (after_list_registry,)
    if simd_defaults_startup is not None:
        if after_list_registry is None:
            raise ValueError("simd-defaults-startup requires the preceding ordered startup module")
        modules += (("simd_defaults_startup", "simd-defaults-startup-manifest.json", ('simd_defaults_startup.cpp', 'simd_defaults_startup.hpp', 'simd_defaults_bindings.hpp')),)
        verified += (simd_defaults_startup,)
    if after_simd_registry is not None:
        if simd_defaults_startup is None:
            raise ValueError("after-simd-registry requires the preceding ordered startup module")
        modules += (("after_simd_registry", "after-simd-registry-manifest.json", ('after_simd_registry_bindings.hpp',)),)
        verified += (after_simd_registry,)
    release_cohort = (release_cell_startup, between_release_first, between_release_second, after_release_registry)
    collision_cohort = (collision_startup, before_collision_registry)
    if any(directory is not None for directory in release_cohort):
        if after_simd_registry is None or any(directory is None for directory in release_cohort):
            raise ValueError("interleaved release startup requires all four related verification runs")
        modules += (
            ("release_cell_startup", "release-cell-startup-manifest.json", ("release_cell_startup.hpp",)),
            ("between_release_first", "between-release-registry-manifest.json", ()),
            ("between_release_second", "between-release-registry-manifest.json", ()),
            ("after_release_registry", "after-release-registry-manifest.json", ("after_release_registry_bindings.hpp",)),
        )
        verified += release_cohort
    if any(directory is not None for directory in collision_cohort):
        if after_release_registry is None or any(directory is None for directory in collision_cohort):
            raise ValueError("collision startup requires its intervening registry and the prior release group")
        modules += (
            ("collision_startup", "collision-startup-manifest.json", ("collision_startup.cpp", "collision_startup.hpp")),
            ("before_collision_registry", "before-collision-registry-manifest.json", ("before_collision_registry_bindings.hpp",)),
        )
        verified += collision_cohort
    if havok_reflection is not None:
        if collision_startup is None:
            raise ValueError("Havok reflection requires the verified collision initializer sequence")
        modules += (("havok_reflection", "havok-reflection-manifest.json",
                     ("havok_reflection.cpp", "havok_reflection.hpp", "havok_reflection_bindings.hpp")),)
        verified += (havok_reflection,)
    if registry_bound_factory is not None:
        if after_list_registry is None or deferred_registry_factory is None:
            raise ValueError("registry-bound factories require the verified registry and shared callable factory code")
        modules += (("registry_bound_factory", "deferred-registry-factory-manifest.json",
                     ("registry_bound_factory_bindings.hpp",)),)
        verified += (registry_bound_factory,)
    if havok_reflection_mixed is not None:
        if havok_reflection is None:
            raise ValueError("havok-reflection-mixed requires havok-reflection")
        modules += (("havok_reflection_mixed", "havok-reflection-mixed-manifest.json", ('havok_reflection_mixed_bindings.hpp',)),)
        verified += (havok_reflection_mixed,)
    if startup_pools_tls is not None:
        if havok_reflection_mixed is None:
            raise ValueError("startup-pools-tls requires havok-reflection-mixed")
        modules += (("startup_pools_tls", "startup-pools-tls-manifest.json", ('startup_pools_tls.cpp', 'startup_pools_tls.hpp')),)
        verified += (startup_pools_tls,)
    if tail_startup_lock is not None:
        if startup_pools_tls is None:
            raise ValueError("tail-startup-lock requires startup-pools-tls")
        modules += (("tail_startup_lock", "tail-startup-lock-manifest.json", ()),)
        verified += (tail_startup_lock,)
    if havok_reflection_late is not None:
        if tail_startup_lock is None:
            raise ValueError("havok-reflection-late requires tail-startup-lock")
        modules += (("havok_reflection_late", "havok-reflection-late-manifest.json", ('havok_reflection_late_bindings.hpp',)),)
        verified += (havok_reflection_late,)
    if tail_token_records is not None:
        if havok_reflection_late is None:
            raise ValueError("tail-token-records requires havok-reflection-late")
        modules += (("tail_token_records", "tail-token-records-manifest.json", ('tail_token_records.cpp', 'tail_token_records.hpp', 'tail_token_records_bindings.hpp')),)
        verified += (tail_token_records,)
    if late_deferred_registry_factory is not None:
        if after_release_registry is None:
            raise ValueError("late-deferred-registry-factory requires after-release-registry")
        modules += (("late_deferred_registry_factory", "deferred-registry-factory-manifest.json", ('late_deferred_registry_factory_bindings.hpp',)),)
        verified += (late_deferred_registry_factory,)
    if shared_config_factory is not None:
        if late_deferred_registry_factory is None:
            raise ValueError("configuration factories require the shared deferred factory implementation")
        modules += (("shared_config_factory", "deferred-registry-factory-manifest.json",
                     ("shared_config_factory_bindings.hpp",)),)
        verified += (shared_config_factory,)
    final_cohort = (final_startup_scalars, between_lock_registry, post_scalar_lock_registry)
    if any(directory is not None for directory in final_cohort):
        if tail_token_records is None or any(directory is None for directory in final_cohort):
            raise ValueError("the final scalar and registry startup requires all three verification runs")
        modules += (
            ("final_startup_scalars", "final-startup-scalars-manifest.json", ()),
            ("between_lock_registry", "between-lock-registry-manifest.json", ("between_lock_registry_bindings.hpp",)),
            ("post_scalar_lock_registry", "post-scalar-lock-registry-manifest.json", ("post_scalar_lock_registry_bindings.hpp",)),
        )
        verified += final_cohort
    if havok_member_lookup is not None:
        if havok_reflection_late is None or havok_reflection_mixed is None:
            raise ValueError("native Havok member lookup requires all eleven verified class initializers")
        member_files = ("havok_members.cpp", "havok_members.hpp", "havok_members_data.hpp") if expanded_havok_members is None else ()
        modules += (("havok_member_lookup", "havok-member-lookup-manifest.json", member_files),)
        verified += (havok_member_lookup,)
    for key, directory in (("alternate_text_factory", alternate_text_factory), ("nested_text_factory", nested_text_factory)):
        if directory is not None:
            if shared_config_factory is None:
                raise ValueError("the alternate and nested factories require the shared factory implementation")
            modules += ((key, "deferred-registry-factory-manifest.json", (key + "_bindings.hpp",)),)
            verified += (directory,)
    if startup_records_modes is not None:
        if post_scalar_lock_registry is None:
            raise ValueError("record and mode startup requires the preceding registry group")
        modules += (("startup_records_modes", "startup-records-modes-manifest.json",
                     ("startup_records_modes.cpp", "startup_records_modes.hpp")),)
        verified += (startup_records_modes,)
    if post_three_slot_registry is not None or shared_live_registry is not None:
        if any(run is None for run in (startup_records_modes, post_three_slot_registry, shared_live_registry)):
            raise ValueError("the large registry cohort requires the intervening startup and live handoff verification")
        modules += (
            ("post_three_slot_registry", "large-registry-cohort-manifest.json", ("large_registry_cohort_bindings.hpp",)),
            ("shared_live_registry", "large-registry-cohort-manifest.json", ()),
        )
        verified += (post_three_slot_registry, shared_live_registry)
    later_registry = (late_startup_token_lock, post_6330_registry, post_6570_registry, shared_post_6570_registry)
    if any(run is not None for run in later_registry):
        if post_three_slot_registry is None or any(run is None for run in later_registry):
            raise ValueError("late startup requires all ordered segments and the shared registry replay")
        modules += (
            ("late_startup_token_lock", "late-startup-token-lock-manifest.json", ()),
            ("post_6330_registry", "large-registry-cohort-manifest.json", ("post_6330_registry_bindings.hpp",)),
            ("post_6570_registry", "large-registry-cohort-manifest.json", ("post_6570_registry_bindings.hpp",)),
            ("shared_post_6570_registry", "large-registry-cohort-manifest.json", ()),
        )
        verified += later_registry
    if token_vector_tail is not None:
        if post_6570_registry is None:
            raise ValueError("token and vector startup requires the preceding registry group")
        modules += (("token_vector_tail", "token-vector-tail-manifest.json",
                     ("token_vector_tail.cpp", "token_vector_tail.hpp")),)
        verified += (token_vector_tail,)
    soot_cohort = (soot_instance_startup, post_6700_split_registry, shared_post_6700_registry)
    if any(run is not None for run in soot_cohort):
        if token_vector_tail is None or any(run is None for run in soot_cohort):
            raise ValueError("Soot startup requires both verified registry receipts and the previous token tail")
        modules += (
            ("soot_instance_startup", "soot-instance-startup-manifest.json",
             ("soot_instance_startup.cpp", "soot_instance_startup.hpp")),
            ("post_6700_split_registry", "large-registry-cohort-manifest.json",
             ("post_6700_split_registry_bindings.hpp",)),
            ("shared_post_6700_registry", "large-registry-cohort-manifest.json", ()),
        )
        verified += soot_cohort
    if simd_tls_bridge is not None:
        if soot_instance_startup is None:
            raise ValueError("SIMD/TLS bridge requires the preceding Soot startup")
        modules += (("simd_tls_bridge", "simd-tls-bridge-manifest.json",
                     ("simd_tls_bridge_startup.cpp", "simd_tls_bridge_startup.hpp", "simd_tls_bridge_bindings.hpp")),)
        verified += (simd_tls_bridge,)
    if expanded_havok_reflection is not None:
        if simd_tls_bridge is None or havok_reflection is None:
            raise ValueError("expanded Havok startup requires the verified SIMD bridge and reflection ABI")
        modules += (("expanded_havok_reflection", "expanded-havok-reflection-manifest.json",
                     ("expanded_havok_reflection_bindings.hpp",)),)
        verified += (expanded_havok_reflection,)
    if inherited_havok_members is not None and (expanded_havok_members is None or next_havok_mutable is None):
        raise ValueError("inherited Havok lookup requires the previous typed bank and the ordered ListShape slot")
    if expanded_havok_members is not None:
        if havok_member_lookup is None or expanded_havok_reflection is None:
            raise ValueError("the expanded Havok bank requires both ordered reflection groups")
        bank_files = ("havok_members.cpp", "havok_members.hpp", "havok_members_data.hpp")
        if inherited_havok_members is not None:
            bank_files += ("havok_inherited_list_checkpoint.inc",)
        modules += (("expanded_havok_members", "havok-member-lookup-manifest.json", bank_files),)
        verified += (inherited_havok_members or expanded_havok_members,)
    if configuration_factory_key_runtime is not None and (
            configuration_factory_runtime is None or startup_reserve_pool is None or prime_bucket_table is None or
            derived_registry is None or platform is None):
        raise ValueError("configuration key runtime requires the prior factory receipt, TLS, locks, reserve and index")
    if configuration_factory_runtime is not None:
        if shared_config_factory is None or after_release_registry is None:
            raise ValueError("configuration lifetime requires the verified factory and live registry object")
        names = ("configuration_factory_runtime.cpp", "configuration_factory_runtime.hpp",
                 "configuration_lifetime.cpp", "configuration_lifetime.hpp",
                 "configuration_terminal.cpp", "configuration_terminal.hpp")
        manifest_name = "configuration-terminal-manifest.json"
        if configuration_factory_key_runtime is not None:
            manifest_name = "configuration-factory-key-runtime-manifest.json"
            names += ("configuration_factory_keys.cpp", "configuration_factory_keys.hpp",
                      "configuration_linked_registry.inc", "configuration_factory_key_binding.inc")
        modules += (("configuration_factory_runtime", manifest_name, names),)
        verified += (configuration_factory_key_runtime or configuration_factory_runtime,)
    havok_handoff = (interleaved_havok_reflection, expanded_havok_member_storage, havok_table_handoff,
                     tls_mutable_handoff, mixed_type_info_handoff, havok_shared_patches, ordered_havok_handoff)
    if any(run is not None for run in havok_handoff):
        if expanded_havok_members is None or any(run is None for run in havok_handoff):
            raise ValueError("Havok handoff requires the live typed classes and all ordered and shared-bank evidence")
        modules += (
            ("interleaved_havok_reflection", "expanded-havok-reflection-manifest.json", ()),
            ("expanded_havok_member_storage", "expanded-havok-member-storage-manifest.json",
             ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp", "expanded_havok_member_data.hpp")),
            ("havok_table_handoff", "havok-table-handoff-manifest.json",
             ("havok_table_handoff.cpp", "havok_table_handoff.hpp", "havok_table_bindings.hpp")),
            ("tls_mutable_handoff", "tls-mutable-handoff-manifest.json",
             ("tls_mutable_handoff.cpp", "tls_mutable_handoff.hpp")),
            ("mixed_type_info_handoff", "mixed-type-info-handoff-manifest.json",
             ("mixed_type_info_handoff.cpp", "mixed_type_info_handoff.hpp", "mixed_type_info_bindings.hpp")),
            ("havok_shared_patches", "havok-shared-patches-manifest.json", ()),
            ("ordered_havok_handoff", "ordered-havok-descriptor-handoff-manifest.json",
             ("ordered_havok_handoff_bindings.hpp",)),
        )
        verified += havok_handoff

    if late_havok_publications is not None or late_havok_reflection is not None:
        if ordered_havok_handoff is None or late_havok_publications is None or late_havok_reflection is None:
            raise ValueError("late Havok publication requires both verified continuations and the shared member bank")
        modules += (
            ("late_havok_publications", "late-havok-publications-manifest.json", ('late_havok_publications.cpp', 'late_havok_publications.hpp', 'late_havok_publications_bindings.hpp', 'late_havok_publications_checkpoint.inc')),
            ("late_havok_reflection", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (late_havok_publications, late_havok_reflection)

    if next_havok_mutable is not None or next_havok_reflection is not None:
        if late_havok_publications is None or next_havok_mutable is None or next_havok_reflection is None:
            raise ValueError("next Havok mutations require both verified continuations and the preceding publications")
        modules += (
            ("next_havok_mutable", "next-havok-mutable-manifest.json", ('next_havok_mutable.cpp', 'next_havok_mutable.hpp', 'next_havok_mutable_bindings.hpp', 'next_havok_mutable_checkpoint.inc')),
            ("next_havok_reflection", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (next_havok_mutable, next_havok_reflection)
    if terrain_havok_handoff is not None or terrain_havok_reflection is not None:
        if next_havok_mutable is None or terrain_havok_handoff is None or terrain_havok_reflection is None:
            raise ValueError("terrain Havok handoff requires both verified continuations and the preceding mutations")
        modules += (
            ("terrain_havok_handoff", "terrain-havok-handoff-manifest.json",
             ("terrain_havok_handoff.cpp", "terrain_havok_handoff.hpp",
              "terrain_havok_handoff_bindings.hpp", "terrain_havok_handoff_checkpoint.inc")),
            ("terrain_havok_reflection", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (terrain_havok_handoff, terrain_havok_reflection)
    if havok_publication_series is not None or havok_publication_descriptors is not None:
        if (terrain_havok_handoff is None or inherited_havok_members is None or
                havok_publication_series is None or havok_publication_descriptors is None):
            raise ValueError("Havok publication series requires both receipts and the preceding terrain and typed banks")
        modules += (
            ("havok_publication_series", "havok-type-publication-series-manifest.json",
             ("havok_type_publication_series.cpp", "havok_type_publication_series.hpp",
              "havok_type_publication_series_bindings.hpp", "havok_type_publication_series_checkpoint.inc",
              "havok_publication_ownership_bindings.hpp", "havok_publication_ownership_checkpoint.inc")),
            ("havok_publication_descriptors", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (havok_publication_series, havok_publication_descriptors)
    if post_series_havok_patches is not None or post_series_havok_descriptors is not None:
        if havok_publication_series is None or post_series_havok_patches is None or post_series_havok_descriptors is None:
            raise ValueError("post-series patching requires both continuations and the verified Havok publications")
        modules += (
            ("post_series_havok_patches", "post-series-havok-patches-manifest.json",
             ("post_series_havok_patches_checkpoint.inc", "post_series_havok_patches_bindings.hpp")),
            ("post_series_havok_descriptors", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (post_series_havok_patches, post_series_havok_descriptors)
    if havok_publication_run_two is not None or havok_run_two_descriptors is not None:
        if post_series_havok_patches is None or havok_publication_run_two is None or havok_run_two_descriptors is None:
            raise ValueError("the second Havok publication run requires both ordered continuations and the earlier patches")
        modules += (
            ("havok_publication_run_two", "havok-publication-run-two-manifest.json",
             ("havok_publication_run_two.cpp", "havok_publication_run_two.hpp",
              "havok_publication_run_two_checkpoint.inc", "havok_publication_run_two_bindings.hpp")),
            ("havok_run_two_descriptors", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += (havok_publication_run_two, havok_run_two_descriptors)
    run_three = (havok_publication_run_three, late_havok_distinct, havok_run_three_descriptors)
    if any(receipt is not None for receipt in run_three):
        if havok_publication_run_two is None or any(receipt is None for receipt in run_three):
            raise ValueError("the third Havok publication run needs all three receipts and the preceding run")
        modules += (
            ("havok_publication_run_three", "havok-publication-run-three-manifest.json",
             ("havok_publication_run_three_checkpoint.inc", "havok_publication_run_three_bindings.hpp")),
            ("late_havok_distinct", "late-havok-distinct-manifest.json",
             ("late_havok_distinct.cpp", "late_havok_distinct.hpp",
              "late_havok_distinct_checkpoint.inc", "late_havok_distinct_bindings.hpp")),
            ("havok_run_three_descriptors", "expanded-havok-reflection-manifest.json", ()),
        )
        verified += run_three
    final_havok = (final_havok_copies, final_havok_descriptors, simd_spin_startup)
    if any(receipt is not None for receipt in final_havok):
        if havok_publication_run_three is None or any(receipt is None for receipt in final_havok):
            raise ValueError("final Havok dispatch requires the preceding publication run and all three continuation receipts")
        modules += (
            ("final_havok_copies", "final-havok-copies-manifest.json",
             ("final_havok_copies_checkpoint.inc", "final_havok_copies_bindings.hpp")),
            ("final_havok_descriptors", "expanded-havok-reflection-manifest.json", ()),
            ("simd_spin_startup", "af30-simd-spin-combined-manifest.json",
             ("simd_spin_startup.cpp", "simd_spin_startup.hpp",
              "simd_spin_startup_checkpoint.inc", "simd_spin_startup_bindings.hpp",
              "af30_type_publication_checkpoint.inc", "af30_type_publication_bindings.hpp")),
        )
        verified += final_havok
    if post_simd_scalar_copies is not None:
        if simd_spin_startup is None:
            raise ValueError("post-SIMD scalar copies require the verified SIMD and lock sequence")
        modules += (("post_simd_scalar_copies", "post-simd-scalar-copies-manifest.json",
                     ("post_simd_scalar_copies_checkpoint.inc", "post_simd_scalar_copies_bindings.hpp")),)
        verified += (post_simd_scalar_copies,)
    if plasma_startup is not None or post_c130_registry is not None:
        if post_simd_scalar_copies is None or plasma_startup is None or post_c130_registry is None:
            raise ValueError("Plasma startup and registry replay require both receipts and the preceding scalar copies")
        modules += (
            ("plasma_startup", "plasma-startup-manifest.json",
             ("plasma_startup.cpp", "plasma_startup.hpp", "plasma_startup_checkpoint.inc", "plasma_startup_bindings.hpp")),
            ("post_c130_registry", "large-registry-cohort-manifest.json",
             ("post_c130_registry_bindings.hpp", "post_c130_registry_checkpoint.inc")),
        )
        verified += (plasma_startup, post_c130_registry)
    obstacle_continuation = (obstacle_startup, unknown_startup, post_plasma_registry_continuation)
    if any(receipt is not None for receipt in obstacle_continuation):
        if post_c130_registry is None or any(receipt is None for receipt in obstacle_continuation):
            raise ValueError("obstacle continuation needs all three receipts and the preceding owner-linked registry")
        modules += (
            ("obstacle_startup", "obstacle-startup-manifest.json",
             ("obstacle_startup.cpp", "obstacle_startup.hpp", "obstacle_startup_bindings.hpp",
              "obstacle_startup_checkpoint.inc")),
            ("unknown_startup", "unknown-startup-manifest.json",
             ("unknown_startup_bindings.hpp", "unknown_startup_checkpoint.inc")),
            ("post_plasma_registry_continuation", "post-plasma-registry-continuation-manifest.json",
             ("post_plasma_registry_continuation_bindings.hpp", "post_plasma_registry_continuation_checkpoint.inc")),
        )
        verified += obstacle_continuation
    kynapse_continuation = (late_startup_defaults, kynapse_registration, named_accessor_startup, first_later_registry)
    if any(receipt is not None for receipt in kynapse_continuation):
        if post_plasma_registry_continuation is None or any(receipt is None for receipt in kynapse_continuation):
            raise ValueError("Kynapse and later registry dispatch require all four receipts and the preceding live registry")
        modules += (('late_startup_defaults', 'late-startup-defaults-manifest.json', ('late_startup_defaults.cpp', 'late_startup_defaults.hpp', 'late_startup_defaults_checkpoint.inc', 'late_startup_defaults_bindings.hpp')), ('kynapse_registration', 'kynapse-registration-manifest.json', ('kynapse_registration.cpp', 'kynapse_registration.hpp', 'kynapse_registration_checkpoint.inc', 'kynapse_registration_bindings.hpp')), ('named_accessor_startup', 'named-accessor-startup-manifest.json', ('named_accessor_startup.cpp', 'named_accessor_startup.hpp', 'named_accessor_startup_checkpoint.inc', 'named_accessor_startup_bindings.hpp')), ('first_later_registry', 'first-later-registry-manifest.json', ('first_later_registry_checkpoint.inc', 'first_later_registry_bindings.hpp')))
        verified += kynapse_continuation
    detached_continuation = (detached_registry_startup, post_5007c0_registry, animation_startup)
    if any(receipt is not None for receipt in detached_continuation):
        if first_later_registry is None or any(receipt is None for receipt in detached_continuation):
            raise ValueError("detached and animation startup require all three receipts and the preceding live registry")
        modules += (('detached_registry_startup', 'detached-registry-startup-manifest.json', ('detached_registry_startup.cpp', 'detached_registry_startup.hpp', 'detached_registry_startup_checkpoint.inc', 'detached_registry_startup_bindings.hpp')), ('post_5007c0_registry', 'post-5007c0-registry-manifest.json', ('post_5007c0_registry_checkpoint.inc', 'post_5007c0_registry_bindings.hpp')), ('animation_startup', 'animation-startup-manifest.json', ('animation_startup.cpp', 'animation_startup.hpp', 'animation_startup_checkpoint.inc')))
        verified += detached_continuation
    physics_continuation = (post_dee0_registry, late_singleton_locks, post_physics_registry)
    if any(receipt is not None for receipt in physics_continuation):
        if animation_startup is None or any(receipt is None for receipt in physics_continuation):
            raise ValueError("post-animation startup requires the two registry receipts and verified singleton locks")
        modules += (('post_dee0_registry', 'large-registry-cohort-manifest.json', ('post_dee0_registry_checkpoint.inc', 'post_dee0_registry_checkpoint_bindings.hpp')), ('late_singleton_locks', 'late-singleton-locks-manifest.json', ('late_singleton_locks.cpp', 'late_singleton_locks.hpp', 'late_singleton_locks_checkpoint.inc', 'late_singleton_locks_bindings.hpp')), ('post_physics_registry', 'large-registry-cohort-manifest.json', ('post_physics_registry_checkpoint.inc', 'post_physics_registry_bindings.hpp')))
        verified += physics_continuation
    if game_entry_prefix is not None:
        modules += (("game_entry_prefix", "game-entry-prefix-manifest.json",
                     ("game_entry_prefix.cpp", "game_entry_prefix.hpp",
                      "post_crt_game_prefix.cpp", "post_crt_game_prefix.hpp")),)
        verified += (game_entry_prefix,)
    if late_token_bridges is not None or post_e120_registry is not None:
        if post_physics_registry is None or late_token_bridges is None or post_e120_registry is None:
            raise ValueError("late token and registry startup requires both receipts and the preceding physics registry")
        modules += (
            ("late_token_bridges", "late-token-bridges-manifest.json",
             ("late_token_bridges.cpp", "late_token_bridges.hpp",
              "late_token_bridges_bindings.hpp", "late_token_bridges_checkpoint.inc")),
            ("post_e120_registry", "post-e120-registry-continuation.json",
             ("post_e120_registry_bindings.hpp", "post_e120_registry_checkpoint.inc")),
        )
        verified += (late_token_bridges, post_e120_registry)
    object_continuation = (late_object_startup, post_array_registry, late_token_tail, nav_accessor_group)
    if any(receipt is not None for receipt in object_continuation):
        if post_e120_registry is None or any(receipt is None for receipt in object_continuation):
            raise ValueError("object continuation requires array, registry, and token receipts")
        modules += (('late_object_startup', 'late-object-startup-manifest.json', ('late_object_startup.cpp', 'late_object_startup.hpp', 'late_object_startup_checkpoint.inc')), ('post_array_registry', 'post-array-registry-manifest.json', ('post_array_registry_checkpoint.inc', 'post_array_registry_bindings.hpp')), ('late_token_tail', 'late-token-tail-manifest.json', ()),
            ('nav_accessor_group', 'nav-accessor-group-manifest.json', ('nav_accessor_group_bindings.hpp', 'nav_accessor_group_checkpoint.inc')))
        verified += object_continuation

    if kynapse_bank_continuation is not None or typed_ai_tail is not None:
        if nav_accessor_group is None or kynapse_bank_continuation is None or typed_ai_tail is None:
            raise ValueError("late typed startup requires the navigation, Kynapse and typed accessor receipts")
        modules += (
            ("kynapse_bank_continuation", "kynapse-bank-continuation-manifest.json",
             ("kynapse_bank_continuation.cpp", "kynapse_bank_continuation.hpp",
              "kynapse_bank_continuation_bindings.hpp", "kynapse_bank_continuation_checkpoint.inc")),
            ("typed_ai_tail", "typed-ai-tail-manifest.json",
             ("typed_ai_tail_bindings.hpp", "typed_ai_tail_checkpoint.inc")),
        )
        verified += (kynapse_bank_continuation, typed_ai_tail)

    if kynapse_builder is not None:
        if typed_ai_tail is None:
            raise ValueError("Kynapse builder requires the completed typed accessor prefix")
        modules += (("kynapse_builder", "kynapse-builder-manifest.json",
                     ("kynapse_builder.cpp", "kynapse_builder.hpp",
                      "kynapse_builder_checkpoint.inc", "kynapse_builder_bindings.hpp")),)
        verified += (kynapse_builder,)

    if reused_named_banks is not None or kynapse_builder_ef30 is not None:
        if kynapse_builder is None or reused_named_banks is None or kynapse_builder_ef30 is None:
            raise ValueError("mixed builder tail requires both new banks and the verified preceding builders")
        modules += (
            ("reused_named_banks", "reused-named-banks-manifest.json",
             ("reused_named_banks_bindings.hpp", "reused_named_banks_checkpoint.inc")),
            ("kynapse_builder_ef30", "kynapse-builder-ef30-manifest.json",
             ("kynapse_builder_ef30_bindings.hpp", "kynapse_builder_ef30_checkpoint.inc")),
        )
        verified += (reused_named_banks, kynapse_builder_ef30)

    if late_accessor_tail is not None:
        if reused_named_banks is None:
            raise ValueError("late accessor tail requires the mixed builder checkpoint")
        accessors = json.loads(late_accessor_tail.read_bytes())
        if set(accessors) != {"eff0_accessor", "f0b0_accessor", "f160_accessor", "new_named_banks", "warm_nav_banks"}:
            raise ValueError("late accessor tail requires all five family receipts")
        for name, directory in accessors.items():
            sources = (f"{name}_bindings.hpp", f"{name}_checkpoint.inc")
            if name == "new_named_banks":
                sources += ("new_named_banks_initializers.inc",)
            modules += ((name, name.replace("_", "-") + "-manifest.json", sources),)
            verified += (Path(directory),)

    if any(part is not None for part in (startup_scalar, kynapse_builder_f330, extended_accessor_startup)):
        if late_accessor_tail is None or None in (startup_scalar, kynapse_builder_f330, extended_accessor_startup):
            raise ValueError("scalar and F330 builders require the verified late accessor tail")
        modules += (
            ("startup_scalar", "startup-scalar-manifest.json",
             ("startup_scalar.cpp", "startup_scalar.hpp", "startup_scalar_checkpoint.inc")),
            ("kynapse_builder_f330", "kynapse-builder-f330-manifest.json",
             ("kynapse_builder_f330_bindings.hpp", "kynapse_builder_f330_checkpoint.inc")),
        )
        modules += (("extended_accessor_startup", "extended-accessor-startup-manifest.json",
                     ("extended_accessor_startup.cpp", "extended_accessor_startup.hpp",
                      "extended_accessor_startup_bindings.hpp", "extended_accessor_startup_checkpoint.inc")),)
        verified += (startup_scalar, kynapse_builder_f330, extended_accessor_startup)

    if any(part is not None for part in (final_named_banks, kynapse_builder_fe20, startup_scalar_pair, final_registry_late)):
        if extended_accessor_startup is None or None in (final_named_banks, kynapse_builder_fe20, startup_scalar_pair, final_registry_late):
            raise ValueError("final accessor tail requires the verified builder tail and four verified receipts")
        modules += (
            ("final_named_banks", "final-named-banks-manifest.json",
             ("final_named_banks_bindings.hpp", "final_named_banks_initializers.inc",
              "final_named_banks_checkpoint.inc")),
            ("kynapse_builder_fe20", "kynapse-builder-fe20-manifest.json",
             ("kynapse_builder_fe20_bindings.hpp", "kynapse_builder_fe20_checkpoint.inc")),
            ("startup_scalar_pair", "startup-scalar-pair-manifest.json",
             ("startup_late_scalar_checkpoint.inc",)),
        )
        modules += (("final_registry_late", "final-registry-late-manifest.json",
                     ("final_registry_late_bindings.hpp", "final_registry_late_checkpoint.inc")),)
        verified += (final_named_banks, kynapse_builder_fe20, startup_scalar_pair, final_registry_late)

    if post_kynapse_data is not None or startup_inline_names is not None:
        if final_registry_late is None or None in (post_kynapse_data, startup_inline_names):
            raise ValueError("post-Kynapse startup requires the final registry group")
        modules += (("post_kynapse_data", "post-kynapse-data-manifest.json",
                     ("post_kynapse_data.cpp", "post_kynapse_data.hpp", "post_kynapse_data_checkpoint.inc")),)
        modules += (("startup_inline_names", "startup-inline-names-manifest.json",
                     ("startup_inline_names.cpp", "startup_inline_names.hpp",
                      "startup_inline_names_bindings.hpp", "startup_inline_names_checkpoint.inc")),)
        verified += (post_kynapse_data, startup_inline_names)

    if complete_crt_tail is not None:
        if startup_inline_names is None:
            raise ValueError("the complete CRT tail requires a verified post-Kynapse prefix")
        terminal = json.loads(complete_crt_tail.read_bytes())
        if set(terminal) != {"late_havok_layout", "tail_bulk_data", "final_cleanup_data", "startup_cpu"}:
            raise ValueError("completion requires all four final CRT receipts")
        for name, directory in terminal.items():
            names = (f"{name}.cpp", f"{name}.hpp", f"{name}_checkpoint.inc")
            if name == "late_havok_layout":
                names += ("late_havok_layout_bindings.hpp",)
            modules += ((name, name.replace("_", "-") + "-manifest.json", names),)
            verified += (Path(directory),)

    if crt_tls_notification is not None:
        if complete_crt_tail is None or game_entry_prefix is None:
            raise ValueError("CRT TLS notification requires the complete table and verified WinMain handoff")
        modules += (("crt_tls_notification", "crt-tls-notification-manifest.json",
                     ("crt_tls_notification.cpp", "crt_tls_notification.hpp")),)
        verified += (crt_tls_notification,)

    if real_process_startup is not None:
        if crt_tls_notification is None:
            raise ValueError("real Win32 argument dispatch requires the verified CRT TLS handoff")
        modules += (("real_process_startup", "real-process-startup-manifest.json",
                     ("real_process_startup.cpp", "real_process_startup.hpp")),)
        verified += (real_process_startup,)

    if winmain_instance_gate is not None or command_options_phase is not None:
        if real_process_startup is None or image_buffer is None or None in (winmain_instance_gate, command_options_phase):
            raise ValueError("owned WinMain startup needs real arguments, its startup vector, and both ownership receipts")
        modules += (
            ("winmain_instance_gate", "winmain-instance-gate-manifest.json",
             ("winmain_instance_gate.cpp", "winmain_instance_gate.hpp")),
            ("command_options_phase", "command-options-prefix-manifest.json",
             ("command_options_prefix.cpp", "command_options_prefix.hpp")),
        )
        verified += (winmain_instance_gate, command_options_phase)

    if argv_descriptor_registration is not None:
        if command_options_phase is None:
            raise ValueError("argv descriptor registration requires the verified command options phase")
        modules += (("argv_descriptor_registration", "argv-descriptor-registration-manifest.json",
                     ("argv_descriptor_registration.cpp", "argv_descriptor_registration.hpp",
                      "argv_descriptor_prime_bindings.hpp")),)
        verified += (argv_descriptor_registration,)

    if policy_bootstrap is not None:
        if argv_descriptor_registration is None:
            raise ValueError("configuration policy needs the verified argv descriptor and published token")
        modules += (("policy_bootstrap", "policy-bootstrap-manifest.json",
                     ("policy_bootstrap.cpp", "policy_bootstrap.hpp")),)
        verified += (policy_bootstrap,)

    if policy_option_lookup is not None or data_mount is not None:
        if policy_bootstrap is None or None in (policy_option_lookup, data_mount):
            raise ValueError("data mount requires the verified configuration bootstrap and owned option lookup")
        modules += (
            ("policy_option_lookup", "policy-option-lookup-manifest.json",
             ("policy_option_lookup.cpp", "policy_option_lookup.hpp")),
            ("data_mount", "data-mount-manifest.json", ("data_mount.cpp", "data_mount.hpp")),
        )
        verified += (policy_option_lookup, data_mount)
    if policy_options is not None:
        if data_mount is None or config_resource is None or prime_bucket_table is None:
            raise ValueError("configuration options need the verified mount, config owner and prime bucket storage")
        modules += (("policy_options", "policy-options-manifest.json", ("policy_options.cpp", "policy_options.hpp")),)
        verified += (policy_options,)
    if config_root is not None or core_config is not None:
        if None in (policy_options, config_root, core_config, platform, value_factory_registry):
            raise ValueError("Core publication needs the verified policy, root, platform TLS, and factory registry")
        modules += (
            ("config_root", "config-root-manifest.json", ("config_root.cpp", "config_root.hpp")),
            ("core_config", "policy-core-config-manifest.json", ("policy_core_config.cpp", "policy_core_config.hpp")),
        )
        verified += (config_root, core_config)
    if policy_wrapper_handoff is not None or wrapper_checkpoint is not None:
        if None in (core_config, game_entry_prefix, policy_wrapper_handoff, wrapper_checkpoint):
            raise ValueError("WinMain wrapper needs the verified Core path, entry prefix and both wrapper receipts")
        modules += (
            ("policy_wrapper_handoff", "policy-wrapper-handoff-manifest.json",
             ("policy_wrapper_handoff.cpp", "policy_wrapper_handoff.hpp")),
            ("wrapper_checkpoint", "game-wrapper-checkpoint-manifest.json", ("game_wrapper.cpp", "game_wrapper.hpp")),
        )
        verified += (policy_wrapper_handoff, wrapper_checkpoint)
    if game_runtime_settings is not None:
        if game_entry_prefix is None or string_cleanup_startup is None:
            raise ValueError("runtime settings needs the owned game prefix and published startup setting names")
        modules += (("game_runtime_settings", "owned-runtime-handoff-manifest.json",
                     ("runtime_settings.cpp", "runtime_settings.hpp", "runtime_after_owned_entry.cpp",
                      "runtime_after_owned_entry.hpp", "runtime_settings_binding.inc")),)
        verified += (game_runtime_settings,)
    if runtime_profile_handoff is not None:
        if wrapper_checkpoint is None:
            raise ValueError("runtime owner needs the verified WinMain wrapper and retained startup state")
        modules += (("runtime_profile_handoff", "runtime-profile-handoff-manifest.json", ("runtime_profile_handoff.cpp", "runtime_profile_handoff.hpp",
                       "first_runtime_owner.cpp", "first_runtime_owner.hpp", "runtime_render_bridge.cpp",
                       "runtime_render_bridge.hpp", "runtime_settings.cpp", "runtime_settings.hpp", "dxgi_config_prefix.hpp")),)
        verified += (runtime_profile_handoff,)
    if dxgi_adapter_continuation is not None:
        if runtime_profile_handoff is None:
            raise ValueError("DXGI continuation needs the verified first adapter and runtime owner")
        modules += (("dxgi_adapter_continuation", "dxgi-adapter-continuation-manifest.json",
                     ("first_runtime_owner.cpp", "first_runtime_owner.hpp",
                      "runtime_profile_handoff.cpp", "runtime_profile_handoff.hpp")),)
        verified += (dxgi_adapter_continuation,)
    if any(receipt is not None for receipt in (window_profile, defaults_persistence, second_apply, package_provider)):
        if None in (dxgi_adapter_continuation, window_profile, defaults_persistence, second_apply, package_provider):
            raise ValueError("settings and package need the DXGI path and independent profile, writer, second apply and package receipts")
        modules += (
            ("window_profile", "present-profile-manifest.json", ("window_profile.cpp", "window_profile.hpp")),
            ("defaults_persistence", "defaults-persistence-manifest.json",
             ("defaults_persistence.cpp", "defaults_persistence.hpp")),
            ("second_apply", "second-apply-manifest.json", ()),
            ("package_provider", "stack-package-manifest.json", ("package_provider.cpp", "package_provider.hpp")),
        )
        verified += (window_profile, defaults_persistence, second_apply, package_provider)
    if any(receipt is not None for receipt in (heartbeat_core, core_main, package_core)):
        if None in (package_provider, heartbeat_core, core_main, package_core):
            raise ValueError("core startup needs the installed package, heartbeat, main-record and combined dispatch receipts")
        modules += (
            ("heartbeat_core", "heartbeat-manifest.json", ()),
            ("core_main", "core-main-manifest.json", ()),
            ("package_core", "package-core-adapter-manifest.json",
             ("package_core_adapter.cpp", "package_core_adapter.hpp", "heartbeat.cpp", "heartbeat.hpp",
              "core_main_context.cpp", "core_main_context.hpp")),
        )
        verified += (heartbeat_core, core_main, package_core)
    if frontend_bootstrap is not None:
        if package_core is None:
            raise ValueError("frontend ownership needs the verified package-to-core boundary")
        modules += (("frontend_bootstrap", "frontend-bootstrap-manifest.json",
                     ("frontend_bootstrap.cpp", "frontend_bootstrap.hpp")),)
        verified += (frontend_bootstrap,)
    if live_forced_profile is not None:
        if None in (package_provider, dxgi_adapter_continuation, derived_registry, startup_reserve_pool, nonlinear_registry):
            raise ValueError("forced profile needs the live Core primary, CRT reserve, Render type and lock bindings")
        modules += (("live_forced_profile", "live-forced-profile-manifest.json",
                     ("live_forced_profile.cpp", "live_forced_profile.hpp", "render_guid.cpp", "render_guid.hpp",
                      "forced_renderer.cpp", "forced_renderer.hpp", "render_publication.cpp", "render_publication.hpp",
                      "runtime_render_bridge.cpp", "runtime_render_bridge.hpp", "window_profile.cpp", "window_profile.hpp")),)
        verified += (live_forced_profile,)
    if any(value is not None for value in (early_registry_headers, frontend_type_ranges, registry_parent_inventory)):
        if None in (frontend_bootstrap, early_registry_headers, frontend_type_ranges, registry_parent_inventory):
            raise ValueError("the owner census needs the live frontend and both typed registry receipts")
        modules += (
            ("early_registry_headers", "early-registry-headers-manifest.json", ("early_registry_headers.hpp",)),
            ("frontend_type_ranges", "frontend-type-ranges-manifest.json",
             ("frontend_type_range.hpp", "frontend_type_ranges_data.hpp", "frontend_registry_seal.cpp", "frontend_registry_seal.hpp")),
        )
        verified += (early_registry_headers, frontend_type_ranges)
    if local_mount_reacquire is not None:
        if None in (registry_original_seal, platform, data_mount, package_provider):
            raise ValueError("Core mount reacquisition needs the live registry seal, platform TLS and earlier mounts")
        modules += (("local_mount_reacquire", "local-reacquire-manifest.json", ("data_mount.cpp", "data_mount.hpp")),)
        verified += (local_mount_reacquire,)
    if published_package_mount is not None:
        if local_mount_reacquire is None:
            raise ValueError("published package mounting needs the verified local mount reacquisition")
        modules += (("published_package_mount", "package-mount-manifest.json", ("data_mount.cpp", "data_mount.hpp")),)
        verified += (published_package_mount,)
    if frontend_resource_prefix is not None:
        if published_package_mount is None:
            raise ValueError("frontend resource selection requires the verified package mount")
        modules += (("frontend_resource_prefix", "frontend-resource-prefix-manifest.json", ("data_mount.cpp", "data_mount.hpp")),)
        verified += (frontend_resource_prefix,)
    if installed_overlay_provider is not None:
        if frontend_resource_prefix is None:
            raise ValueError("overlay provider requires a verified temporary mount and platform path")
        modules += (("installed_overlay_provider", "overlay-provider-manifest.json",
                     ("overlay_provider.cpp", "overlay_provider.hpp", "deflate/Cargo.toml",
                      "deflate/Cargo.lock", "deflate/src/lib.rs")),)
        verified += (installed_overlay_provider,)
    if secure_profile_prelude is not None:
        if frontend_resource_prefix is None:
            raise ValueError("secure profile prelude requires the verified no-data branch and platform token")
        modules += (("secure_profile_prelude", "secure-profile-prelude-manifest.json",
                     ("frontend_profile_prelude.cpp", "frontend_profile_prelude.hpp")),)
        verified += (secure_profile_prelude,)
    if primary_overlay_publication is not None:
        if installed_overlay_provider is None:
            raise ValueError("primary overlay publication requires the verified archive constructor")
        modules += (("primary_overlay_publication", "primary-overlay-publication-manifest.json",
                     ("data_mount.cpp", "data_mount.hpp")),)
        verified += (primary_overlay_publication,)
    if secure_profile_return is not None:
        if primary_overlay_publication is None or secure_profile_prelude is None:
            raise ValueError("secure resource return requires the verified profile prelude and nested mount primitives")
        modules += (("secure_profile_return", "secure-profile-mount-return-manifest.json",
                     ("frontend_profile_publication.cpp", "frontend_profile_publication.hpp")),)
        verified += (secure_profile_return,)
    if build_overlay_continuation is not None:
        if primary_overlay_publication is None:
            raise ValueError("build overlay continuation requires the verified primary publication")
        modules += (("build_overlay_continuation", "build-overlay-finish-manifest.json",
                     ("data_mount.cpp", "data_mount.hpp")),)
        verified += (build_overlay_continuation,)
    if normal_profile_return is not None:
        if build_overlay_continuation is None or secure_profile_return is None:
            raise ValueError("normal profile return requires both overlays and the shared profile publication")
        modules += (("normal_profile_return", "positive-profile-mount-return-manifest.json", ()),)
        verified += (normal_profile_return,)
    if derived_config_prefix is not None:
        if secure_profile_return is None:
            raise ValueError("derived config prefix needs a verified return from resource startup")
        modules += (("derived_config_prefix", "derived-config-manifest.json",
                     ("derived_config.cpp", "derived_config.hpp")),)
        verified += (derived_config_prefix,)
    if normal_scratch_handoff is not None:
        if derived_config_prefix is None or normal_profile_return is None:
            raise ValueError("normal scratch handoff requires the verified normal return and config prefix")
        modules += (("normal_scratch_handoff", "normal-scratch-manifest.json",
                     ("data_mount.cpp", "data_mount.hpp", "derived_config.cpp", "derived_config.hpp")),)
        verified += (normal_scratch_handoff,)
    if secure_scratch_handoff is not None:
        if normal_scratch_handoff is None or secure_profile_return is None:
            raise ValueError("secure scratch handoff requires the verified shared scratch and secure profile return")
        modules += (("secure_scratch_handoff", "secure-scratch-caller-manifest.json",
                     ("data_mount.cpp", "data_mount.hpp")),)
        verified += (secure_scratch_handoff,)
    if live_config_registry is not None:
        if normal_scratch_handoff is None or animation_startup is None or post_5007c0_registry is None:
            raise ValueError("live config registry needs the normal scratch return and real Animation CRT storage")
        modules += (("live_config_registry", "normal-live-config-manifest.json",
                     ("normalize_config.cpp", "normalize_config.hpp")),)
        verified += (live_config_registry,)
    if secure_config_registry is not None:
        if live_config_registry is None or secure_scratch_handoff is None:
            raise ValueError("secure config registry needs the verified secure scratch and shared normalization source")
        modules += (("secure_config_registry", "secure-config-registry-manifest.json", ()),)
        verified += (secure_config_registry,)
    if forced_secure_registry is not None:
        if secure_config_registry is None or live_forced_profile is None:
            raise ValueError("forced secure registry requires the verified secure caller and forced Render publication")
        modules += (("forced_secure_registry", "forced-secure-registry-manifest.json", ()),)
        verified += (forced_secure_registry,)
    if live_game_guid is not None:
        if live_config_registry is None or live_forced_profile is None or live_settings_sequence is None:
            raise ValueError("live settings GUID binding requires the verified Render clock and settings publisher")
        modules += (("live_game_guid", "game-guid-binding-manifest.json",
                     ("game_guid_binding.cpp", "game_guid_binding.hpp", "live_guid_entropy.cpp", "live_guid_entropy.hpp",
                      "render_guid.cpp", "render_guid.hpp", "live_forced_profile.cpp", "live_forced_profile.hpp")),)
        verified += (live_game_guid,)
    if live_settings_sequence is not None:
        if live_game_guid is None:
            raise ValueError("live settings sequence requires the verified shared GUID binding")
        modules += (("live_settings_sequence", "shared-live-settings-manifest.json",
                     ("game_settings.cpp", "game_settings.hpp", "client_server_defaults.inc")),)
        verified += (live_settings_sequence,)
    if secure_live_settings is not None:
        if live_settings_sequence is None or forced_secure_registry is None:
            raise ValueError("secure live settings require the verified shared publisher and secure registry")
        modules += (("secure_live_settings", "secure-game-settings-manifest.json", ()),)
        verified += (secure_live_settings,)
    if temporary_server is not None:
        if live_settings_sequence is None:
            raise ValueError("temporary Server requires the verified populated startup settings registry")
        modules += (("temporary_server", "temporary-server-manifest.json",
                     ("game_settings.cpp", "game_settings.hpp", "client_server_defaults.inc")),)
        verified += (temporary_server,)
    if secure_temporary_server is not None:
        if temporary_server is None or secure_live_settings is None:
            raise ValueError("secure temporary Server requires the verified secure settings and shared discard routine")
        modules += (("secure_temporary_server", "secure-temporary-server-manifest.json", ()),)
        verified += (secure_temporary_server,)
    if any(part is not None for part in (startup_settings_tail, startup_scratch_cleanup, secure_startup_scratch_cleanup)):
        if any(part is None for part in (secure_temporary_server, startup_settings_tail,
                                         startup_scratch_cleanup, secure_startup_scratch_cleanup)):
            raise ValueError("The settings return requires both Scratch topology receipts and the verified secure predecessor")
        modules += (("startup_settings_tail", "settings-tail-manifest.json",
                     ("settings_tail.cpp", "settings_tail.hpp", "settings_processors.cpp", "settings_processors.hpp")),
                    ("startup_scratch_cleanup", "scratch-cleanup-manifest.json", ("data_mount.cpp", "data_mount.hpp")),
                    ("secure_startup_scratch_cleanup", "secure-settings-tail-manifest.json", ()))
        verified += (startup_settings_tail, startup_scratch_cleanup, secure_startup_scratch_cleanup)
    if any(part is not None for part in (ea_jobs_startup, ea_jobs_backend, ea_jobs_arrays)):
        if any(part is None for part in (secure_startup_scratch_cleanup, ea_jobs_startup, ea_jobs_backend, ea_jobs_arrays)):
            raise ValueError("EA Jobs requires the secure settings return and all three verified startup stages")
        modules += (("ea_jobs_startup", "ea-jobs-startup-manifest.json", ("ea_jobs_startup.cpp", "ea_jobs_startup.hpp")),
                    ("ea_jobs_backend", "ea-jobs-backend-manifest.json", ("ea_jobs_backend.cpp", "ea_jobs_backend.hpp")),
                    ("ea_jobs_arrays", "ea-jobs-arrays-manifest.json", ("ea_jobs_arrays.cpp", "ea_jobs_arrays.hpp")))
        verified += (ea_jobs_startup, ea_jobs_backend, ea_jobs_arrays)
    if ea_worker_request is not None:
        if ea_jobs_arrays is None:
            raise ValueError("The first EA worker request requires verified scheduler arrays")
        modules += (("ea_worker_request", "ea-worker-dispatch-manifest.json",
                     ("ea_worker_dispatch.cpp", "ea_worker_dispatch.hpp")),)
        verified += (ea_worker_request,)
    if ea_worker_suspended is not None:
        if ea_worker_request is None:
            raise ValueError("Suspended EA worker requires the verified request")
        modules += (("ea_worker_suspended", "ea-worker-suspended-manifest.json",
                     ("ea_worker_suspended.cpp", "ea_worker_suspended.hpp")),)
        verified += (ea_worker_suspended,)
    if ea_startup_registration is not None:
        if ea_worker_suspended is None:
            raise ValueError("EA startup registration requires the verified suspended-worker predecessor")
        modules += (("ea_startup_registration", "ea-startup-registration-manifest.json", ('ea_worker_dispatch.cpp', 'ea_worker_dispatch.hpp', 'ea_worker_suspended.cpp', 'ea_worker_suspended.hpp', 'ea_worker_registration.cpp', 'ea_worker_registration.hpp', 'ea_job_completion.cpp', 'ea_job_completion.hpp', 'ea_startup_registration.cpp', 'ea_startup_registration.hpp')),)
        verified += (ea_startup_registration,)
    if runtime_argv_snapshot is not None or runtime_argv_format is not None:
        if ea_startup_registration is None or runtime_argv_snapshot is None or runtime_argv_format is None:
            raise ValueError("Runtime argument formatting requires completed registrations and both argument receipts")
        modules += (("runtime_argv_snapshot", "runtime-options-manifest.json", ("runtime_options.cpp", "runtime_options.hpp")),
                    ("runtime_argv_format", "runtime-options-format-manifest.json", ("runtime_option_format.cpp", "runtime_option_format.hpp")))
        verified += (runtime_argv_snapshot, runtime_argv_format)
    if any(part is not None for part in (runtime_resource_prefix, runtime_resource_manager_secure, runtime_resource_manager)):
        if any(part is None for part in (runtime_argv_format, runtime_resource_prefix,
                                         runtime_resource_manager_secure, runtime_resource_manager)):
            raise ValueError("Resource Manager prefix requires the verified formatted argv and both constructor receipts")
        modules += (("runtime_resource_prefix", "runtime-resource-prefix-manifest.json",
                     ("resource_prefix.cpp", "resource_prefix.hpp")),
                    ("runtime_resource_manager_secure", "runtime-resource-manager-manifest.json", ()),
                    ("runtime_resource_manager", "runtime-resource-manager-normal-manifest.json",
                     ("resource_manager_prefix.cpp", "resource_manager_prefix.hpp",
                      "default_resource_fallback.cpp", "default_resource_fallback.hpp")))
        verified += (runtime_resource_prefix, runtime_resource_manager_secure, runtime_resource_manager)
    if resource_auxiliary_prefix is not None or resource_read_ahead is not None:
        if any(part is None for part in (runtime_resource_manager, resource_auxiliary_prefix, resource_read_ahead)):
            raise ValueError("ReadAhead requires the verified Resource Manager and auxiliary owner")
        modules += (("resource_auxiliary_prefix", "resource-auxiliary-prefix-manifest.json",
                     ("resource_auxiliary_prefix.cpp", "resource_auxiliary_prefix.hpp")),
                    ("resource_read_ahead", "resource-read-ahead-thread-manifest.json",
                     ("resource_read_ahead_thread.cpp", "resource_read_ahead_thread.hpp")))
        verified += (resource_auxiliary_prefix, resource_read_ahead)
    if resource_read_ahead_retained is not None or resource_read_ahead_pair is not None:
        if any(part is None for part in (resource_read_ahead, resource_read_ahead_retained, resource_read_ahead_pair)):
            raise ValueError("The retained ReadAhead pair requires the verified auxiliary, first request and timeout receipts")
        modules += (("resource_read_ahead_retained", "resource-read-ahead-idle-manifest.json", ()),
                    ("resource_read_ahead_pair", "resource-read-ahead-pair-manifest.json", ('resource_auxiliary_prefix.cpp', 'resource_auxiliary_prefix.hpp', 'resource_read_ahead_thread.cpp', 'resource_read_ahead_thread.hpp', 'resource_read_ahead_idle.cpp', 'resource_read_ahead_idle.hpp', 'ea_worker_registration.cpp', 'ea_worker_registration.hpp', 'ea_job_completion.cpp', 'ea_job_completion.hpp')),)
        verified += (resource_read_ahead_retained, resource_read_ahead_pair)
    if resource_job_queue is not None:
        if resource_read_ahead_pair is None:
            raise ValueError("The resource job queue requires the verified ReadAhead pair")
        modules += (("resource_job_queue", "resource-job-queue-attachment-manifest.json",
                     ('resource_job_queue.cpp', 'resource_job_queue.hpp', 'resource_scheduler_attach.cpp', 'resource_scheduler_attach.hpp')),)
        verified += (resource_job_queue,)
    if resource_database_provider is not None:
        if any(part is None for part in (resource_job_queue, startup_scratch_cleanup,
                                         installed_overlay_provider, build_overlay_continuation)):
            raise ValueError("The database provider requires the verified job queue and installed mount receipts")
        modules += (("resource_database_provider", "resource-database-provider-manifest.json",
                     ('data_mount.cpp', 'data_mount.hpp', 'overlay_provider.cpp', 'overlay_provider.hpp', 'database_provider.hpp', 'resource_database_pending.cpp', 'resource_database_pending.hpp')),)
        verified += (resource_database_provider,)
    if resource_manifest_xml is not None:
        if resource_database_provider is None:
            raise ValueError("Resource Manifest XML requires the verified database provider")
        modules += (("resource_manifest_xml", "resource-manifest-parser-manifest.json",
                     ("manifest_xml_adapter.cpp", "manifest_xml_adapter.hpp")),)
        verified += (resource_manifest_xml,)
    if resource_database_publication is not None:
        if resource_manifest_xml is None or registry_original_seal is None:
            raise ValueError("Database publication requires the verified manifest reader and sealed registry")
        modules += (("resource_database_publication", "resource-database-sealed-publication-manifest.json",
                     ("resource_database_publication.cpp", "resource_database_publication.hpp")),)
        verified += (resource_database_publication,)
    if resource_platform_publication is not None:
        if resource_database_publication is None:
            raise ValueError("Resource platform publication requires the verified Database owner")
        modules += (("resource_platform_publication", "resource-platform-published-domain-manifest.json",
                     ('resource_platform_request.cpp', 'resource_platform_request.hpp', 'resource_platform_constructor.cpp', 'resource_platform_constructor.hpp')),)
        verified += (resource_platform_publication,)
    if resource_async_loader is not None:
        if resource_platform_publication is None or resource_job_queue is None:
            raise ValueError("AsyncResourceLoader requires the verified platform and JobQueue receipts")
        modules += (("resource_async_loader", "resource-async-loader-manifest.json",
                     ('resource_job_queue.cpp', 'resource_job_queue.hpp', 'resource_async_loader.cpp', 'resource_async_loader.hpp')),)
        verified += (resource_async_loader,)
    for (module, manifest_name, sources), verification_dir in zip(modules, verified, strict=True):
        source = verification_dir / "source"
        manifest_path = source / manifest_name
        manifest = json.loads(manifest_path.read_bytes())
        if "ordered_slots" not in manifest and "ordered_groups" in manifest:
            manifest["ordered_slots"] = [row for group in manifest["ordered_groups"] for row in group["ordered_slots"]]
        behavior_path = verification_dir / "behavior.json"
        behavior = json.loads(behavior_path.read_bytes())
        matches_original_table_bytes = (
            module == "expanded_havok_member_storage"
            and behavior.get("native_matches_original_file") is True
            and behavior.get("native_launches", 0) > 0
            and behavior.get("first_different_byte", -1) is None
            and behavior.get("native_exit") == 0
            and behavior.get("original") == behavior.get("rebuilt")
            and behavior.get("original") is not None
        )
        if module in ("secure_profile_prelude", "secure_profile_return", "build_overlay_continuation",
                      "normal_profile_return", "derived_config_prefix", "normal_scratch_handoff", "secure_scratch_handoff", "live_config_registry", "secure_config_registry", "forced_secure_registry", "live_game_guid", "live_settings_sequence", "secure_live_settings", "temporary_server", "secure_temporary_server",
                      "startup_settings_tail", "startup_scratch_cleanup", "secure_startup_scratch_cleanup"):
            native_launches = behavior.get("launches", 0) if module in ("live_settings_sequence", "temporary_server") else behavior.get("native_launches", 0)
            matches_original_table_bytes = (native_launches > 0
                                            and bool(behavior.get("original"))
                                            and behavior["original"] == behavior.get("rebuilt"))
        if module in ("ea_jobs_startup", "ea_jobs_backend", "ea_jobs_arrays"):
            matches_original_table_bytes = (behavior.get("launches", 0) > 0
                                            and bool(behavior.get("original"))
                                            and behavior["original"] == behavior.get("rebuilt"))
        if module in ("ea_worker_request", "ea_worker_suspended", "ea_startup_registration",
                      "runtime_argv_snapshot", "runtime_argv_format",
                      "runtime_resource_prefix", "runtime_resource_manager_secure", "runtime_resource_manager",
                      "resource_auxiliary_prefix", "resource_read_ahead",
                      "resource_read_ahead_retained", "resource_read_ahead_pair"):
            matches_original_table_bytes = (bool(behavior.get("original"))
                                            and behavior["original"] == behavior.get("rebuilt"))
        if module == "resource_job_queue":
            original = behavior.get("original", [])
            matches_original_table_bytes = (
                behavior.get("matched_native_pe32_launches", 0) == len(original) > 0
                and behavior.get("first_differing_observation", -1) is None
                and original == behavior.get("rebuilt"))
        if module == "resource_database_provider":
            original = behavior.get("original", [])
            matches_original_table_bytes = (
                behavior.get("matched_native_launches", 0) >= len(original) > 0
                and behavior.get("next_original_va") == 0x4A8946
                and original == behavior.get("rebuilt"))
        if module == "resource_manifest_xml":
            original = behavior.get("original", [])
            matches_original_table_bytes = (
                behavior.get("matching_native_pe32_launches", 0) == len(original) > 0
                and behavior.get("first_differing_observation", -1) is None
                and behavior.get("original_stored_text_nodes") == 0
                and original == behavior.get("rebuilt"))
        if module == "resource_database_publication":
            original = behavior.get("original", [])
            matches_original_table_bytes = (
                behavior.get("native_matched_launches", 0) == len(original) > 0
                and behavior.get("original") == behavior.get("rebuilt"))
        if module == "resource_platform_publication":
            original = behavior.get("original", [])
            matches_original_table_bytes = bool(original) and original == behavior.get("rebuilt")
        if module == "resource_async_loader":
            original = behavior.get("original", [])
            matches_original_table_bytes = (
                behavior.get("native_matched_async_launches", 0) == len(original) > 0
                and behavior.get("native_unchanged_job_queue_launches", 0) > 0
                and original == behavior.get("rebuilt"))
        matches_shared_table_bytes = False
        if module == "havok_shared_patches":
            comparison = json.loads((verification_dir / "shared-bank-behavior.json").read_bytes())
            matches_shared_table_bytes = (
                behavior.get("native_launches", 0) > 0
                and behavior["original"] == behavior["rebuilt"] == comparison["expected_hex"] == comparison["actual_hex"]
            )
        if not (matches_original_table_bytes or matches_shared_table_bytes) and behavior.get("native_matches_emulation") is not True and not (
            behavior.get("native_launches", 0) > 0
            and (behavior.get("first_divergent_launch", -1) is None
                 or (module in ("policy_wrapper_handoff", "wrapper_checkpoint", "runtime_profile_handoff", "dxgi_adapter_continuation", "package_core", "frontend_bootstrap", "frontend_type_ranges", "frontend_resource_prefix", "installed_overlay_provider", "secure_profile_prelude")
                     and (behavior.get("first_difference", -1) is None
                          or behavior.get("first_different_byte", -1) is None)))
            and behavior.get("original") == behavior.get("rebuilt") and behavior.get("original") is not None
        ):
            raise ValueError(f"{module} has no matching native behavior report")
        if binary_hash is None:
            binary_hash = manifest["image_sha256"]
        if manifest["image_sha256"] != binary_hash:
            raise ValueError(f"{module} was recovered from a different image")
        manifests[module] = manifest
        source_dirs.append((module, source, sources, manifest_path, behavior_path))

    if game_entry_prefix is not None:
        recovered = manifests["game_entry_prefix"]
        predecessors = {
            module: digest(manifest) for module, _, _, manifest, _ in source_dirs
            if module in ("c_runtime", "cpp_runtime", "game_entry")
        }
        names = next(files for module, _, files in modules if module == "game_entry_prefix")
        native = json.loads((game_entry_prefix.parent / "batch-report.json").read_bytes())
        if (recovered["schema"] != "win2win.game-entry-prefix.v1" or
                recovered["predecessor_sha256"] != predecessors or
                tuple(recovered["production_sources"]) != names or
                recovered["graph_pins"] != native["pinned_graph"] or
                recovered["game_entry_va"] != manifests["game_entry"]["game_entry_va"] or
                recovered["crt_call_va"] != manifests["game_entry"]["game_call_va"] or
                recovered["cleanup_bytes"] != 16 or not native["batch_passed"] or not native["pinned_graph_preserved"] or
                any(digest(game_entry_prefix / "source" / name) != recovered["sources_sha256"][name] for name in names)):
            raise ValueError("game entry prefix differs from the verified CRT handoff or native receipt")

    if game_runtime_settings is not None:
        recovered = manifests["game_runtime_settings"]
        earlier_manifest = game_entry_prefix / "source/game-entry-prefix-manifest.json"
        names = next(files for module, _, files in modules if module == "game_runtime_settings")
        native = json.loads((game_runtime_settings.parent / "batch-report.json").read_bytes())
        if (recovered["schema"] != "win2win.owned-runtime-handoff.v1" or
                recovered["previous_receipts"]["game-entry-prefix-manifest.json"] != digest(earlier_manifest) or
                recovered["graph_pins"] != native["pinned_graph"] or recovered["link_stop"] != 0x570410 or
                recovered["settings_ranges"] != [0x1570fa8, 0x1570fb4] or
                tuple(recovered["production_runtime_sources"]) != names or
                not native["batch_passed"] or not native["pinned_graph_preserved"] or
                any(digest(game_runtime_settings / "source" / name) != recovered["sources_sha256"][name] for name in names)):
            raise ValueError("runtime settings differs from the verified owned game prefix or pinned native handoff")

    # Only a consecutive ordered prefix can run before the checkpoint.
    # Isolated copy verification does not authorize crossing an earlier gap.
    slots = manifests["cpp_runtime"]["ordered_slots"]
    prefix = []
    extra = []
    if platform is not None:
        recovered = manifests["platform"]
        extra.append((recovered["entry_va"], recovered["init_slot_va"]))
    if lifetime is not None:
        recovered = manifests["lifetime"]
        if recovered["platform_predecessor_va"] != extra[0][0]:
            raise ValueError("lifetime initializer was verified after a different platform initializer")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if shared_manager is not None:
        recovered = manifests["shared_manager"]
        if recovered["lifetime_predecessor_va"] != extra[-1][0]:
            raise ValueError("shared manager was verified after a different lifetime initializer")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if clock is not None:
        recovered = manifests["clock"]
        if recovered["manager_predecessor_va"] != extra[-1][0]:
            raise ValueError("clock calibration was verified after a different shared manager")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if objects is not None:
        recovered = manifests["objects"]
        if recovered["clock_predecessor_va"] != extra[-1][0]:
            raise ValueError("objects were verified after a different clock initializer")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if lookups is not None:
        recovered = manifests["lookups"]
        if recovered["objects_predecessor_va"] != extra[-1][0]:
            raise ValueError("lookups were verified after different object constructors")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if pool is not None:
        recovered = manifests["pool"]
        if recovered["lookups_predecessor_va"] != extra[-1][0]:
            raise ValueError("pool was verified after different lookup initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if buckets is not None:
        recovered = manifests["buckets"]
        if recovered["pool_predecessor_va"] != extra[-1][0]:
            raise ValueError("buckets were verified after different pool initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if resources is not None:
        recovered = manifests["resources"]
        if recovered["buckets_predecessor_va"] != extra[-1][0]:
            raise ValueError("resources were verified after different bucket initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    registry_lock_index = 0
    if registry is not None:
        recovered = manifests["registry"]
        if recovered["resources_predecessor_va"] != extra[-1][0]:
            raise ValueError("registry was verified after different resource initializers")
        registry_lock_index = recovered["lock_wrapper_index"]
        resource_range = manifests["resources"]["lock_wrappers"]
        if not 0 <= registry_lock_index < len(resource_range) or resource_range[registry_lock_index] != recovered["lock"]:
            raise ValueError("registry lock binding differs from the verified resource wrapper")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if composite is not None:
        recovered = manifests["composite"]
        if recovered["registry_predecessor_va"] != extra[-1][0]:
            raise ValueError("composite was verified after different registry initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if copy_registry is not None:
        recovered = manifests["copy_registry"]
        if recovered["composite_predecessor_va"] != extra[-1][0]:
            raise ValueError("copy registry was verified after different composite initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if release_crc is not None:
        recovered = manifests["release_crc"]
        if recovered["copy_registry_predecessor_va"] != extra[-1][0]:
            raise ValueError("release/CRC was verified after different copy registry initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if image_buffer is not None:
        recovered = manifests["image_buffer"]
        if recovered["release_crc_predecessor_va"] != extra[-1][0]:
            raise ValueError("image buffer was verified after different release/CRC initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if config_resource is not None:
        recovered = manifests["config_resource"]
        if recovered["image_buffer_predecessor_va"] != extra[-1][0]:
            raise ValueError("configuration was verified after different image buffer initializers")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if tree_pool is not None:
        recovered = manifests["tree_pool"]
        if recovered["config_predecessor_va"] != extra[-1][0]:
            raise ValueError("tree pool was verified after a different configuration initializer")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    record_lock_index, record_empty_count = 0, 0
    if record_pool is not None:
        recovered = manifests["record_pool"]
        if recovered["tree_pool_predecessor_va"] != extra[-1][0]:
            raise ValueError("record pool was verified after a different tree pool initializer")
        record_lock_index, record_empty_count = recovered["lock_wrapper_index"], recovered["empty_count"]
        resource_range = manifests["resources"]["lock_wrappers"]
        if not 0 <= record_lock_index < len(resource_range) or resource_range[record_lock_index] != recovered["lock"]:
            raise ValueError("record pool lock binding differs from the verified resource wrapper")
        if record_empty_count != len(recovered["ordered_slots"]) - 2:
            raise ValueError("record pool callback count differs from the ordered evidence")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if registry_variants is not None:
        recovered = manifests["registry_variants"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("registry variants were verified after different record pool initializers")
        registry_sources = ("registry_initializers.cpp", "registry_initializers.hpp")
        if recovered["registry_source_sha256"] != {name: digest(registry / "source" / name) for name in registry_sources}:
            raise ValueError("registry variants were verified with a different base constructor")
        if len(recovered["ordered_slots"]) != 4 or len(recovered["rows"]) != 4:
            raise ValueError("checkpoint expects four verified registry variant slots")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    derived_locks = [0, 0]
    if derived_registry is not None:
        recovered = manifests["derived_registry"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("derived registry was verified after different registry variants")
        sources = {name: digest(directory / "source" / name) for directory, prefix_name in
                   ((resources, "resource_initializers"), (registry, "registry_initializers"))
                   for name in (prefix_name + ".cpp", prefix_name + ".hpp")}
        if recovered["source_dependencies_sha256"] != sources:
            raise ValueError("derived registry was verified with different resource or registry sources")
        derived_locks = [row["index"] for row in recovered["locks"]]
        wrappers = manifests["resources"]["lock_wrappers"]
        if len(derived_locks) != 2 or len(recovered["ordered_slots"]) != 3 or any(
                not 0 <= row["index"] < len(wrappers) or wrappers[row["index"]] != row["binding"]
                for row in recovered["locks"]):
            raise ValueError("derived registry lock bindings or slot count differ")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    reserve_bytes = 0
    if startup_reserve_pool is not None:
        recovered = manifests["startup_reserve_pool"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("startup reserve pool was verified after a different initializer")
        if len(recovered["ordered_slots"]) != 2:
            raise ValueError("startup reserve pool requires the reserve and cleanup registration slots")
        reserve_bytes = recovered["requested_bytes"]
        if not isinstance(reserve_bytes, int) or not 16 <= reserve_bytes <= 0xffffffff:
            raise ValueError("invalid startup reserve allocation request")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    prime_bucket_request = 0
    if prime_bucket_table is not None:
        recovered = manifests["prime_bucket_table"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("prime bucket table was verified after a different initializer")
        prime_bucket_request = recovered["requested_buckets"]
        if (len(recovered["ordered_slots"]) != 1 or recovered["load_factor"] != 1.0 or
                not 0 < prime_bucket_request <= 0xffffffff):
            raise ValueError("invalid prime bucket startup parameters")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    inline_registry_slot_count = 0
    if inline_registry is not None:
        recovered = manifests["inline_registry"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("inline registry wrappers were verified after a different initializer")
        base_sources = ("registry_initializers.cpp", "registry_initializers.hpp")
        if recovered["registry_source_sha256"] != {name: digest(registry / "source" / name) for name in base_sources}:
            raise ValueError("inline registry wrappers were verified with a different registry base")
        inline_registry_slot_count = len(recovered["ordered_slots"])
        if not 0 < inline_registry_slot_count <= 32 or len(recovered["rows"]) != inline_registry_slot_count:
            raise ValueError("invalid inline registry slot count")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    x87_lock_index, x87_tls_index, x87_tls_skip = 0, 0, 1
    x87_scale_bits, x87_reciprocal_bits = 0, 0
    if x87_lifecycle is not None:
        recovered = manifests["x87_lifecycle"]
        predecessor = recovered["predecessor"]
        if (predecessor["target_va"], predecessor["slot_va"]) != extra[-1]:
            raise ValueError("x87 lifecycle was verified after a different initializer")
        dependencies = ("resource_initializers.cpp", "resource_initializers.hpp")
        if recovered["resource_source_sha256"] != {name: digest(resources / "source" / name) for name in dependencies}:
            raise ValueError("x87 lifecycle was verified with different resource sources")
        x87_lock_index = recovered["lock_index"]
        wrappers = manifests["resources"]["lock_wrappers"]
        if (len(recovered["ordered_slots"]) != 5 or not 0 <= x87_lock_index < len(wrappers) or
                wrappers[x87_lock_index] != recovered["lock_binding"]):
            raise ValueError("x87 lifecycle slots or lock binding differ")
        x87_tls_index, x87_tls_skip = recovered["initial_tls_index"], recovered["initial_tls_skip"]
        x87_scale_bits, x87_reciprocal_bits = recovered["initial_float_bits"]
        if x87_tls_skip not in (0, 1) or any(not 0 <= value <= 0xffffffff for value in
                                            (x87_tls_index, x87_scale_bits, x87_reciprocal_bits)):
            raise ValueError("invalid x87 startup values")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    value_factory_slot_count = 0
    external_factory_owners = []
    if value_factory_registry is not None:
        recovered = manifests["value_factory_registry"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("value factory registry was verified after a different initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (registry, "registry_initializers"), (resources, "resource_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("value factory registry was verified with different shared sources")
        value_factory_slot_count = len(recovered["rows"])
        if not value_factory_slot_count or len(recovered["ordered_slots"]) != value_factory_slot_count + 1:
            raise ValueError("value factory registry slot count differs")
        external_factory_owners = recovered["outside_owners"]
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    triplet_output_bits = [0] * 12
    if startup_triplets is not None:
        recovered = manifests["startup_triplets"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 4:
            raise ValueError("startup triplets do not follow the verified value factory registry")
        triplet_output_bits = recovered["initial_output_bits"]
        if len(triplet_output_bits) != 12 or not all(0 <= bits <= 0xffffffff for bits in triplet_output_bits):
            raise ValueError("invalid startup triplet output bits")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    base_registry_cleanup_count = 0
    prior_base_group_owner_indices = []
    if base_registry_group is not None:
        recovered = manifests["base_registry_group"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or (
                len(recovered["ordered_slots"]) != len(recovered["rows"]) + 2):
            raise ValueError("base registry group does not follow the verified triplets")
        dependencies = {name: digest(registry / "source" / name)
                        for name in ("registry_initializers.cpp", "registry_initializers.hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("base registry group was verified with different registry sources")
        known_members = {entry["receiver"]: index for index, entry in
                         enumerate(manifests["copy_registry"]["ordered_bindings"])}
        prior_base_group_owner_indices = [known_members.get(address, -1) for address in recovered["external_owners"]]
        base_registry_cleanup_count = len(recovered["rows"]) + 1
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    lock_cleanup_steps = 0
    if lock_cleanup_startup is not None:
        recovered = manifests["lock_cleanup_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("lock cleanup startup group follows a different initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (resources, "resource_initializers"), (release_crc, "release_crc_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("lock cleanup startup group was verified with different lock or range sources")
        lock_cleanup_steps = len(recovered["ordered_slots"])
        if lock_cleanup_steps != len(recovered["steps"]):
            raise ValueError("lock cleanup step count differs from the original initializer table")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    binding_range_cleanup_count = 0
    if binding_range_startup is not None:
        recovered = manifests["binding_range_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("binding-range startup follows a different initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (image_buffer, "image_buffer_initializers"), (release_crc, "release_crc_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("binding-range startup used different publication or range support")
        binding_range_cleanup_count = len(recovered["ranges"])
        if len(recovered["ordered_slots"]) != binding_range_cleanup_count + 1:
            raise ValueError("binding-range cleanup count differs from initializer table")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    mixed_frontier_cleanup_count = 0
    if mixed_frontier_startup is not None:
        recovered = manifests["mixed_frontier_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("mixed startup group follows a different initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (resources, "resource_initializers"),
            (startup_triplets, "startup_triplets"), (registry, "registry_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("mixed startup group used different registered supporting sources")
        mixed_frontier_cleanup_count = len(recovered["cleanup"])
        if len(recovered["ordered_slots"]) != mixed_frontier_cleanup_count + 1:
            raise ValueError("mixed startup cleanup count differs from the initializer table")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    reset_tree_cleanup_count = 0
    if reset_tree_startup is not None:
        recovered = manifests["reset_tree_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("reset-tree startup group follows a different verified initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (binding_range_startup, "binding_range_startup"), (resources, "resource_initializers"),
            (release_crc, "release_crc_initializers"), (image_buffer, "image_buffer_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("reset-tree startup group used different support sources")
        reset_tree_cleanup_count = len(recovered["callbacks"])
        if len(recovered["ordered_slots"]) != reset_tree_cleanup_count + 1:
            raise ValueError("reset-tree cleanup count differs from the original table")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    paired_pool_cleanup_count = 0
    if paired_pool_startup is not None:
        recovered = manifests["paired_pool_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("paired pools follow a different verified initializer")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (tree_pool, "tree_pool_initializers"), (base_registry_group, "base_registry_group"),
            (registry, "registry_initializers")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("paired pools used different verified source dependencies")
        paired_pool_cleanup_count = len(recovered["callbacks"])
        if len(recovered["ordered_slots"]) != paired_pool_cleanup_count:
            raise ValueError("paired pool cleanup count differs from the original table")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    registry_math_cleanup_count = 0
    registry_math_outputs = [0] * 24
    if registry_math_startup is not None:
        recovered = manifests["registry_math_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("registry math group does not follow the paired pool group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (startup_triplets, "startup_triplets"), (base_registry_group, "base_registry_group"),
            (registry, "registry_initializers")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("registry math used different verified source dependencies")
        registry_math_cleanup_count = len(recovered["cleanup"])
        registry_math_outputs = [word for row in recovered["initial_output_bits"] for word in row]
        if len(registry_math_outputs) != 24 or not all(0 <= word <= 0xffffffff for word in registry_math_outputs):
            raise ValueError("invalid registry math outputs")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if owned_cell_startup is not None:
        recovered = manifests["owned_cell_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 1:
            raise ValueError("owned-cell registration does not follow the verified registry math group")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if composite_manager_startup is not None:
        recovered = manifests["composite_manager_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 1:
            raise ValueError("composite manager does not follow the verified owned-cell slot")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    ordered_lock_registry_cleanup_count = 0
    if ordered_lock_registry_startup is not None:
        recovered = manifests["ordered_lock_registry_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("lock and registry startup does not follow the verified composite manager")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (resources, "resource_initializers")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("lock and registry startup used different verified support")
        ordered_lock_registry_cleanup_count = len(recovered["ordered_slots"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    triplet_registry_cleanup_count = 0
    if triplet_registry_startup is not None:
        recovered = manifests["triplet_registry_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("triplet and registry group does not follow the verified lock and registry group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (startup_triplets, "startup_triplets")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("triplet and registry group used different verified support")
        triplet_registry_cleanup_count = len(recovered["rows"]) - recovered["seed_count"]
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    pointer_registry_cleanup_count = 0
    if pointer_registry_startup is not None:
        recovered = manifests["pointer_registry_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("pointer and registry group does not follow the verified triplet and registry group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (value_factory_registry, "value_factory_registry")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("pointer registry replay used different verified support")
        if (recovered["prior_pool_member_va"] != manifests["paired_pool_startup"]["registry"]["receiver_va"] or
                recovered["prior_math_owner_va"] != manifests["registry_math_startup"]["registry"][1]["owner_va"]):
            raise ValueError("pointer registry aliases do not match earlier startup bindings")
        pointer_registry_cleanup_count = len(recovered["ordered_slots"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    mixed_pool_registry_cleanup_count = 0
    if mixed_pool_registry_startup is not None:
        recovered = manifests["mixed_pool_registry_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("mixed-pool registry group does not follow the verified pointer registry group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (tree_pool, "tree_pool_initializers"), (resources, "resource_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("mixed-pool registry replay used different verified support")
        mixed_pool_registry_cleanup_count = len(recovered["ordered_slots"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if reference_timer_startup is not None:
        recovered = manifests["reference_timer_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 4:
            raise ValueError("reference and timer startup does not follow the verified mixed-pool registry group")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    scalar_registry_cleanup_count = 0
    if scalar_registry_startup is not None:
        recovered = manifests["scalar_registry_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1]:
            raise ValueError("scalar and registry startup does not follow the verified reference and timer group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (startup_triplets, "startup_triplets")) for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("scalar registry replay used different verified support")
        scalar_registry_cleanup_count = sum(recovered["registry_counts"]) + 3
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    vc80_string_cleanup_count = 0
    if vc80_string_startup is not None:
        recovered = manifests["vc80_string_startup"]
        previous = recovered["predecessor"]
        if (previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 36:
            raise ValueError("VC80 string group does not follow the verified scalar and registry group")
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (resources, "resource_initializers"), (startup_triplets, "startup_triplets"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if recovered["source_dependencies_sha256"] != dependencies:
            raise ValueError("VC80 string replay used different verified support")
        vc80_string_cleanup_count = len(recovered["callbacks"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if repeat_composite_startup is not None:
        recovered = manifests["repeat_composite_startup"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(composite / "source" / name)
                        for name in ("composite_initializers.cpp", "composite_initializers.hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 3 or recovered["source_dependencies_sha256"] != dependencies):
            raise ValueError("repeated composite startup does not match the ordered checkpoint or shared source")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    registry_before_lock_wrapper = 0
    if registry_before_lock_startup is not None:
        recovered = manifests["registry_before_lock_startup"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (base_registry_group, "base_registry_group"), (registry, "registry_initializers"),
            (resources, "resource_initializers")) for name in (stem + ".cpp", stem + ".hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 2 or
                recovered["external_owners"] != [0x1c10ec4] or recovered["source_dependencies_sha256"] != dependencies):
            raise ValueError("registry and lock replay does not match the checkpoint or shared source")
        registry_before_lock_wrapper = recovered["lock_wrapper_index"]
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    settings_registry_cleanup_count = 0
    if settings_registry_startup is not None:
        recovered = manifests["settings_registry_startup"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 8):
            raise ValueError("settings registry does not follow the verified registry and lock block")
        sources = next(files for module, _, files in modules if module == "settings_registry_startup")
        if {name: digest(settings_registry_startup / "source" / name) for name in sources} != recovered["sources_sha256"]:
            raise ValueError("settings registry sources differ from the verified inputs")
        settings_registry_cleanup_count = len(recovered["ordered_slots"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    string_cleanup_count = 0
    if string_cleanup_startup is not None:
        recovered = manifests["string_cleanup_startup"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (registry, "registry_initializers"), (release_crc, "release_crc_initializers"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 13 or
                recovered["source_dependencies_sha256"] != dependencies):
            raise ValueError("string cleanup replay does not follow the settings block or uses different shared helpers")
        string_cleanup_count = len(recovered["callbacks"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    registry_triplet_frontier_cleanup_count = 0
    if registry_triplet_frontier is not None:
        recovered = manifests["registry_triplet_frontier"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (registry, "registry_initializers"), (startup_triplets, "startup_triplets"))
            for name in (stem + ".cpp", stem + ".hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 41 or
                recovered["source_dependencies_sha256"] != dependencies):
            raise ValueError("registry triplet frontier does not follow the verified string cleanup group")
        registry_triplet_frontier_cleanup_count = recovered["registry_count"] + len(recovered["cleanup_cells"])
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if game_soot_startup is not None:
        recovered = manifests["game_soot_startup"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 4):
            raise ValueError("GameSootSettings does not follow the verified registry triplet frontier")
        names = next(files for module, _, files in modules if module == "game_soot_startup")
        if {name: digest(game_soot_startup / "source" / name) for name in names} != recovered["sources_sha256"]:
            raise ValueError("GameSootSettings sources differ from their verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if event_handoff is not None:
        recovered = manifests["event_handoff"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 1 or
                recovered["tls_index_va"] != manifests["platform"]["globals"]["tls2"]["va"]):
            raise ValueError("event startup does not match the verified startup order or platform TLS slot")
        names = next(files for module, _, files in modules if module == "event_handoff")
        if {name: digest(event_handoff / "source" / name) for name in names} != recovered["sources_sha256"]:
            raise ValueError("event startup sources differ from the verified lifecycle")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if owned_settings_triple is not None:
        recovered = manifests["owned_settings_triple"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (string_cleanup_startup, "string_cleanup_startup"), (registry, "registry_initializers"),
            (release_crc, "release_crc_initializers")) for name in (stem + ".cpp", stem + ".hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 1 or
                recovered["source_dependencies_sha256"] != dependencies):
            raise ValueError("owned settings triple uses different startup order or range support")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if event_adjacent_registry is not None:
        recovered = manifests["event_adjacent_registry"]
        previous = recovered["predecessor"]
        dependencies = {name: digest(directory / "source" / name) for directory, stem in (
            (startup_triplets, "startup_triplets"), (registry, "registry_initializers"),
            (base_registry_group, "base_registry_group")) for name in (stem + ".cpp", stem + ".hpp")}
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 6 or
                recovered["source_dependencies_sha256"] != dependencies or
                digest(event_adjacent_registry / "source" / "event_adjacent_registry_bindings.hpp") !=
                recovered["bindings_sha256"]):
            raise ValueError("adjacent event startup uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if following_pool_startup is not None:
        recovered = manifests["following_pool_startup"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 4 or
                {name: digest(following_pool_startup / "source" / name) for name in
                 next(files for module, _, files in modules if module == "following_pool_startup")}
                != recovered["sources_sha256"]):
            raise ValueError("following-pool-startup uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if following_base_rows is not None:
        recovered = manifests["following_base_rows"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 8 or
                {name: digest(directory / "source" / name) for directory, stem in (
                    (base_registry_group, "base_registry_group"), (registry, "registry_initializers"))
                 for name in (stem + ".cpp", stem + ".hpp")} != recovered["source_dependencies_sha256"] or
                digest(following_base_rows / "source" / "following_base_rows_bindings.hpp") != recovered["bindings_sha256"]):
            raise ValueError("following-base-rows uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if small_startup_pool is not None:
        recovered = manifests["small_startup_pool"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 1):
            raise ValueError("small-startup-pool uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if post_small_pool is not None:
        recovered = manifests["post_small_pool"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 38 or
                recovered["source_dependencies_sha256"] != manifests["event_adjacent_registry"]["source_dependencies_sha256"] or
                digest(post_small_pool / "source" / "post_small_pool_bindings.hpp") != recovered["bindings_sha256"]):
            raise ValueError("post-small-pool uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if post_cleanup_registry is not None:
        recovered = manifests["post_cleanup_registry"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 21 or
                recovered["source_dependencies_sha256"] != manifests["post_small_pool"]["source_dependencies_sha256"] or
                digest(post_cleanup_registry / "source" / "post_cleanup_registry_bindings.hpp") !=
                recovered["bindings_sha256"]):
            raise ValueError("post-cleanup registry uses different startup order or verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if deferred_registry_factory is not None:
        recovered = manifests["deferred_registry_factory"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("deferred-registry-factory was verified against a different full graph")
        for name in ("deferred_registry_factories.cpp", "deferred_registry_factories.hpp",
                     "deferred_registry_factory_bindings.hpp"):
            if digest(deferred_registry_factory / "source" / name) != recovered["sources_sha256"][name]:
                raise ValueError("deferred factory sources differ from the verified callable component")
    if fallback_string_tree is not None:
        recovered = manifests["fallback_string_tree"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("fallback-string-tree was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 2):
            raise ValueError("fallback-string-tree does not match the verified startup order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if nonlinear_registry is not None:
        recovered = manifests["nonlinear_registry"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("nonlinear-registry was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 4):
            raise ValueError("nonlinear-registry does not match the verified startup order")
        if digest(nonlinear_registry / "source" / "nonlinear_registry_bindings.hpp") != recovered["bindings_sha256"]:
            raise ValueError("nonlinear-registry uses different verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if late_registry_vector is not None:
        recovered = manifests["late_registry_vector"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("late-registry-vector was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 28):
            raise ValueError("late-registry-vector does not match the verified startup order")
        if digest(late_registry_vector / "source" / "late_registry_vector_bindings.hpp") != recovered["bindings_sha256"]:
            raise ValueError("late-registry-vector uses different verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if token_list_startup is not None:
        recovered = manifests["token_list_startup"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("token-list-startup was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 1):
            raise ValueError("token-list-startup does not match the verified startup order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if after_list_registry is not None:
        recovered = manifests["after_list_registry"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("after-list-registry was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 13):
            raise ValueError("after-list-registry does not match the verified startup order")
        if digest(after_list_registry / "source" / "after_list_registry_bindings.hpp") != recovered["bindings_sha256"]:
            raise ValueError("after-list-registry uses different verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if simd_defaults_startup is not None:
        recovered = manifests["simd_defaults_startup"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("simd-defaults-startup was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 2):
            raise ValueError("simd-defaults-startup does not match the verified startup order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if after_simd_registry is not None:
        recovered = manifests["after_simd_registry"]
        if recovered["graph_pins"] != manifests["post_cleanup_registry"]["graph_pins"]:
            raise ValueError("after-simd-registry was verified against a different full graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 15):
            raise ValueError("after-simd-registry does not match the verified startup order")
        if digest(after_simd_registry / "source" / "after_simd_registry_bindings.hpp") != recovered["bindings_sha256"]:
            raise ValueError("after-simd-registry uses different verified bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    between_bindings = ""
    if release_cell_startup is not None:
        cell = manifests["release_cell_startup"]
        first = manifests["between_release_first"]
        second = manifests["between_release_second"]
        later = manifests["after_release_registry"]
        pinned = manifests["after_simd_registry"]["graph_pins"]
        if (any(part["graph_pins"] != pinned for part in (cell, first, second, later)) or
                first["segment"] != "first" or second["segment"] != "second" or
                [len(cell["ordered_slots"]), len(first["ordered_slots"]), len(second["ordered_slots"]),
                 len(later["ordered_slots"])] != [5, 3, 3, 68] or
                digest(after_release_registry / "source/after_release_registry_bindings.hpp") != later["bindings_sha256"]):
            raise ValueError("interleaved release evidence differs from the verified graph or bindings")
        for manifest, directory in ((first, between_release_first), (second, between_release_second)):
            if digest(directory / "source/between_release_registry_bindings.hpp") != manifest["bindings_sha256"]:
                raise ValueError("interleaved registry bindings differ from the verified segment")
        extend_interleaved_order(extra, slots, (cell, first, second, later))
        rows = [row for part in (first, second) for row in part["registry_rows"]]
        body = "".join(f"    {{{row['receiver_va']:#x}u, {row['owner_va']:#x}u, "
                       f"{row.get('zero_tail_words', 0)}u}},\n" for row in rows)
        between_bindings = (
            "#pragma once\n#include <windows.h>\n"
            "struct Win2WinBetweenReleaseRow { DWORD receiver, owner; unsigned cleared_words; };\n"
            "constexpr Win2WinBetweenReleaseRow between_release_rows[]{\n" + body + "};\n"
            f"constexpr unsigned between_release_second_index = {len(first['registry_rows'])}u;\n"
        )
    if collision_startup is not None:
        recovered = manifests["collision_startup"]
        bridge = manifests["before_collision_registry"]
        pinned = manifests["after_simd_registry"]["graph_pins"]
        if (recovered["graph_pins"] != pinned or bridge["graph_pins"] != pinned or
                len(recovered["ordered_slots"]) != 6 or len(bridge["ordered_slots"]) != 5 or
                digest(before_collision_registry / "source/before_collision_registry_bindings.hpp") !=
                bridge["bindings_sha256"]):
            raise ValueError("collision startup evidence differs from the verified graph or bindings")
        extend_interleaved_order(extra, slots, (recovered, bridge))
    if havok_reflection is not None:
        recovered = manifests["havok_reflection"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 2 or
                recovered["graph_pins"] != manifests["after_simd_registry"]["graph_pins"] or
                digest(havok_reflection / "source/havok_reflection_bindings.hpp") != recovered["bindings_sha256"]):
            raise ValueError("Havok reflection differs from the verified original order or bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if registry_bound_factory is not None:
        recovered = manifests["registry_bound_factory"]
        shared = manifests["deferred_registry_factory"]
        if (recovered["graph_pins"] != shared["graph_pins"] or
                any(recovered["sources_sha256"][name] != shared["sources_sha256"][name]
                    for name in ("deferred_registry_factories.cpp", "deferred_registry_factories.hpp")) or
                digest(registry_bound_factory / "source/registry_bound_factory_bindings.hpp") !=
                recovered["sources_sha256"]["registry_bound_factory_bindings.hpp"]):
            raise ValueError("registry-bound factories differ from the verified shared code or aliases")
    if havok_reflection_mixed is not None:
        recovered = manifests["havok_reflection_mixed"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("havok-reflection-mixed was verified against a different pinned graph")
        previous = recovered["predecessor"]
        saved = manifests["havok_reflection"]
        rows = [(row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"]]
        first_two = [(row["target_va"], row["slot_va"]) for row in saved["ordered_slots"]]
        if ((previous["target_va"], previous["slot_va"]) != extra[-3] or len(rows) != 16 or
                rows[:2] != first_two or first_two != extra[-2:] or
                digest(havok_reflection_mixed / "source/havok_reflection_bindings.hpp") != saved["bindings_sha256"] or
                digest(havok_reflection_mixed / "source/havok_reflection_mixed_bindings.hpp") != recovered["bindings_sha256"]):
            raise ValueError("mixed Havok evidence differs from the previously verified first two descriptors")
        extra.extend(rows[2:])
    if startup_pools_tls is not None:
        recovered = manifests["startup_pools_tls"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("startup-pools-tls was verified against a different pinned graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 4):
            raise ValueError("startup-pools-tls violates original initializer order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if tail_startup_lock is not None:
        recovered = manifests["tail_startup_lock"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("tail-startup-lock was verified against a different pinned graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 1):
            raise ValueError("tail-startup-lock violates original initializer order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if havok_reflection_late is not None:
        recovered = manifests["havok_reflection_late"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("havok-reflection-late was verified against a different pinned graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 3):
            raise ValueError("havok-reflection-late violates original initializer order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
        if digest(havok_reflection_late / "source/havok_reflection_late_bindings.hpp") != recovered["bindings_sha256"]:
            raise ValueError("later Havok bindings differ from the verified data")
    if tail_token_records is not None:
        recovered = manifests["tail_token_records"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("tail-token-records was verified against a different pinned graph")
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 4):
            raise ValueError("tail-token-records violates original initializer order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if late_deferred_registry_factory is not None:
        recovered = manifests["late_deferred_registry_factory"]
        if recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"]:
            raise ValueError("late-deferred-registry-factory was verified against a different pinned graph")
        common_factories = manifests["deferred_registry_factory"]["sources_sha256"]
        if (any(recovered["sources_sha256"][name] != common_factories[name]
                for name in ("deferred_registry_factories.cpp", "deferred_registry_factories.hpp")) or
                digest(late_deferred_registry_factory / "source/late_deferred_registry_factory_bindings.hpp") !=
                recovered["sources_sha256"]["late_deferred_registry_factory_bindings.hpp"]):
            raise ValueError("later factory bindings or shared code differ from verified sources")
    if shared_config_factory is not None:
        recovered = manifests["shared_config_factory"]
        original = manifests["deferred_registry_factory"]
        if (recovered["graph_pins"] != original["graph_pins"] or
                any(recovered["sources_sha256"][name] != original["sources_sha256"][name]
                    for name in ("deferred_registry_factories.cpp", "deferred_registry_factories.hpp")) or
                digest(shared_config_factory / "source/shared_config_factory_bindings.hpp") !=
                recovered["sources_sha256"]["shared_config_factory_bindings.hpp"]):
            raise ValueError("configuration factory source or bindings differ from verified evidence")
    if final_startup_scalars is not None:
        scalar = manifests["final_startup_scalars"]
        bridge = manifests["between_lock_registry"]
        registry = manifests["post_scalar_lock_registry"]
        pinned = manifests["tail_token_records"]["graph_pins"]
        if (any(part["graph_pins"] != pinned for part in (scalar, bridge, registry)) or
                [len(part["ordered_slots"]) for part in (scalar, bridge, registry)] != [4, 1, 79] or
                digest(between_lock_registry / "source/between_lock_registry_bindings.hpp") != bridge["bindings_sha256"] or
                digest(post_scalar_lock_registry / "source/post_scalar_lock_registry_bindings.hpp") !=
                registry["bindings_sha256"]):
            raise ValueError("scalar or registry startup differs from verified evidence")
        extend_interleaved_order(extra, slots, (scalar, bridge, registry))
    if havok_member_lookup is not None:
        recovered = manifests["havok_member_lookup"]
        if (recovered["graph_pins"] != manifests["havok_reflection"]["graph_pins"] or
                recovered["class_count"] != 11 or
                digest(havok_member_lookup / "source/havok_members_data.hpp") != recovered["data_sha256"] or
                any(digest(havok_member_lookup / "source" / name) != recovered["sources_sha256"][name]
                    for name in ("havok_members.cpp", "havok_members.hpp"))):
            raise ValueError("Havok member lookup sources or data differ from the verified native fixture")
    for key, directory in (("alternate_text_factory", alternate_text_factory), ("nested_text_factory", nested_text_factory)):
        if directory is not None:
            recovered = manifests[key]
            common_factories = manifests["deferred_registry_factory"]
            bindings = key + "_bindings.hpp"
            if (recovered["graph_pins"] != common_factories["graph_pins"] or
                    any(recovered["sources_sha256"][name] != common_factories["sources_sha256"][name]
                        for name in ("deferred_registry_factories.cpp", "deferred_registry_factories.hpp")) or
                    digest(directory / "source" / bindings) != recovered["sources_sha256"][bindings]):
                raise ValueError(f"{key} differs from verified sources or graph")
    if startup_records_modes is not None:
        recovered = manifests["startup_records_modes"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 3 or
                recovered["graph_pins"] != manifests["post_scalar_lock_registry"]["graph_pins"]):
            raise ValueError("record and mode startup differs from the verified original sequence")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if post_three_slot_registry is not None:
        before = manifests["post_scalar_lock_registry"]
        after = manifests["post_three_slot_registry"]
        combined = manifests["shared_live_registry"]
        previous = after["predecessor"]
        gap = [row["target_va"] for row in manifests["startup_records_modes"]["ordered_slots"]]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(after["ordered_slots"]) != 813 or
                after["graph_pins"] != before["graph_pins"] or combined["graph_pins"] != before["graph_pins"] or
                combined["independent_slots"] != before["ordered_slots"] + after["ordered_slots"] or
                combined["registry_rows"] != before["registry_rows"] + after["registry_rows"] or
                combined["gap_targets"] != gap or combined["next_initializer"] != after["next_initializer"] or
                combined["future_receiver_targets"] != after["future_receiver_targets"] or
                digest(post_three_slot_registry / "source/large_registry_cohort_bindings.hpp") !=
                after["bindings_sha256"]):
            raise ValueError("the large registry cohort differs from its ordered and shared live-state evidence")
        extra.extend((row["target_va"], row["slot_va"]) for row in after["ordered_slots"])
    if late_startup_token_lock is not None:
        token = manifests["late_startup_token_lock"]
        first = manifests["post_6330_registry"]
        second = manifests["post_6570_registry"]
        combined = manifests["shared_post_6570_registry"]
        earlier = manifests["post_scalar_lock_registry"], manifests["post_three_slot_registry"]
        registry_runs = (*earlier, first, second)
        gap = [row["target_va"] for part in (manifests["startup_records_modes"], token) for row in part["ordered_slots"]]
        pinned = earlier[0]["graph_pins"]
        if (any(part["graph_pins"] != pinned for part in (*registry_runs, token, combined)) or
                [len(part["ordered_slots"]) for part in (token, first, second)] != [4, 52, 20] or
                token["spin_count"] != 4000 or token["compiled_lock_wrapper_index"] != 22 or
                combined["gap_targets"] != gap or combined["next_initializer"] != second["next_initializer"] or
                combined["independent_slots"] != [row for part in registry_runs for row in part["ordered_slots"]] or
                combined["registry_rows"] != [row for part in registry_runs for row in part["registry_rows"]] or
                combined["future_receiver_targets"] != second["future_receiver_targets"] or
                digest(post_6330_registry / "source/post_6330_registry_bindings.hpp") != first["bindings_sha256"] or
                digest(post_6570_registry / "source/post_6570_registry_bindings.hpp") != second["bindings_sha256"]):
            raise ValueError("late startup slots or registry rows differ from the joint live-state evidence")
        live = combined["resolved_receiver_targets"].get(str(0x1c07b7c))
        if (not live or live["initializer_va"] != 0x13dc6c0 or live["prior_children"] != [0x1c01718, 0x1c01da0] or
                live["prior_children_replayed"] is not True or str(0x1c07b7c) in combined["future_receiver_targets"]):
            raise ValueError("late registry must close 0x1c07b7c with the two existing live children")
        extend_interleaved_order(extra, slots, (token, first, second))
    if token_vector_tail is not None:
        recovered = manifests["token_vector_tail"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or
                len(recovered["ordered_slots"]) != 8 or
                recovered["graph_pins"] != manifests["post_6570_registry"]["graph_pins"]):
            raise ValueError("token and vector setup differs from verified startup order or graph")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if soot_instance_startup is not None:
        def registry_rows(evidence, slots):
            result = []
            for row, slot in zip(evidence["registry_rows"], slots, strict=True):
                # Old receipts did not spell out the wrapper's descriptor choice.
                forwarded = slot["constructor_va"] == 0x500880
                if row.get("forwarded_descriptor", forwarded) is not forwarded:
                    raise ValueError("registry descriptor evidence differs from the original wrapper")
                result.append({**row, "forwarded_descriptor": forwarded})
            return result

        soot = manifests["soot_instance_startup"]
        split = manifests["post_6700_split_registry"]
        together = manifests["shared_post_6700_registry"]
        older = manifests["shared_post_6570_registry"]
        pinned = older["graph_pins"]
        if (any(part["graph_pins"] != pinned for part in (soot, split, together)) or
                len(soot["ordered_slots"]) != 6 or len(split["independent_slots"]) != 12 or
                together["independent_slots"] != older["independent_slots"] + split["independent_slots"] or
                registry_rows(together, together["independent_slots"]) !=
                    registry_rows(older, older["independent_slots"]) + registry_rows(split, split["independent_slots"]) or
                together["gap_targets"] != older["gap_targets"] +
                    [row["target_va"] for row in manifests["token_vector_tail"]["ordered_slots"]] +
                    split["gap_targets"] or
                split["gap_targets"] != [row["target_va"] for row in soot["ordered_slots"]] or
                split["independent_slots"][1:] != soot["registry_slots"] or
                registry_rows(split, split["independent_slots"])[1:] != registry_rows(soot, soot["registry_slots"]) or
                any(digest(soot_instance_startup / "source" / name) != soot["sources_sha256"][name]
                    for name in ("soot_instance_startup.cpp", "soot_instance_startup.hpp")) or
                together["future_receiver_targets"] != older["future_receiver_targets"] or
                together["resolved_receiver_targets"] != older["resolved_receiver_targets"] or
                digest(post_6700_split_registry / "source/post_6700_split_registry_bindings.hpp") !=
                split["bindings_sha256"]):
            raise ValueError("Soot startup or registry bridges differ from the verified live-state evidence")
        extend_interleaved_order(extra, slots, (soot, dict(split, ordered_slots=split["independent_slots"])))
    if simd_tls_bridge is not None:
        recovered = manifests["simd_tls_bridge"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 6 or
                recovered["graph_pins"] != manifests["token_vector_tail"]["graph_pins"]):
            raise ValueError("SIMD/TLS bridge differs from the verified startup order")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if expanded_havok_reflection is not None:
        recovered = manifests["expanded_havok_reflection"]
        previous = recovered["predecessor"]
        if ((previous["target_va"], previous["slot_va"]) != extra[-1] or len(recovered["ordered_slots"]) != 8 or
                recovered["graph_pins"] != manifests["simd_tls_bridge"]["graph_pins"] or
                recovered.get("ordered_binding_indices", list(range(8))) != list(range(8)) or
                digest(expanded_havok_reflection / "source/expanded_havok_reflection_bindings.hpp") !=
                recovered["bindings_sha256"]):
            raise ValueError("expanded Havok rows differ from verified startup order or bindings")
        extra.extend((row["target_va"], row["slot_va"]) for row in recovered["ordered_slots"])
    if expanded_havok_members is not None:
        recovered = manifests["expanded_havok_members"]
        bank = inherited_havok_members or expanded_havok_members
        source_names = ("havok_members.cpp", "havok_members.hpp")
        class_count, member_count = 19, 44
        if inherited_havok_members is not None:
            source_names += ("havok_inherited_list_checkpoint.inc",)
            class_count, member_count = 25, 57
            established = expanded_havok_members / "source/havok-member-lookup-manifest.json"
            if (recovered["previous_lookup_sha256"] != digest(established) or
                    recovered["expanded_binding_indices"] != [20, 21, 30, 31, 54, 55]):
                raise ValueError("inherited Havok lookup does not preserve the established bank and verified startup slots")
        if (recovered["graph_pins"] != manifests["expanded_havok_reflection"]["graph_pins"] or
                (recovered["class_count"], recovered["member_count"]) != (class_count, member_count) or
                digest(bank / "source/havok_members_data.hpp") != recovered["data_sha256"] or
                any(digest(bank / "source" / name) != recovered["sources_sha256"][name] for name in source_names)):
            raise ValueError("expanded Havok lookup bank differs from its verified member and enum replay")
    if configuration_factory_runtime is not None:
        recovered = manifests["configuration_factory_runtime"]
        names = next(files for module, _, files in modules if module == "configuration_factory_runtime")
        runtime = configuration_factory_key_runtime or configuration_factory_runtime
        if (recovered["graph_pins"] != manifests["shared_config_factory"]["graph_pins"] or
                recovered["factory_va"] != 0x9fcca0 or recovered["registry_va"] != 0x1bf748c or
                any(digest(runtime / "source" / name) != recovered["sources_sha256"][name] for name in names)):
            raise ValueError("configuration lifetime source or live registry identity differs from verified evidence")
        if configuration_factory_key_runtime is not None:
            prior_source = configuration_factory_runtime / "source/configuration-terminal-manifest.json"
            prior_behavior = configuration_factory_runtime / "behavior.json"
            prior_batch = configuration_factory_runtime.parent / "batch-report.json"
            native_batch = json.loads((runtime.parent / "batch-report.json").read_bytes())
            if (recovered["schema"] != "win2win.configuration-factory-key-runtime.v1" or
                    recovered["previous_factory_receipt"] != {
                        "batch": 116, "manifest_sha256": digest(prior_source), "behavior_sha256": digest(prior_behavior),
                        "batch_sha256": digest(prior_batch)} or
                    recovered["registry_factory_slot_va"] != 0x500770 or recovered["automatic_key_va"] != 0x4fe130 or
                    recovered["registry_acquisition_va"] != 0x4fc680 or
                    recovered["descriptor_slots"] != {"+0": 0x4ebac0, "+4": 0x4fa890, "+8": 0x138ae70, "+0xc": 0x9fcb40} or
                    recovered["behavior"]["native_launches"] < 10 or not native_batch["batch_passed"] or
                    not native_batch["pinned_graph_preserved"]):
                raise ValueError("configuration key runtime does not preserve the preceding receipt and observed behavior")
    if ordered_havok_handoff is not None:
        reflection = manifests["interleaved_havok_reflection"]
        storage = manifests["expanded_havok_member_storage"]
        patch = manifests["havok_table_handoff"]
        tls_handoff = manifests["tls_mutable_handoff"]
        mixed_handoff = manifests["mixed_type_info_handoff"]
        shared_patch = manifests["havok_shared_patches"]
        ordered = manifests["ordered_havok_handoff"]
        earlier = manifests["expanded_havok_reflection"]
        source_bindings = digest(havok_table_handoff / "source/havok_table_bindings.hpp")
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in
                (reflection, storage, patch, tls_handoff, mixed_handoff, shared_patch, ordered)) or
                reflection["ordered_binding_indices"] != list(range(8, 39)) or
                reflection["bindings_sha256"] != earlier["bindings_sha256"] or
                [len(part["ordered_slots"]) for part in (patch, tls_handoff, mixed_handoff)] != [5, 6, 5] or
                shared_patch["patch_fields"] != 6 or
                shared_patch["bank_data_sha256"] != storage["data_sha256"] or
                shared_patch["handoff_bindings_sha256"] != source_bindings or
                digest(expanded_havok_member_storage / "source/expanded_havok_member_data.hpp") != storage["data_sha256"] or
                digest(ordered_havok_handoff / "source/ordered_havok_handoff_bindings.hpp") != ordered["bindings_sha256"]):
            raise ValueError("Havok table handoff differs from the pinned or shared live-state evidence")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp"):
            if digest(expanded_havok_member_storage / "source" / name) != storage["sources_sha256"][name]:
                raise ValueError("native Havok storage source differs from the verified backing bank")
        merged = sorted(
            patch["ordered_slots"] + reflection["ordered_slots"] + tls_handoff["ordered_slots"] + mixed_handoff["ordered_slots"],
            key=lambda row: row["slot_va"])
        if (len(ordered["ordered_slots"]) != 19 or merged[:19] != ordered["ordered_slots"] or
                ordered["next_initializer"] != tls_handoff["ordered_slots"][0]):
            raise ValueError("the combined native Havok handoff does not match the ordered descriptor and patch slots")
        extend_interleaved_order(extra, slots, (patch, reflection, tls_handoff, mixed_handoff))

    havok_dispatch = {}
    if late_havok_publications is not None:
        publications = manifests["late_havok_publications"]
        descriptors = manifests["late_havok_reflection"]
        if (any(manifest["graph_pins"] != earlier["graph_pins"] for manifest in (publications, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(39, 55)) or
                len(publications["ordered_slots"]) != 8):
            raise ValueError("late Havok publications differ from the pinned descriptor continuation")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(late_havok_publications / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("late Havok publications did not use the checkpoint's shared writable member bank")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, descriptors))
        havok_dispatch["late_havok_dispatch.inc"] = make_havok_dispatch(extra[first:], descriptors, publications, {
            0x1377310: "run_late_havok_member_patch_7310()",
            0x13773E0: "run_startup_late_havok_type(0)",
            0x13774D0: "run_startup_late_havok_type(1)",
            0x1377500: "run_late_havok_member_patch_7500()",
            0x13775A0: "run_startup_late_havok_type(2)",
            0x1377600: "run_late_havok_member_patch_7600()",
            0x1377640: "run_startup_late_havok_type(3)",
            0x1377670: "run_late_havok_member_patch_7670()",
        })
    if next_havok_mutable is not None:
        publications = manifests["next_havok_mutable"]
        descriptors = manifests["next_havok_reflection"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (publications, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(55, 65))):
            raise ValueError("next Havok mutations differ from the pinned descriptor continuation")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(next_havok_mutable / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("next Havok mutations did not use the shared writable member bank")
        if digest(next_havok_mutable / "source/late_havok_publications_bindings.hpp") != digest(
                late_havok_publications / "source/late_havok_publications_bindings.hpp"):
            raise ValueError("next Havok mutations used a different shared enum initializer")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, descriptors))
        havok_dispatch["next_havok_dispatch.inc"] = make_havok_dispatch(extra[first:], descriptors, publications, {
            0x1377720: "run_startup_next_havok_type(0)",
            0x1377780: "run_next_havok_patch_7780()",
            0x13777D0: "run_next_havok_patch_77d0()",
            0x1377840: "run_startup_next_havok_type(1)",
            0x1377870: "run_next_havok_patch_7870()",
            0x13778F0: "run_startup_next_havok_type(2)",
        })
    if terrain_havok_handoff is not None:
        publications = manifests["terrain_havok_handoff"]
        descriptors = manifests["terrain_havok_reflection"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (publications, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != [65, 66]):
            raise ValueError("terrain Havok handoff differs from the pinned descriptor continuation")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(terrain_havok_handoff / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("terrain Havok handoff did not use the shared writable member bank")
        if digest(terrain_havok_handoff / "source/late_havok_publications_bindings.hpp") != digest(
                late_havok_publications / "source/late_havok_publications_bindings.hpp"):
            raise ValueError("terrain Havok handoff used a different shared enum initializer")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, descriptors))
        havok_dispatch["terrain_havok_dispatch.inc"] = make_havok_dispatch(extra[first:], descriptors, publications, {
            0x13779E0: "run_startup_terrain_havok_type(0)",
            0x1377A10: "run_startup_triangle_member_patch()",
            0x1377A50: "run_startup_terrain_havok_type(1)",
        })
    if havok_publication_series is not None:
        publications = manifests["havok_publication_series"]
        descriptors = manifests["havok_publication_descriptors"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (publications, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(67, 93)) or
                publications["interleaved_descriptor_slots"] != descriptors["ordered_slots"] or
                len(publications["publications"]) != 26 or
                [item["va"] for item in publications["publications"]] !=
                [item["target_va"] for item in publications["ordered_slots"][:-1]] or
                publications["ordered_slots"][-1]["target_va"] != 0x1378480 or
                publications["callbacks"] != [0x1383F00]):
            raise ValueError("Havok publication series differs from the verified PE and descriptor order")
        for name, expected in publications["sources_sha256"].items():
            if digest(havok_publication_series / "source" / name) != expected:
                raise ValueError(f"Havok publication series source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, descriptors))
        calls = {row["va"]: f"run_startup_havok_publication_word_slot({i})"
                 for i, row in enumerate(publications["publications"])}
        calls[0x1378480] = "run_startup_late_havok_reference()"
        havok_dispatch["havok_publication_series_dispatch.inc"] = make_havok_dispatch(
            extra[first:], descriptors, publications, calls, "run_havok_publication_owned_descriptor")
    if post_series_havok_patches is not None:
        patches = manifests["post_series_havok_patches"]
        descriptors = manifests["post_series_havok_descriptors"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (patches, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(93, 141))):
            raise ValueError("post-series Havok patches differ from the pinned descriptor continuation")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(post_series_havok_patches / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("post-series Havok patch fixture did not use the shared writable member bank")
        for name, expected in patches["sources_sha256"].items():
            if digest(post_series_havok_patches / "source" / name) != expected:
                raise ValueError(f"post-series Havok patch source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (patches, descriptors))
        havok_dispatch["post_series_havok_dispatch.inc"] = make_havok_dispatch(extra[first:], descriptors, patches, {
            0x13785D0: "run_post_series_havok_patch(0)",
            0x1378680: "run_post_series_havok_patch(1)",
            0x13787E0: "run_post_series_havok_patch(2)",
            0x1378B20: "run_post_series_havok_patch(3)",
        })
    if havok_publication_run_two is not None:
        publications = manifests["havok_publication_run_two"]
        descriptors = manifests["havok_run_two_descriptors"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (publications, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(141, 184)) or
                [entry["va"] for entry in publications["descriptor_consumer_rows"]] !=
                [entry["target_va"] for entry in descriptors["ordered_slots"]] or
                len(publications["publications"]) != 19 or publications["final_consumer"] != 0x13799E0):
            raise ValueError("second Havok publication run differs from the verified descriptor order")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(havok_publication_run_two / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("second Havok publication run used a different writable member bank")
        for name, expected in publications["sources_sha256"].items():
            if digest(havok_publication_run_two / "source" / name) != expected:
                raise ValueError(f"second Havok publication source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, descriptors))
        calls = {row["va"]: f"run_startup_havok_publication_run_two({i})"
                 for i, row in enumerate(publications["publications"])}
        calls.update({0x1379510: "run_startup_havok_run_two_single_patch()",
                      0x13799B0: "run_startup_havok_run_two_triple_patch()"})
        havok_dispatch["havok_publication_run_two_dispatch.inc"] = make_havok_dispatch(
            extra[first:], descriptors, publications, calls)
    if havok_publication_run_three is not None:
        publications = manifests["havok_publication_run_three"]
        distinct = manifests["late_havok_distinct"]
        descriptors = manifests["havok_run_three_descriptors"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (publications, distinct, descriptors)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(184, 246)) or
                len(publications["publications"]) != 47 or len(distinct["copies"]) != 6 or
                distinct["cleanup"]["registration"] != 0x137A500 or distinct["cleanup"]["guest_entry"] != 0x1383F10):
            raise ValueError("third Havok publication run differs from the verified descriptor order or callback")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(late_havok_distinct / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("late Havok mutation fixture used a different writable member bank")
        for run, receipt in ((havok_publication_run_three, publications), (late_havok_distinct, distinct)):
            for name, expected in receipt["sources_sha256"].items():
                if digest(run / "source" / name) != expected:
                    raise ValueError(f"third Havok publication source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (publications, distinct, descriptors))
        calls = {row["va"]: f"run_startup_havok_publication_run_three({i})"
                 for i, row in enumerate(publications["publications"])}
        calls.update({row["entry"]: f"run_late_havok_distinct_copy({i})"
                      for i, row in enumerate(distinct["copies"])})
        calls[0x137A500] = "run_register_late_havok_distinct_reset()"
        non_descriptors = {"ordered_slots": publications["ordered_slots"] + distinct["ordered_slots"]}
        havok_dispatch["havok_publication_run_three_dispatch.inc"] = make_havok_dispatch(
            extra[first:], descriptors, non_descriptors, calls)
    if final_havok_copies is not None:
        copies = manifests["final_havok_copies"]
        descriptors = manifests["final_havok_descriptors"]
        simd = manifests["simd_spin_startup"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (copies, descriptors, simd)) or
                descriptors["bindings_sha256"] != earlier["bindings_sha256"] or
                descriptors["ordered_binding_indices"] != list(range(246, 289)) or
                len(copies["copies"]) != 6 or len(simd["ordered_slots"]) != 31 or
                simd["ordered_slots"][0]["target_va"] != 0x137AF30 or
                simd["ordered_slots"][1]["target_va"] != 0x137B7D0):
            raise ValueError("final Havok and SIMD dispatch differ from the verified ordered PE sequence")
        for name in ("expanded_havok_member_storage.cpp", "expanded_havok_member_storage.hpp",
                     "expanded_havok_member_data.hpp"):
            if digest(final_havok_copies / "source" / name) != digest(expanded_havok_member_storage / "source" / name):
                raise ValueError("final Havok copies used a different native writable member bank")
        for name in ("late_havok_distinct.cpp", "late_havok_distinct.hpp"):
            if digest(final_havok_copies / "source" / name) != digest(late_havok_distinct / "source" / name):
                raise ValueError("final Havok copies used a different native copy primitive")
        for root, receipt in ((final_havok_copies, copies), (simd_spin_startup, simd)):
            for name, expected in receipt["sources_sha256"].items():
                if digest(root / "source" / name) != expected:
                    raise ValueError(f"final Havok or SIMD source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (copies, descriptors, simd))
        calls = {row["target_va"]: f"run_final_havok_metadata_copy({i})"
                 for i, row in enumerate(copies["ordered_slots"])}
        calls[0x137AF30] = "run_startup_af30_type_publication()"
        calls.update({row["target_va"]: f"run_startup_simd_spin_slot({i})"
                      for i, row in enumerate(simd["ordered_slots"][1:])})
        non_descriptors = {"ordered_slots": copies["ordered_slots"] + simd["ordered_slots"]}
        havok_dispatch["final_havok_simd_dispatch.inc"] = make_havok_dispatch(
            extra[first:], descriptors, non_descriptors, calls)
    if post_simd_scalar_copies is not None:
        post_simd = manifests["post_simd_scalar_copies"]
        if (post_simd["graph_pins"] != simd["graph_pins"] or
                post_simd["previous_30_simd_slots"] != [row["target_va"] for row in simd["ordered_slots"][1:]] or
                post_simd["shared_cells_with_preceding_simd"] or len(post_simd["ordered_slots"]) != 5):
            raise ValueError("post-SIMD scalar copies differ from the verified preceding SIMD order or memory footprint")
        for name, expected in post_simd["sources_sha256"].items():
            if digest(post_simd_scalar_copies / "source" / name) != expected:
                raise ValueError(f"post-SIMD scalar source changed: {name}")
        for name in ("late_havok_distinct.cpp", "late_havok_distinct.hpp"):
            if digest(post_simd_scalar_copies / "source" / name) != digest(late_havok_distinct / "source" / name):
                raise ValueError("post-SIMD scalar copies used a different native copy primitive")
        first = len(extra)
        extend_interleaved_order(extra, slots, (post_simd,))
        calls = {row["target_va"]: f"run_post_simd_scalar_copy({i})"
                 for i, row in enumerate(post_simd["ordered_slots"])}
        havok_dispatch["post_simd_scalar_dispatch.inc"] = make_havok_dispatch(
            extra[first:], {"ordered_slots": [], "ordered_binding_indices": []}, post_simd, calls)
    if plasma_startup is not None:
        plasma = manifests["plasma_startup"]
        cohort = manifests["post_c130_registry"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (plasma, cohort)) or
                len(plasma["ordered_slots"]) != 6 or plasma["registered_callbacks"] !=
                [0x1383F60, 0x1383F30, 0x1383F40, 0x1383F50, 0x1383F90, 0x1383FC0] or
                len(cohort["ordered_slots"]) != 44 or cohort["external_owner_addresses"] or cohort["gap_targets"] or
                cohort["bindings_sha256"] != digest(post_c130_registry / "source/post_c130_registry_bindings.hpp") or
                cohort["checkpoint_fragment_sha256"] != digest(post_c130_registry / "source/post_c130_registry_checkpoint.inc")):
            raise ValueError("Plasma and post-c130 registry receipts differ from the verified callback or owner ordering")
        for name, expected in plasma["sources_sha256"].items():
            if digest(plasma_startup / "source" / name) != expected:
                raise ValueError(f"Plasma startup source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (plasma, cohort))
        plasma_calls = {row["target_va"]: f"run_startup_plasma_slot({index})"
                        for index, row in enumerate(plasma["ordered_slots"])}
        havok_dispatch["plasma_startup_dispatch.inc"] = make_havok_dispatch(
            extra[first:first + len(plasma_calls)], {"ordered_slots": [], "ordered_binding_indices": []},
            plasma, plasma_calls)
        rows = "".join(f"    {{{slot:#x}u, {target:#x}u}},\n"
                       for target, slot in extra[first + len(plasma_calls):])
        havok_dispatch["post_c130_registry_trace_slots.hpp"] = (
            "#pragma once\n"
            "struct PostC130TraceSlot { unsigned slot, target; };\n"
            "constexpr PostC130TraceSlot post_c130_trace_slots[]{\n" + rows + "};\n")
    if obstacle_startup is not None:
        obstacle = manifests["obstacle_startup"]
        unknown = manifests["unknown_startup"]
        registry = manifests["post_plasma_registry_continuation"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (obstacle, unknown, registry)) or
                len(obstacle["ordered_slots"]) != 8 or obstacle["fresh_registrations"] != 8 or
                len(unknown["ordered_slots"]) != 1 or unknown["ordered_slots"][0]["target_va"] != 0x137D040 or
                [len(group["ordered_slots"]) for group in registry["ordered_groups"]] != [1, 31, 24] or
                registry["existing_live_owner_vas"] != [0x1C0938C, 0x1C09804] or
                registry["future_owner"]["va"] != 0x1C0AB1C):
            raise ValueError("obstacle continuation differs from the verified slots, callbacks, or owner identities")
        for directory, receipt in zip(obstacle_continuation, (obstacle, unknown, registry), strict=True):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"obstacle continuation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (obstacle, unknown, registry))
        calls = {row["target_va"]: f"run_startup_obstacle_slot({i})"
                 for i, row in enumerate(obstacle["ordered_slots"])}
        calls[0x137D040] = "run_startup_unknown_string()"
        starts = {group["ordered_slots"][0]["slot_va"]: i for i, group in enumerate(registry["ordered_groups"])}
        registry_slots = {row["slot_va"] for row in registry["ordered_slots"]}
        dispatch = []
        for target, slot in extra[first:]:
            if slot in starts:
                dispatch.append(f"    run_post_plasma_registry_continuation({starts[slot]});\n")
            elif slot not in registry_slots:
                dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[target]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["obstacle_registry_dispatch.inc"] = "".join(dispatch)
        rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in registry["ordered_slots"])
        havok_dispatch["post_plasma_registry_continuation_trace.hpp"] = (
            "#pragma once\nconstexpr PostC130TraceSlot post_plasma_registry_trace_slots[]{\n" + rows + "};\n")
    if kynapse_registration is not None:
        defaults, kynapse, accessor, later = (manifests[name] for name in ('late_startup_defaults', 'kynapse_registration', 'named_accessor_startup', 'first_later_registry'))
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (defaults, kynapse, accessor, later)) or
                [len(part["ordered_slots"]) for part in (defaults, kynapse, accessor, later)] != [2, 11, 9, 10] or
                kynapse["cold_cleanup_count"] != 16 or accessor["fresh_registrations"] != 17 or
                later["retained_owners"] != [0x1C09804, 0x1C0AB1C]):
            raise ValueError("Kynapse or later registry receipts differ from verified callbacks and owner topology")
        for directory, receipt in zip(kynapse_continuation, (defaults, kynapse, accessor, later), strict=True):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"Kynapse continuation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (defaults, kynapse, accessor, later))
        calls = {defaults["ordered_slots"][0]["target_va"]: "run_startup_selector_zero()",
                 defaults["ordered_slots"][1]["target_va"]: "run_startup_late_defaults()"}
        calls.update({row["target_va"]: f"run_startup_named_accessor({i})" for i, row in enumerate(accessor["ordered_slots"])})
        kynapse_slots = {row["slot_va"] for row in kynapse["ordered_slots"]}
        later_slots = {row["slot_va"] for row in later["ordered_slots"]}
        starts = {group["ordered_slots"][0]["slot_va"]: f"run_post_d4f0_first_registry_slice({i})"
                  for i, group in enumerate(later["ordered_groups"])}
        starts[kynapse["ordered_slots"][0]["slot_va"]] = "run_startup_kynapse_registrations()"
        dispatch = []
        for target, slot in extra[first:]:
            if slot in starts:
                dispatch.append(f"    {starts[slot]};\n")
            elif slot not in kynapse_slots and slot not in later_slots:
                dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[target]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["kynapse_registry_dispatch.inc"] = "".join(dispatch)
        for name, receipt in (("kynapse_registration", kynapse), ("first_later_registry", later)):
            rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in receipt["ordered_slots"])
            havok_dispatch[name + "_trace.hpp"] = (
                "#pragma once\nconstexpr PostC130TraceSlot " + name + "_trace_slots[]{\n" + rows + "};\n")
    if detached_registry_startup is not None:
        detached, registry, animation = (manifests[name] for name in ('detached_registry_startup', 'post_5007c0_registry', 'animation_startup'))
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (detached, registry, animation)) or
                len(detached["ordered_slots"]) != 124 or
                sum(row["target_va"] is None for row in detached["ordered_slots"]) != 120 or
                [len(group["ordered_slots"]) for group in registry["ordered_groups"]] != [2, 33] or
                [len(group["ordered_slots"]) for group in animation["ordered_groups"]] != [1, 4]):
            raise ValueError("detached registration, registry, or animation slots differ from their pinned intervals")
        for directory, receipt in zip(detached_continuation, (detached, registry, animation), strict=True):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"detached continuation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (detached, registry, animation))
        detached_slots = [row for row in detached["ordered_slots"] if row["target_va"] is not None]
        calls = {row["target_va"]: f"run_startup_detached_registry_slot({i})"
                 for i, row in enumerate(detached_slots)}
        calls.update({row["target_va"]: f"run_startup_animation_slot({i})"
                      for i, row in enumerate(animation["ordered_slots"])})
        starts = {group["ordered_slots"][0]["slot_va"]: i for i, group in enumerate(registry["ordered_groups"])}
        registry_slots = {row["slot_va"] for row in registry["ordered_slots"]}
        dispatch = []
        for target, slot in extra[first:]:
            if slot in starts:
                dispatch.append(f"    run_post_5007c0_registry_slice({starts[slot]});\n")
            elif slot not in registry_slots:
                dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[target]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["detached_registry_animation_dispatch.inc"] = "".join(dispatch)
        rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in registry["ordered_slots"])
        havok_dispatch["post_5007c0_registry_trace.hpp"] = (
            "#pragma once\nconstexpr PostC130TraceSlot post_5007c0_registry_trace_slots[]{\n" + rows + "};\n")
    if post_dee0_registry is not None:
        before_locks, locks, after_locks = (manifests[name] for name in ('post_dee0_registry', 'late_singleton_locks', 'post_physics_registry'))
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (before_locks, locks, after_locks)) or
                [len(part["ordered_slots"]) for part in (before_locks, locks, after_locks)] != [7, 23, 116] or
                sum(row["target_va"] is None for row in locks["ordered_slots"]) != 16 or
                before_locks["external_owner_addresses"] or
                set(after_locks["external_owner_addresses"]) != {0x1BF030C, 0x1BF0688, 0x1BF06C0}):
            raise ValueError("post-animation receipts differ from the expected registry owners or physical lock slots")
        for directory, receipt in zip(physics_continuation, (before_locks, locks, after_locks), strict=True):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"post-animation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (before_locks, locks, after_locks))
        calls = {row["target_va"]: f"run_startup_late_singleton_lock({i})"
                 for i, row in enumerate(row for row in locks["ordered_slots"] if row["target_va"] is not None)}
        dispatch = ["    run_post_dee0_registry();\n"]
        for target, slot in extra[first + len(before_locks["ordered_slots"]):
                                  first + len(before_locks["ordered_slots"]) + len(calls)]:
            dispatch.extend((f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                             f"    {calls[target]};\n",
                             f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"))
        dispatch.append("    run_post_physics_registry();\n")
        havok_dispatch["physics_registry_dispatch.inc"] = "".join(dispatch)
        for name, receipt in (("post_dee0_registry", before_locks), ("post_physics_registry", after_locks)):
            rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in receipt["ordered_slots"])
            havok_dispatch[name + "_trace.hpp"] = (
                "#pragma once\nconstexpr PostC130TraceSlot " + name + "_trace_slots[]{\n" + rows + "};\n")
    if late_token_bridges is not None:
        bridges = manifests["late_token_bridges"]
        registry = manifests["post_e120_registry"]
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (bridges, registry)) or
                [row["target_va"] for row in bridges["ordered_slots"]] !=
                [0x137E120, 0x137E200, 0x137E2A0, 0x137E410, 0x137E4C0, 0x137E540, 0x137E560, 0x137E710] or
                [len(group["ordered_slots"]) for group in registry["ordered_groups"]] != [46, 61, 70, 68, 30]):
            raise ValueError("late startup bridges and registry groups differ from the verified ordered scopes")
        for directory, receipt in ((late_token_bridges, bridges), (post_e120_registry, registry)):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"late startup continuation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (bridges, registry))
        calls = {
            0x137E120: "run_startup_late_bridge_token(0)",
            0x137E200: "run_startup_late_inline_owner()",
            0x137E2A0: "run_startup_late_bridge_token(1)",
            0x137E410: "run_startup_late_bridge_token(2)",
            0x137E4C0: "run_startup_late_bridge_token(3)",
            0x137E540: "run_startup_late_owned_range()",
            0x137E560: "run_startup_sparse_late_defaults()",
            0x137E710: "run_startup_late_bridge_token(4)",
        }
        starts = {group["ordered_slots"][0]["slot_va"]: i for i, group in enumerate(registry["ordered_groups"])}
        registry_slots = {row["slot_va"] for row in registry["ordered_slots"]}
        dispatch = []
        for target, slot in extra[first:]:
            if slot in starts:
                dispatch.append(f"    run_post_e120_registry_slice({starts[slot]});\n")
            elif slot not in registry_slots:
                dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[target]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["late_token_registry_dispatch.inc"] = "".join(dispatch)
        rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in registry["ordered_slots"])
        havok_dispatch["post_e120_registry_trace.hpp"] = (
            "#pragma once\nconstexpr PostC130TraceSlot post_e120_registry_trace_slots[]{\n" + rows + "};\n")
    if late_object_startup is not None:
        arrays, registry_tail, token_tail, nav = (manifests[name] for name in ('late_object_startup', 'post_array_registry', 'late_token_tail', 'nav_accessor_group'))
        if (any(part["graph_pins"] != earlier["graph_pins"] for part in (arrays, registry_tail, token_tail, nav)) or
                [len(part["ordered_slots"]) for part in (arrays, registry_tail, token_tail, nav)] != [4, 5, 1, 15] or
                arrays["cleanup_registrations"] != [0x1384C60, 0x1384C70, 0x1384CA0] or
                arrays["objects"]["count"] != 49 or nav["fresh_registrations"] != 19 or token_tail["ordered_slots"][0]["target_va"] != 0x137E800 or
                token_tail["prior_manifest_sha256"] != digest(late_token_bridges / "source/late-token-bridges-manifest.json")):
            raise ValueError("late object, registry, or token receipt differs from the original ordered startup evidence")
        for directory, receipt in ((late_object_startup, arrays), (post_array_registry, registry_tail), (nav_accessor_group, nav)):
            for name, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / name) != expected:
                    raise ValueError(f"late object continuation source changed: {name}")
        first = len(extra)
        extend_interleaved_order(extra, slots, (arrays, registry_tail, token_tail, nav))
        calls = {row["target_va"]: f"run_startup_late_object_slot({i})"
                 for i, row in enumerate(arrays["ordered_slots"])}
        calls[0x137E800] = "run_startup_late_bridge_token(5)"
        calls.update({row["target_va"]: f"run_startup_nav_accessor_slot({i})"
                      for i, row in enumerate(nav["ordered_slots"])})
        for name in ("named_accessor_startup.cpp", "named_accessor_startup.hpp"):
            if digest(nav_accessor_group / "source" / name) != digest(named_accessor_startup / "source" / name):
                raise ValueError("navigation accessors used a different verified registry implementation")
        registry_slots = {row["slot_va"] for row in registry_tail["ordered_slots"]}
        registry_start = registry_tail["ordered_slots"][0]["slot_va"]
        dispatch = []
        for target, slot in extra[first:]:
            if slot == registry_start:
                dispatch.append("    run_final_forwarded_registry_slice(0);\n")
            elif slot not in registry_slots:
                dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[target]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["late_object_registry_dispatch.inc"] = "".join(dispatch)
        rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n" for row in registry_tail["ordered_slots"])
        havok_dispatch["post_array_registry_trace.hpp"] = (
            "#pragma once\nconstexpr PostC130TraceSlot post_array_registry_trace_slots[]{\n" + rows + "};\n")

    if kynapse_bank_continuation is not None:
        kynapse_tail = manifests["kynapse_bank_continuation"]
        typed_tail = manifests["typed_ai_tail"]
        if (kynapse_tail["graph_pins"] != earlier["graph_pins"] or
                typed_tail["graph_pins"] != earlier["graph_pins"] or
                len(kynapse_tail["ordered_groups"][0]["ordered_slots"]) != 5 or
                len(typed_tail["ordered_groups"][0]["ordered_slots"]) != 7):
            raise ValueError("late Kynapse and typed accessor receipts differ from the startup image")
        for replay, dependency, stem in (
                (kynapse_bank_continuation, kynapse_registration, "kynapse_registration"),
                (typed_ai_tail, named_accessor_startup, "named_accessor_startup")):
            for extension in (".cpp", ".hpp", "_bindings.hpp"):
                leaf = stem + extension
                if digest(replay / "source" / leaf) != digest(dependency / "source" / leaf):
                    raise ValueError(f"late startup replay used a different shared implementation: {leaf}")
        typed_group = typed_tail["ordered_groups"][0]
        first = len(extra)
        kynapse_group = kynapse_tail["ordered_groups"][0]
        extend_interleaved_order(extra, slots, (kynapse_group, typed_group))
        kynapse_rows = kynapse_group["ordered_slots"]
        typed_indices = {row["slot_va"]: index for index, row in enumerate(typed_tail["ordered_slots"])}
        trace_rows = "".join(f"    {{{row['slot_va']:#x}u, {row['target_va']:#x}u}},\n"
                             for row in kynapse_tail["ordered_slots"][1:])
        fragment = (kynapse_bank_continuation / "source/kynapse_bank_continuation_checkpoint.inc").read_text()
        trace_begin = "        const auto& row = continuation_rows[i];"
        trace_end = "            ExitProcess(96);\n    }"
        if fragment.count(trace_begin) != 1 or fragment.count(trace_end) != 1:
            raise ValueError("could not attach per-row tracing to the verified Kynapse continuation")
        def trace(complete):
            return ("        trace_checkpoint_initializer(kynapse_tail_trace[i].slot, "
                    f"kynapse_tail_trace[i].target, {complete});")
        fragment = fragment.replace(trace_begin, trace("false") + "\n" + trace_begin)
        fragment = fragment.replace(trace_end, "            ExitProcess(96);\n" + trace("true") + "\n    }")
        havok_dispatch["kynapse_tail_traced_checkpoint.inc"] = (
            "constexpr struct { unsigned slot, target; } kynapse_tail_trace[]{\n" + trace_rows + "};\n" + fragment)
        dispatch = []
        for index, (target, slot) in enumerate(extra[first:]):
            if index == 1:
                dispatch.append("    run_startup_kynapse_bank_continuation(0);\n")
            if 1 <= index < len(kynapse_rows):
                continue
            call = ("run_startup_kynapse_null_owner()" if index == 0
                    else f"run_startup_typed_ai_tail_slot({typed_indices[slot]})")
            dispatch.extend((f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                             f"    {call};\n",
                             f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"))
        havok_dispatch["typed_ai_tail_dispatch.inc"] = "".join(dispatch)

    if kynapse_builder is not None:
        builder = manifests["kynapse_builder"]
        first = builder["ordered_groups"][0]
        if (builder["graph_pins"] != earlier["graph_pins"] or
                builder["feature_globals"] != {"initial_mask": 1, "initial_cursor": 1} or
                [row["target_va"] for row in first["ordered_slots"]] != [0x137EC60]):
            raise ValueError("Kynapse builder receipt does not match the original startup barrier")
        for file, expected in builder["sources_sha256"].items():
            if digest(kynapse_builder / "source" / file) != expected:
                raise ValueError(f"Kynapse builder source changed: {file}")
        extend_interleaved_order(extra, slots, (first,))
        target, slot = extra[-1]
        havok_dispatch["kynapse_builder_dispatch.inc"] = (
            f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n"
            "    run_startup_kynapse_builder(0);\n"
            f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n")

    if reused_named_banks is not None:
        named_tail = manifests["reused_named_banks"]
        ef30_tail = manifests["kynapse_builder_ef30"]
        if named_tail["graph_pins"] != earlier["graph_pins"] or ef30_tail["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("mixed builder tail was verified against a different graph")
        for directory, receipt in ((reused_named_banks, named_tail), (kynapse_builder_ef30, ef30_tail)):
            for file, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / file) != expected:
                    raise ValueError(f"mixed builder tail source changed: {file}")
        for directory, dependency, dependency_files in (
                (reused_named_banks, named_accessor_startup,
                 ("named_accessor_startup.cpp", "named_accessor_startup.hpp",
                  "named_accessor_startup_bindings.hpp", "named_accessor_startup_checkpoint.inc")),
                (reused_named_banks, typed_ai_tail,
                 ("typed_ai_tail_bindings.hpp", "typed_ai_tail_checkpoint.inc")),
                (kynapse_builder_ef30, kynapse_builder, ("kynapse_builder.cpp", "kynapse_builder.hpp"))):
            for file in dependency_files:
                if digest(directory / "source" / file) != digest(dependency / "source" / file):
                    raise ValueError(f"mixed builder tail used a different shared source: {file}")

        named_groups = named_tail["ordered_groups"][:4]
        kynapse_groups = kynapse_tail["ordered_groups"][1:4]
        typed_groups = typed_tail["ordered_groups"][1:5]
        ef30_group = ef30_tail["ordered_groups"][0]
        start = len(extra)
        extend_interleaved_order(extra, slots, (*named_groups, *kynapse_groups, *typed_groups, ef30_group))
        additions = extra[start:]
        if len(additions) != 18 or additions[-1][0] != 0x137EFC0:
            raise ValueError("mixed builder tail does not span the proven 18-slot interval")
        calls = {
            row["slot_va"]: f"run_startup_reused_named_accessor({index})"
            for index, row in enumerate(named_tail["ordered_slots"])
        }
        calls.update({row["slot_va"]: f"run_startup_typed_ai_tail_slot({typed_indices[row['slot_va']]})"
                      for group in typed_groups for row in group["ordered_slots"]})
        calls.update({row["slot_va"]: f"run_startup_kynapse_builder_ef30({index})"
                      for index, row in enumerate(ef30_group["ordered_slots"])})
        group_starts = {group["ordered_slots"][0]["slot_va"]: index
                        for index, group in enumerate(kynapse_groups, 1)}
        group_slots = {row["slot_va"] for group in kynapse_groups for row in group["ordered_slots"]}
        mixed_dispatch = []
        for target, slot in additions:
            if slot in group_starts:
                mixed_dispatch.append(f"    run_startup_kynapse_bank_continuation({group_starts[slot]});\n")
            elif slot not in group_slots:
                mixed_dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[slot]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["mixed_builder_tail_dispatch.inc"] = "".join(mixed_dispatch)

    if late_accessor_tail is not None:
        for name, directory in accessors.items():
            receipt = manifests[name]
            replay = Path(directory) / "source"
            if receipt["graph_pins"] != earlier["graph_pins"]:
                raise ValueError(f"{name} has different graph pins")
            for file, expected in receipt["sources_sha256"].items():
                if digest(replay / file) != expected:
                    raise ValueError(f"{name} source changed: {file}")
            for file in ("named_accessor_startup.cpp", "named_accessor_startup.hpp"):
                if digest(replay / file) != digest(named_accessor_startup / "source" / file):
                    raise ValueError(f"{name} used different named-accessor runtime: {file}")
        for file in ("nav_accessor_group_bindings.hpp", "nav_accessor_group_checkpoint.inc"):
            if digest(Path(accessors["warm_nav_banks"]) / "source" / file) != digest(nav_accessor_group / "source" / file):
                raise ValueError("warm navigation records require the live navigation banks")

        cohort = (
            (manifests["eff0_accessor"], range(1), "run_startup_eff0_accessor"),
            (builder, range(1, 2), "run_startup_kynapse_builder"),
            (manifests["f0b0_accessor"], range(1), "run_startup_f0b0_accessor"),
            (manifests["f160_accessor"], range(1), "run_startup_f160_accessor"),
            (manifests["new_named_banks"], range(3), "run_startup_new_named_accessor"),
            (manifests["warm_nav_banks"], range(1), "run_startup_warm_nav_accessor"),
            (named_tail, range(4, 7), "run_startup_reused_named_accessor"),
        )
        calls = {}
        groups = []
        for receipt, selected, runner in cohort:
            indices = {row["slot_va"]: index for index, row in enumerate(receipt["ordered_slots"])}
            for index in selected:
                group = receipt["ordered_groups"][index]
                groups.append(group)
                for row in group["ordered_slots"]:
                    slot = row["slot_va"]
                    if slot in calls:
                        raise ValueError(f"duplicate late accessor dispatch at {slot:#x}")
                    calls[slot] = f"{runner}({indices[slot]})"
        continuation_groups = kynapse_tail["ordered_groups"][4:8]
        group_starts = {group["ordered_slots"][0]["slot_va"]: index
                        for index, group in enumerate(continuation_groups, 4)}
        group_slots = {row["slot_va"] for group in continuation_groups for row in group["ordered_slots"]}
        first = len(extra)
        extend_interleaved_order(extra, slots, (*groups, *continuation_groups))
        additions = extra[first:]
        if len(additions) != 16 or additions[-1][0] != 0x137F2A0:
            raise ValueError("late accessor cohort does not span the proven sixteen-slot interval")
        extension = []
        for target, slot in additions:
            if slot in group_starts:
                extension.append(f"    run_startup_kynapse_bank_continuation({group_starts[slot]});\n")
            elif slot not in group_slots:
                extension.extend((f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                                  f"    {calls[slot]};\n",
                                  f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"))
        havok_dispatch["late_accessor_tail_dispatch.inc"] = "".join(extension)

    if startup_scalar is not None:
        scalar = manifests["startup_scalar"]
        f330 = manifests["kynapse_builder_f330"]
        if scalar["graph_pins"] != earlier["graph_pins"] or f330["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("scalar and builder tail uses different graph evidence")
        if scalar["owner_cell"]["loader_value"] != 0 or scalar["owner_cell"]["predecessor_scoped_write_sites"]:
            raise ValueError("scalar source pointer must use the original loader value through this prefix")
        for directory, receipt in ((startup_scalar, scalar), (kynapse_builder_f330, f330)):
            for file, expected in receipt["sources_sha256"].items():
                if digest(directory / "source" / file) != expected:
                    raise ValueError(f"scalar and builder tail source changed: {file}")
        for file in ("kynapse_builder.cpp", "kynapse_builder.hpp"):
            if digest(kynapse_builder_f330 / "source" / file) != digest(kynapse_builder / "source" / file):
                raise ValueError("F330 did not use the verified shared builder implementation")
        scalar_group = scalar["ordered_groups"][0]
        named_group = manifests["new_named_banks"]["ordered_groups"][3]
        f330_group = f330["ordered_groups"][0]
        bank_group = kynapse_tail["ordered_groups"][8]
        first = len(extra)
        extend_interleaved_order(extra, slots, (scalar_group, named_group, f330_group, bank_group))
        additions = extra[first:]
        if len(additions) != 8 or additions[-1][0] != 0x137F420:
            raise ValueError("scalar and builder tail does not match its verified eight-slot interval")
        scalar_dispatch = []
        for (target, slot), call in zip(additions[:3], (
                "run_startup_scalar_conversion()", "run_startup_new_named_accessor(3)",
                "run_startup_kynapse_builder_f330(0)"), strict=True):
            scalar_dispatch.extend((f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                                    f"    {call};\n",
                                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"))
        scalar_dispatch.append("    run_startup_kynapse_bank_continuation(8);\n")
        havok_dispatch["scalar_builder_tail_dispatch.inc"] = "".join(scalar_dispatch)

        extended = manifests["extended_accessor_startup"]
        if extended["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("extended accessor has different pinned graph evidence")
        for file, expected in extended["sources_sha256"].items():
            if digest(extended_accessor_startup / "source" / file) != expected:
                raise ValueError(f"extended accessor source changed: {file}")
        for file in ("named_accessor_startup.cpp", "named_accessor_startup.hpp"):
            verified_file = extended_accessor_startup / "source" / file
            if digest(verified_file) != digest(named_accessor_startup / "source" / file):
                raise ValueError("extended accessor did not use the verified named-accessor runtime")
        trailing = (
            (extended, range(1), "run_startup_extended_accessor"),
            (manifests["new_named_banks"], range(4, 8), "run_startup_new_named_accessor"),
            (f330, range(1, 4), "run_startup_kynapse_builder_f330"),
            (named_tail, range(7, 11), "run_startup_reused_named_accessor"),
            (manifests["eff0_accessor"], range(1, 3), "run_startup_eff0_accessor"),
            (ef30_tail, range(1, 2), "run_startup_kynapse_builder_ef30"),
            (typed_tail, range(5, 8), "run_startup_typed_ai_tail_slot"),
            (manifests["warm_nav_banks"], range(1, 2), "run_startup_warm_nav_accessor"),
            (builder, range(2, 3), "run_startup_kynapse_builder"),
        )
        calls = {}
        groups = []
        for receipt, selected, runner in trailing:
            indices = {row["slot_va"]: index for index, row in enumerate(receipt["ordered_slots"])}
            for index in selected:
                group = receipt["ordered_groups"][index]
                groups.append(group)
                for row in group["ordered_slots"]:
                    slot = row["slot_va"]
                    if slot in calls:
                        raise ValueError(f"duplicate trailing builder dispatch at {slot:#x}")
                    calls[slot] = f"{runner}({indices[slot]})"
        bank_groups = kynapse_tail["ordered_groups"][9:13]
        group_starts = {group["ordered_slots"][0]["slot_va"]: index
                        for index, group in enumerate(bank_groups, 9)}
        group_slots = {row["slot_va"] for group in bank_groups for row in group["ordered_slots"]}
        prior_count = len(extra)
        extend_interleaved_order(extra, slots, (*groups, *bank_groups))
        trailing_slots = extra[prior_count:]
        if len(trailing_slots) != 51 or trailing_slots[-1][0] != 0x137FD80:
            raise ValueError("trailing builder interval is incomplete")
        trailing_dispatch = []
        for target, slot in trailing_slots:
            if slot in group_starts:
                trailing_dispatch.append(f"    run_startup_kynapse_bank_continuation({group_starts[slot]});\n")
            elif slot not in group_slots:
                trailing_dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[slot]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["trailing_builder_dispatch.inc"] = "".join(trailing_dispatch)

    if final_named_banks is not None:
        final_named = manifests["final_named_banks"]
        fe20 = manifests["kynapse_builder_fe20"]
        scalar_pair = manifests["startup_scalar_pair"]
        for directory, evidence in ((final_named_banks, final_named), (kynapse_builder_fe20, fe20),
                                    (startup_scalar_pair, scalar_pair)):
            if evidence["graph_pins"] != earlier["graph_pins"]:
                raise ValueError("final accessor tail receipt has different graph pins")
            for file, expected in evidence["sources_sha256"].items():
                if digest(directory / "source" / file) != expected:
                    raise ValueError(f"final accessor tail source changed: {file}")
        if (scalar_pair["owner_cell"]["loader_value"] != 0 or
                scalar_pair["owner_cell"]["predecessor_scoped_write_sites"]):
            raise ValueError("late scalar source cannot use the loader default through this prefix")
        for directory, dependency, dependency_files in (
                (kynapse_builder_fe20, kynapse_builder, ("kynapse_builder.cpp", "kynapse_builder.hpp")),
                (final_named_banks, named_accessor_startup, ("named_accessor_startup.cpp", "named_accessor_startup.hpp")),
                (startup_scalar_pair, startup_scalar,
                 ("startup_scalar.cpp", "startup_scalar.hpp", "startup_scalar_checkpoint.inc"))):
            for file in dependency_files:
                if digest(directory / "source" / file) != digest(dependency / "source" / file):
                    raise ValueError(f"final accessor tail did not use the previously verified runtime: {file}")
        ending = (
            (final_named, range(4), "run_startup_final_named_accessor"),
            (manifests["new_named_banks"], range(8, 12), "run_startup_new_named_accessor"),
            (fe20, range(1), "run_startup_kynapse_builder_fe20"),
            (typed_tail, range(8, 10), "run_startup_typed_ai_tail_slot"),
            (extended, range(1, 2), "run_startup_extended_accessor"),
        )
        groups = []
        calls = {}
        for receipt, selected, runner in ending:
            indices = {row["slot_va"]: index for index, row in enumerate(receipt["ordered_slots"])}
            for index in selected:
                group = receipt["ordered_groups"][index]
                groups.append(group)
                for row in group["ordered_slots"]:
                    slot = row["slot_va"]
                    if slot in calls:
                        raise ValueError(f"duplicate final accessor dispatch at {slot:#x}")
                    calls[slot] = f"{runner}({indices[slot]})"
        late_scalar = scalar_pair["ordered_groups"][1]
        groups.append(late_scalar)
        calls[late_scalar["ordered_slots"][0]["slot_va"]] = "run_startup_late_scalar_conversion()"
        bank_groups = kynapse_tail["ordered_groups"][13:16]
        group_starts = {group["ordered_slots"][0]["slot_va"]: index
                        for index, group in enumerate(bank_groups, 13)}
        group_slots = {row["slot_va"] for group in bank_groups for row in group["ordered_slots"]}
        start = len(extra)
        extend_interleaved_order(extra, slots, (*groups, *bank_groups))
        ending_slots = extra[start:]
        if len(ending_slots) != 34 or ending_slots[-1][0] != 0x1380380:
            raise ValueError("final accessor interval is incomplete")
        final_dispatch = []
        for target, slot in ending_slots:
            if slot in group_starts:
                final_dispatch.append(f"    run_startup_kynapse_bank_continuation({group_starts[slot]});\n")
            elif slot not in group_slots:
                final_dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[slot]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        havok_dispatch["final_accessor_tail_dispatch.inc"] = "".join(final_dispatch)

        registry_late = manifests["final_registry_late"]
        if (registry_late["graph_pins"] != earlier["graph_pins"]
                or registry_late["linked_cleanup_count"] != 5
                or registry_late["first_fragment_sha256"] != digest(
                    post_array_registry / "source/post_array_registry_checkpoint.inc")):
            raise ValueError("late forwarded registry is not attested against the preserved earlier fragment")
        for file, expected in registry_late["sources_sha256"].items():
            if digest(final_registry_late / "source" / file) != expected:
                raise ValueError(f"late forwarded registry source changed: {file}")
        start = len(extra)
        extend_interleaved_order(extra, slots, (registry_late,))
        if len(extra) - start != 5 or extra[-1][0] != 0x14036B0:
            raise ValueError("late registry does not span the verified five-slot island")
        havok_dispatch["final_registry_late_dispatch.inc"] = "    run_final_registry_late_registry_slice(0);\n"

    if post_kynapse_data is not None:
        data_tail = manifests["post_kynapse_data"]
        if (data_tail["graph_pins"] != earlier["graph_pins"] or
                data_tail["shared_token_head"] != 0x155CFC8 or data_tail["prior_original_token"] != 0x137E800):
            raise ValueError("post-Kynapse data does not attest the active graph and token head")
        for file, expected in data_tail["sources_sha256"].items():
            if digest(post_kynapse_data / "source" / file) != expected:
                raise ValueError(f"post-Kynapse data source changed: {file}")
            if file.startswith("post_kynapse_data"):
                continue
            dependencies = [source / file for _, source, names, _, _ in source_dirs if file in names]
            if len(dependencies) != 1 or digest(dependencies[0]) != expected:
                raise ValueError(f"post-Kynapse data uses a different shared dependency: {file}")
        bank_groups = kynapse_tail["ordered_groups"][16:18]
        group_starts = {group["ordered_slots"][0]["slot_va"]: index
                        for index, group in enumerate(bank_groups, 16)}
        group_slots = {row["slot_va"] for group in bank_groups for row in group["ordered_slots"]}
        calls = {
            row["slot_va"]: call
            for row, call in zip(data_tail["ordered_slots"],
                                 ("run_startup_post_kynapse_token()", "run_startup_post_kynapse_range()",
                                  *(f"run_startup_post_kynapse_float({i})" for i in range(4))), strict=True)
        }
        start = len(extra)
        extend_interleaved_order(extra, slots, (*data_tail["ordered_groups"], *bank_groups))
        data_slots = extra[start:]
        if len(data_slots) != 11 or data_slots[-1][0] != 0x1380520:
            raise ValueError("post-Kynapse data interval differs from the verified table")
        data_dispatch = []
        for target, slot in data_slots:
            if slot in group_starts:
                data_dispatch.append(f"    run_startup_kynapse_bank_continuation({group_starts[slot]});\n")
            elif slot not in group_slots:
                data_dispatch.extend((
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                    f"    {calls[slot]};\n",
                    f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
                ))
        names = manifests["startup_inline_names"]
        if names["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("startup inline names has different graph evidence")
        for file, expected in names["sources_sha256"].items():
            if digest(startup_inline_names / "source" / file) != expected:
                raise ValueError(f"startup inline name source changed: {file}")
        start = len(extra)
        extend_interleaved_order(extra, slots, (names,))
        publications = extra[start:]
        if [target for target, _ in publications] != [0x1380550, 0x1380570]:
            raise ValueError("startup inline names does not occupy the two original table slots")
        for index, (target, slot) in enumerate(publications):
            data_dispatch.extend((
                f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n",
                f"    run_startup_inline_name({index});\n",
                f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n",
            ))
        havok_dispatch["post_kynapse_data_dispatch.inc"] = "".join(data_dispatch)

    if complete_crt_tail is not None:
        for module, directory in terminal.items():
            proof = manifests[module]
            source = Path(directory) / "source"
            if proof["graph_pins"] != earlier["graph_pins"]:
                raise ValueError(f"{module} uses different original graph pins")
            for file, expected in proof["sources_sha256"].items():
                if digest(source / file) != expected:
                    raise ValueError(f"final CRT source changed: {file}")
                if file.startswith(module):
                    continue
                dependencies = [parent / file for _, parent, files, _, _ in source_dirs if file in files]
                if len(dependencies) != 1 or digest(dependencies[0]) != expected:
                    raise ValueError(f"final CRT replay uses different shared dependency: {file}")
        havok_tail = manifests["late_havok_layout"]
        bulk_data = manifests["tail_bulk_data"]
        cleanup_data = manifests["final_cleanup_data"]
        cpu_probe = manifests["startup_cpu"]
        if (bulk_data["shared_havok_head"]["va"] != 0x187B54C or cpu_probe["feature_loader_bytes"] != "0000" or
                cpu_probe["feature_cell_va"] != 0x1BED01C):
            raise ValueError("complete CRT receipts differ from shared head or loader CPU data")
        f160 = manifests["f160_accessor"]["ordered_groups"][1]
        terminal_groups = (
            (havok_tail["ordered_groups"][0], tuple(f"run_startup_late_havok_layout({i})" for i in range(12))),
            (bulk_data["ordered_groups"][0], ("run_startup_bulk_havok_link(0)", "run_startup_bulk_havok_link(1)",
                                             "run_startup_bulk_havok_link(2)", "run_startup_bulk_havok_masks()",
                                             "run_startup_bulk_havok_tolerance()")),
            (cleanup_data["ordered_groups"][0], ("run_startup_final_first_string()", "run_startup_final_views()",
                                                "run_startup_final_strings()", "run_startup_final_second_string()",
                                                "run_startup_final_buffers()")),
            (cpu_probe["ordered_groups"][0], ("run_startup_cpu_features()",)),
            (f160, ("run_startup_f160_accessor(1)",)),
        )
        calls = {}
        for group, runners in terminal_groups:
            for row, runner in zip(group["ordered_slots"], runners, strict=True):
                slot = row["slot_va"]
                if slot in calls:
                    raise ValueError(f"duplicate final CRT slot {slot:#x}")
                calls[slot] = runner
        start = len(extra)
        extend_interleaved_order(extra, slots, tuple(group for group, _ in terminal_groups))
        terminal_slots = extra[start:]
        if len(terminal_slots) != 24 or terminal_slots[-1][0] != 0x1380CF0:
            raise ValueError("complete CRT suffix does not match the final 24 original slots")
        havok_dispatch["complete_crt_tail_dispatch.inc"] = "".join(
            f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, false);\n"
            f"    {calls[slot]};\n"
            f"    trace_checkpoint_initializer({slot:#x}u, {target:#x}u, true);\n"
            for target, slot in terminal_slots
        )

    if crt_tls_notification is not None:
        notification = manifests["crt_tls_notification"]
        if notification["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("CRT TLS notification has different full graph pins")
        loader_slot = notification["optional_notification"]
        if (loader_slot["slot_va"] != 0x1BEF77C or loader_slot["initial_value"] != 0 or
                not (loader_slot["characteristics"] & 0x80000000) or
                notification["winmain_entry"] != manifests["game_entry"]["game_entry_va"]):
            raise ValueError("CRT TLS notification does not preserve the original loader route")
        startup_proof = next(path for module, _, _, path, _ in source_dirs if module == "startup")
        if notification["startup_lock_predecessor_sha256"] != digest(startup_proof):
            raise ValueError("CRT TLS notification was verified against a different startup lock")
        for file in ("crt_tls_notification.cpp", "crt_tls_notification.hpp"):
            if digest(crt_tls_notification / "source" / file) != notification["sources_sha256"][file]:
                raise ValueError(f"CRT TLS notification source changed: {file}")

    if real_process_startup is not None:
        process = manifests["real_process_startup"]
        if process["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("real-process argv uses different graph evidence")
        prior_modules = {module: digest(path) for module, _, _, path, _ in source_dirs
                         if module in ("c_runtime", "cpp_runtime", "game_entry")}
        if process["required_completed_prefix"] != prior_modules:
            raise ValueError("real-process argv uses a different verified CRT or game handoff")
        for file, expected in process["sources_sha256"].items():
            if digest(real_process_startup / "source" / file) != expected:
                raise ValueError(f"real-process argv source changed: {file}")
            if file.startswith("real_process_startup"):
                continue
            shared = [source / file for _, source, files, _, _ in source_dirs if file in files]
            if len(shared) != 1 or digest(shared[0]) != expected:
                raise ValueError(f"real-process argv uses different shared source: {file}")

    if winmain_instance_gate is not None:
        instance = manifests["winmain_instance_gate"]
        options = manifests["command_options_phase"]
        if (instance["graph_pins"] != earlier["graph_pins"] or options["graph_pins"] != earlier["graph_pins"]
                or instance["entry_va"] != manifests["game_entry"]["game_entry_va"]
                or instance["allocation_size"] != 4 or options["ctor_va"] != 0xBDB140
                or options["existing_vector_storage"] != 0x155D008 or options["existing_vector_cleanup"] != 0x1381710
                or options["success_phase_stop"] != 0x43C000 or options["allocation_failure_phase_stop"] != 0x502170):
            raise ValueError("WinMain ownership sources do not attest the original argument and allocation boundaries")
        predecessor = {module: path for module, _, _, path, _ in source_dirs}
        if (instance["parent_game_prefix_manifest_sha256"] != digest(predecessor["game_entry_prefix"])
                or options["production_image_buffer_manifest_sha256"] != digest(predecessor["image_buffer"])
                or options["required_previous_module"] != digest(predecessor["game_entry_prefix"])):
            raise ValueError("WinMain ownership sources use different predecessor receipts")
        for directory, manifest in ((winmain_instance_gate, instance), (command_options_phase, options)):
            for file, expected in manifest["sources_sha256"].items():
                if digest(directory / "source" / file) != expected:
                    raise ValueError(f"WinMain ownership source changed: {file}")
                if file.startswith("registry_initializers."):
                    sources = [source / file for _, source, names, _, _ in source_dirs if file in names]
                    if len(sources) != 1 or digest(sources[0]) != expected:
                        raise ValueError(f"WinMain command options uses a different registry destructor: {file}")

    if argv_descriptor_registration is not None:
        descriptor = manifests["argv_descriptor_registration"]
        if (descriptor["graph_pins"] != earlier["graph_pins"] or descriptor["argv_registration_va"] != 0x43C000
                or descriptor["argv_owner_va"] != 0x154C658 or descriptor["argv_once_guard_va"] != 0x154C65C
                or descriptor["descriptor_root_va"] != 0x155CF18 or descriptor["listener_root_va"] != 0x155CF3C
                or descriptor["policy_va"] != 0x502170):
            raise ValueError("argv descriptor evidence does not match the original callback objects and policy stop")
        for file, expected in descriptor["sources_sha256"].items():
            if digest(argv_descriptor_registration / "source" / file) != expected:
                raise ValueError(f"argv descriptor registration source changed: {file}")
            if file.startswith("argv_descriptor_"):
                continue
            dependencies = [directory / file for _, directory, files, _, _ in source_dirs if file in files]
            if len(dependencies) != 1 or digest(dependencies[0]) != expected:
                raise ValueError(f"argv descriptor registration uses a different shared dependency: {file}")

    if policy_bootstrap is not None:
        policy = manifests["policy_bootstrap"]
        if (policy["graph_pins"] != earlier["graph_pins"] or policy["policy_entry_va"] != 0x502170
                or policy["first_unresolved_va"] != 0x4FA200 or policy["cpu_mhz_va"] != 0x155CCBC
                or policy["qpc_origin_va"] != 0x1562B20 or policy["qpc_frequency_va"] != 0x1562B28
                or policy["qpc_initialized_va"] != 0x1562D31):
            raise ValueError("configuration policy bootstrap differs from the original clock, state or mount boundary")
        for file in ("policy_bootstrap.cpp", "policy_bootstrap.hpp"):
            if digest(policy_bootstrap / "source" / file) != policy["sources_sha256"][file]:
                raise ValueError(f"configuration policy bootstrap source changed: {file}")

    if data_mount is not None:
        mount = manifests["data_mount"]
        lookup = manifests["policy_option_lookup"]
        if mount["graph_pins"] != earlier["graph_pins"] or lookup["graph_pins"] != earlier["graph_pins"]:
            raise ValueError("mount and option lookup use different graph pins")
        if lookup["lookup_va"] != 0x4F4CF0 or lookup["input_vector_va"] != 0x155D008:
            raise ValueError("mount option lookup does not attest the original live argument vector")
        original = mount["original"]
        if (original["entry"] != 0x4FA200 or original["local_publish"] != 0x155D018
                or original["path_publish"] != 0x155D01C or original["cached_path"] != 0x15625E8
                or original["retain_target"] != 0x4C65C0
                or not any(case["case"] == "actual argv dataPath override" for case in mount["cases"])):
            raise ValueError("mount source does not preserve the original two published owners and cache")
        for directory, evidence, module_sources in (
                (data_mount, mount, ("data_mount.cpp", "data_mount.hpp")),
                (policy_option_lookup, lookup, ("policy_option_lookup.cpp", "policy_option_lookup.hpp"))):
            for file in module_sources:
                if digest(directory / "source" / file) != evidence["sources_sha256"][file]:
                    raise ValueError(f"mount or option lookup source changed: {file}")
        for file in ("command_options_prefix.hpp", "registry_initializers.hpp"):
            expected = lookup["sources_sha256"].get(file)
            if expected is not None:
                dependencies = [source / file for _, source, names, _, _ in source_dirs if file in names]
                if len(dependencies) != 1 or digest(dependencies[0]) != expected:
                    raise ValueError(f"owned option lookup used a different live argv layout: {file}")
    if policy_options is not None:
        policy = manifests["policy_options"]
        if (policy["graph_pins"] != manifests["data_mount"]["graph_pins"]
                or policy["policy_resume_va"] != 0x502182 or policy["first_unexecuted_va"] != 0x5023D7
                or policy["configuration_owner_va"] != 0x155D040
                or policy["configuration_constructor_va"] != 0x1386870
                or policy["prime_bank_va"] != 0x14F2C30
                or policy["controlled_imports"]["purecall_setter_slot"] != 0x1405518):
            raise ValueError("configuration policy uses different graph pins or startup owners")
        filenames = ("policy_options.cpp", "policy_options.hpp", "policy_option_lookup.cpp",
                     "policy_option_lookup.hpp", "command_options_prefix.hpp", "config_initializers.cpp",
                     "config_initializers.hpp", "image_buffer_initializers.hpp", "prime_bucket_table.hpp",
                     "registry_initializers.hpp")
        for filename in filenames:
            candidates = [source / filename for _, source, names, _, _ in source_dirs if filename in names]
            if len(candidates) != 1 or digest(candidates[0]) != policy["sources_sha256"][filename]:
                raise ValueError(f"configuration policy dependency changed: {filename}")
    if core_config is not None:
        root = manifests["config_root"]
        core = manifests["core_config"]
        if (root["graph_pins"] != manifests["policy_options"]["graph_pins"]
                or core["graph_pins"] != root["graph_pins"]
                or root["roots_and_aliases"]["lazy_publication"] != [0x5023D7, 0x50240B]
                or root["registry"]["published_global"] != 0x155CFDC
                or core["policy_resume_va"] != 0x50240B or core["policy_return_va"] != 0x5024EC
                or core["primary_root_va"] != 0x155CFDC or core["secondary_provider_va"] != 0x155CFD8
                or core["shared_tracker_va"] != 0x155CF18 or core["core_descriptor_va"] != 0x1BF0774
                or core["configuration_owner_va"] != 0x155D040
                or manifests["platform"]["globals"]["tls2"]["va"] != 0x1502E04):
            raise ValueError("Core configuration uses different graph pins or startup owners")
        for key, filename in (("config_root", "config-root-manifest.json"),
                              ("policy_options", "policy-options-manifest.json"),
                              ("argv_descriptor_registration", "argv-descriptor-registration-manifest.json")):
            receipt = next(manifest for module, _, _, manifest, _ in source_dirs if module == key)
            expected = [value for name, value in core["owner_receipts"].items() if Path(name).name == filename]
            if expected != [digest(receipt)]:
                raise ValueError(f"Core configuration used a different owner receipt: {filename}")
        for filename in ("config_root.cpp", "config_root.hpp", "policy_core_config.cpp", "policy_core_config.hpp",
                         "argv_descriptor_registration.cpp", "argv_descriptor_registration.hpp",
                         "argv_descriptor_prime_bindings.hpp", "config_initializers.hpp", "image_buffer_initializers.hpp",
                         "registry_initializers.hpp"):
            candidates = [source / filename for _, source, names, _, _ in source_dirs if filename in names]
            if len(candidates) != 1 or digest(candidates[0]) != core["sources_sha256"][filename]:
                raise ValueError(f"Core configuration dependency changed: {filename}")
    if wrapper_checkpoint is not None:
        late = manifests["policy_wrapper_handoff"]
        wrapper = manifests["wrapper_checkpoint"]
        if (wrapper["graph_pins"] != manifests["core_config"]["graph_pins"]
                or late["graph_pins"] != wrapper["graph_pins"]
                or late["core_return_va"] != 0x5024EC or late["constructor_resume_va"] != 0xBDB186
                or late["wrapper_va"] != 0x401DF0 or wrapper["wrapper_va"] != 0x401DF0
                or late["controlled_runtime_boundary"] != 0x570410 or wrapper["first_unexecuted_va"] != 0x570410
                or late["configuration_callback_slots"] != [0x15160A4, 0x15160A8]
                or wrapper["runtime_result_synthesized"] is not False):
            raise ValueError("forward WinMain wrapper changes the constructor, callback, or game-core boundary")
        previous = next(manifest for name, _, _, manifest, _ in source_dirs if name == "policy_wrapper_handoff")
        if digest(previous) != wrapper["predecessor_sha256"]:
            raise ValueError("wrapper checkpoint used a different late constructor receipt")
        for filename in ("game_wrapper.cpp", "game_wrapper.hpp", "game_entry_prefix.hpp",
                         "policy_wrapper_handoff.cpp", "policy_wrapper_handoff.hpp",
                         "policy_core_config.cpp", "policy_core_config.hpp", "command_options_prefix.hpp"):
            candidates = [source / filename for _, source, names, _, _ in source_dirs if filename in names]
            if len(candidates) != 1 or digest(candidates[0]) != wrapper["source_sha256"][filename]:
                raise ValueError(f"wrapper checkpoint dependency changed: {filename}")
        for filename in ("policy_wrapper_handoff.cpp", "policy_wrapper_handoff.hpp"):
            if late["source_sha256"][filename] != wrapper["source_sha256"][filename]:
                raise ValueError(f"late constructor implementation changed: {filename}")
    if runtime_profile_handoff is not None:
        handoff = manifests["runtime_profile_handoff"]
        if (handoff["graph_pins"] != manifests["wrapper_checkpoint"]["graph_pins"]
                or handoff["first_profile_call_va"] != 0x570430 or handoff["profile_entry_va"] != 0x7DBD60
                or handoff["runtime_start_va"] != 0x570410 or handoff["adapter_description_boundary_va"] != 0x7E1E94
                or handoff["runtime_owner_va"] != 0x1570EA0 or handoff["runtime_descriptor_va"] != 0x142E570
                or handoff["runtime_owner_bytes"] != 196 or handoff["published_root_va"] != 0x155CFDC
                or handoff["core_descriptor_va"] != 0x1BF0774 or handoff["core_configuration_va"] != 0x155D040
                or handoff["profile_body_executed"] is not False
                or handoff["allocator_tls_va"] != manifests["platform"]["globals"]["tls0"]["va"]
                or handoff["allocator_tls_va"] != 0x15496A0 or handoff["allocator_tls_platform_index"] != 0
                or handoff["lock_frame_tls_va"] != manifests["platform"]["globals"]["tls2"]["va"]
                or handoff["lock_frame_tls_va"] != 0x1502E04 or handoff["lock_frame_tls_platform_index"] != 2):
            raise ValueError("runtime owner handoff uses different startup, allocator, or registry boundaries")
        wrapper_manifest = next(manifest for module, _, _, manifest, _ in source_dirs if module == "wrapper_checkpoint")
        prior_wrapper = [value for path, value in handoff["previous_receipts_sha256"].items()
                         if Path(path).name == "game-wrapper-checkpoint-manifest.json"]
        if prior_wrapper != [digest(wrapper_manifest)]:
            raise ValueError("runtime handoff used different WinMain wrapper evidence")
        expected_hashes = handoff["sources_sha256"]
        for module, source, names, _, _ in source_dirs:
            if module == "core_config":
                for name in names:
                    if digest(source / name) != expected_hashes[name]:
                        raise ValueError(f"live Core owner source changed: {name}")
        for module, source, names, _, _ in source_dirs:
            if module == "runtime_profile_handoff":
                for name in names:
                    if digest(source / name) != expected_hashes[name]:
                        raise ValueError(f"runtime handoff source changed: {name}")
    if dxgi_adapter_continuation is not None:
        scan = manifests["dxgi_adapter_continuation"]
        if (scan["graph_pins"] != manifests["runtime_profile_handoff"]["graph_pins"]
                or scan["adapter_description_boundary_va"] != 0x7E1E94
                or scan["first_profile_call_va"] != 0x570430 or scan["profile_entry_va"] != 0x7DBD60):
            raise ValueError("DXGI continuation differs from the adapter or profile boundary")
        expected_hashes = scan["sources_sha256"]
        for module, source, names, _, _ in source_dirs:
            if module == "dxgi_adapter_continuation":
                for name in names:
                    if digest(source / name) != expected_hashes[name]:
                        raise ValueError(f"DXGI continuation source changed: {name}")
            if module == "runtime_profile_handoff":
                for name in ("runtime_render_bridge.cpp", "runtime_render_bridge.hpp",
                             "runtime_settings.cpp", "runtime_settings.hpp", "dxgi_config_prefix.hpp"):
                    if digest(source / name) != expected_hashes[name]:
                        raise ValueError(f"DXGI continuation dependency changed: {name}")
    if package_provider is not None:
        names = ("window_profile", "defaults_persistence", "second_apply", "package_provider")
        if any(manifests[name]["graph_pins"] != manifests["dxgi_adapter_continuation"]["graph_pins"] for name in names):
            raise ValueError("settings and package receipts use different graph pins")
        window = manifests["window_profile"]
        writer = manifests["defaults_persistence"]
        apply = manifests["second_apply"]
        package = manifests["package_provider"]
        if (window["original_handoffs"]["profile_call"] != [0x570430, 0x7DBD60]
                or window["original_handoffs"]["returned_missing_and_automatic"] != 0x570435
                or writer["startup_begin"] != 0x570435 or writer["next_apply"] != 0x570449
                or apply["startup_begin"] != 0x570447 or apply["end_before_tick_flag_reset"] != 0x57044E
                or package["startup_begin"] != 0x57044E or package["startup_end"] != 0x57047A
                or package["object_bytes"] != 960 or package["descriptor_va"] != 0x1479698
                or package["publication_va"] != 0x155D000 or package["cleared_flag_va"] != 0x156660C):
            raise ValueError("profile and package receipts do not join the verified WinMain path")
        for module, source, filenames, _, _ in source_dirs:
            if module in names:
                if any(digest(source / name) != manifests[module]["sources_sha256"][name] for name in filenames):
                    raise ValueError(f"settings or package source changed: {module}")
    if package_core is not None:
        names = ("heartbeat_core", "core_main", "package_core")
        heartbeat = manifests["heartbeat_core"]
        main = manifests["core_main"]
        handoff = manifests["package_core"]
        if (any(manifests[name]["graph_pins"] != manifests["package_provider"]["graph_pins"] for name in names)
                or heartbeat["startup_begin"] != 0x57047A or heartbeat["first_genuine_core_continuation"] != 0x4D9E7A
                or main["startup_begin"] != 0x4D9E7A or main["first_genuine_core_continuation"] != 0x56EE66
                or handoff["startup_begin"] != 0x57047A or handoff["positive_pause"] != 0x5704BE
                or handoff["default_pause"] != 0x56EE66 or handoff["core_owner_bytes"] != 0x440
                or handoff["core_owner_publication_va"] != 0x155CCB0 or handoff["owned_argv_va"] != 0x155D008
                or heartbeat["core_owner_slot"] != 0x155CCB0 or main["core_owner_slot"] != 0x155CCB0
                or heartbeat["core_owner_bytes"] != 0x440 or main["core_owner_bytes"] != 0x440):
            raise ValueError("heartbeat and core receipts do not preserve the proven publication and timing boundaries")
        package_receipt = next(manifest for module, _, _, manifest, _ in source_dirs if module == "package_provider")
        if digest(package_receipt) != handoff["prior_package_manifest_sha256"]:
            raise ValueError("package-to-core bridge used a different installed-package proof")
        source = next(source for module, source, _, _, _ in source_dirs if module == "package_core")
        for filename in ("package_core_adapter.cpp", "package_core_adapter.hpp", "heartbeat.cpp", "heartbeat.hpp",
                         "core_main_context.cpp", "core_main_context.hpp"):
            if digest(source / filename) != handoff["sources_sha256"][filename]:
                raise ValueError(f"package-to-core implementation changed: {filename}")
        for filename in ("core_main_context.cpp", "core_main_context.hpp"):
            if handoff["sources_sha256"][filename] != main["sources_sha256"][filename]:
                raise ValueError(f"main timing owner implementation changed: {filename}")
    if frontend_bootstrap is not None:
        frontend = manifests["frontend_bootstrap"]
        if (frontend["graph_pins"] != manifests["package_core"]["graph_pins"]
                or frontend["core_resume_va"] != 0x56EE66 or frontend["first_unexecuted_va"] != 0x56EED3
                or frontend["core_publication_va"] != 0x155CCB0 or frontend["core_owner_size"] != 0x440
                or frontend["frontend_child_offset"] != 0xAC or frontend["frontend_child_va"] != 0x596AF0
                or frontend["frontend_child_size"] != 0x44 or frontend["frontend_event_offset"] != 0x438):
            raise ValueError("frontend bootstrap differs from the verified derived owner and event sites")
        main_receipt = next(manifest for module, _, _, manifest, _ in source_dirs if module == "core_main")
        if digest(main_receipt) != frontend["preceding_receipt_sha256"]:
            raise ValueError("frontend bootstrap used a different main-owner proof")
        source = next(source for module, source, _, _, _ in source_dirs if module == "frontend_bootstrap")
        for filename in ("frontend_bootstrap.cpp", "frontend_bootstrap.hpp"):
            if digest(source / filename) != frontend["source_sha256"][filename]:
                raise ValueError(f"frontend ownership implementation changed: {filename}")
    if live_forced_profile is not None:
        forced = manifests["live_forced_profile"]
        handoffs = forced["original_handoffs"]
        if (forced["graph_pins"] != manifests["dxgi_adapter_continuation"]["graph_pins"]
                or handoffs["profile_call"] != [0x570430, 0x7DBD60]
                or handoffs["forced_profile_callsite"] != 0x7DCE64 or handoffs["forced_renderer_producer"] != 0x5C1450
                or handoffs["forced_profile_resume"] != 0x7DCE97 or handoffs["returned_profile"] != 0x570435
                or handoffs["second_apply_callsite"] != 0x570449 or handoffs["second_apply_return"] != 0x57044E):
            raise ValueError("forced profile receipt does not join the current profile and package startup path")
        for module, source, filenames, _, _ in source_dirs:
            if module == "live_forced_profile":
                expected = filenames
            elif module == "runtime_profile_handoff":
                expected = ("dxgi_config_prefix.hpp", "runtime_settings.cpp", "runtime_settings.hpp")
            elif module == "startup_reserve_pool":
                expected = ("startup_reserve_pool.cpp", "startup_reserve_pool.hpp")
            else:
                continue
            for filename in expected:
                if digest(source / filename) != forced["sources_sha256"][filename]:
                    raise ValueError(f"forced profile dependency changed: {filename}")
    if registry_parent_inventory is not None:
        early = manifests["early_registry_headers"]
        ranges = manifests["frontend_type_ranges"]
        if (early["graph_pins"] != manifests["frontend_bootstrap"]["graph_pins"]
                or ranges["graph_pins"] != early["graph_pins"]
                or ranges["original_enclosing_callsite"] != 0x56EED3 or ranges["next_original_va"] != 0x56EED8
                or early["module_va"] != 0x14F2800):
            raise ValueError("owner census does not attach to the verified frontend registry boundary")
        for module, source, names, _, _ in source_dirs:
            if module in ("early_registry_headers", "frontend_type_ranges"):
                expected = early["sources_sha256"] if module == "early_registry_headers" else ranges["source_sha256"]
                if any(digest(source / filename) != expected[filename] for filename in names):
                    raise ValueError(f"typed registry evidence changed: {module}")
    if local_mount_reacquire is not None:
        local = manifests["local_mount_reacquire"]
        mount = manifests["data_mount"]
        original = local["original"]
        if (local["graph_pins"] != mount["graph_pins"] or original["callsite"] != 0x56EEF2
                or original["entry"] != 0x55D460 or original["stop"] != 0x55D4AF
                or original["core_slot"] != 0xB8 or original["local_publish"] != 0x155D018
                or original["path_publish"] != 0x155D01C or original["temporary_cache"] != 0x15626F0
                or original["critical_section_tls_slot"] != manifests["platform"]["globals"]["tls2"]["va"]
                or original["critical_section_tls_slot"] != 0x1502E04
                or original["earlier_crt_cpp_count"] != 1 + len(extra)):
            raise ValueError("local reacquisition does not join the live Core, TLS and mount owner")
        old_mount = next(manifest for module, _, _, manifest, _ in source_dirs if module == "data_mount")
        if local["prior_mount_manifest_sha256"] != digest(old_mount):
            raise ValueError("local reacquisition used a different initial mount receipt")
        for filename in ("policy_option_lookup.cpp", "policy_option_lookup.hpp", "command_options_prefix.hpp"):
            candidates = [source / filename for _, source, names, _, _ in source_dirs if filename in names]
            if len(candidates) != 1 or digest(candidates[0]) != local["sources_sha256"][filename]:
                raise ValueError(f"local reacquisition argv lookup changed: {filename}")
    if published_package_mount is not None:
        package = manifests["published_package_mount"]
        boundary = package["additional_boundary"]
        provider = next(manifest for module, _, _, manifest, _ in source_dirs if module == "package_provider")
        if (package["graph_pins"] != local["graph_pins"] or package["original"] != original
                or package["prior_mount_manifest_sha256"] != local["prior_mount_manifest_sha256"]
                or package["installed_provider_receipt_sha256"] != digest(provider)
                or boundary["begin"] != original["stop"] or boundary["stop"] != 0x55D502
                or boundary["borrowed_publication_va"] != 0x155D000
                or boundary["descriptor_va"] != 0x1479698 or boundary["path_offset"] != 0x120
                or boundary["verified_virtual_calls"] != [0xBD2670, 0xBD26A0]):
            raise ValueError("package mounting does not join the local mount and win32 path handoff")
        for module, source, names, _, _ in source_dirs:
            if module in ("package_provider", "policy_option_lookup", "command_options_phase"):
                for name in names:
                    if name in package["sources_sha256"] and digest(source / name) != package["sources_sha256"][name]:
                        raise ValueError(f"mounted package dependency changed: {module}/{name}")
    if frontend_resource_prefix is not None:
        frontend = manifests["frontend_resource_prefix"]
        if (frontend["image_sha256"] != package["image_sha256"] or frontend["graph_pins"] != package["graph_pins"]
                or frontend["entry_va"] != boundary["stop"] or frontend["data_lookup_va"] != 0x4D4210
                or frontend["positive_next_va"] != 0x55D642 or frontend["missing_data_next_va"] != 0x55D818):
            raise ValueError("frontend resources do not join the verified package mount and overlay branches")
        package_sources, package_manifest = next(
            (source, manifest) for module, source, _, manifest, _ in source_dirs if module == "published_package_mount"
        )
        if frontend["prior_package_manifest_sha256"] != digest(package_manifest):
            raise ValueError("frontend resource replay used a different package receipt")
        frontend_sources = next(source for module, source, _, _, _ in source_dirs if module == "frontend_resource_prefix")
        for name in ("data_mount.cpp", "data_mount.hpp"):
            if (digest(frontend_sources / name) != frontend["source_sha256"][name] or
                    digest(package_sources / name) != frontend["prior_package_source_sha256"][name]):
                raise ValueError(f"frontend resource source changed: {name}")
            prior_source = (package_sources / name).read_bytes()
            # The prefix extends each public mount unit within its existing namespace.
            if not (frontend_sources / name).read_bytes().startswith(prior_source.rstrip().removesuffix(b"}").rstrip()):
                raise ValueError(f"frontend resource source alters the verified package mount: {name}")
    for module, source, names, _, _ in source_dirs:
        if module in ("local_mount_reacquire", "published_package_mount"):
            for name in names:
                if digest(source / name) != manifests[module]["sources_sha256"][name]:
                    raise ValueError(f"mount continuation source changed: {module}/{name}")
    if installed_overlay_provider is not None:
        overlay = manifests["installed_overlay_provider"]
        input_files = frontend["installed_read_only_inputs"]
        predecessor_digests = {digest(manifest) for module, _, _, manifest, _ in source_dirs
                               if module in ("frontend_resource_prefix", "package_provider")}
        installed_archive = input_files["Dist\\win32\\overlay-00.fbrb"]
        if (overlay["graph_pins"] != frontend["graph_pins"]
                or set(overlay["dependency_receipts"].values()) != predecessor_digests
                or overlay["original_start"] != frontend["positive_next_va"] or overlay["original_end"] != 0x55D662
                or overlay["constructor_va"] != 0x4DE490
                or overlay["installed_overlay"]["sha256"] != installed_archive["sha256"]
                or overlay["installed_overlay"]["size"] != installed_archive["size"]):
            raise ValueError("overlay provider receipt does not join the verified mounted archive")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "installed_overlay_provider")
        for name in names:
            if digest(source / name) != overlay["sources_sha256"][name]:
                raise ValueError(f"overlay provider source changed: {name}")
    if secure_profile_prelude is not None:
        profile = manifests["secure_profile_prelude"]
        if (profile["graph_pins"] != frontend["graph_pins"]
                or profile["entry_va"] != frontend["missing_data_next_va"] or profile["next_original_va"] != 0x55D948
                or profile["original_return_va"] != 0x56EEF7
                or profile["installed_manifest_sha256"] != package["installed_manifest_sha256"]
                or any(profile["source_sha256"][name] != frontend["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp"))):
            raise ValueError("secure profile prelude does not join the verified /data miss")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "secure_profile_prelude")
        for name in names:
            if digest(source / name) != profile["source_sha256"][name]:
                raise ValueError(f"secure profile source changed: {name}")
    if primary_overlay_publication is not None:
        publication = manifests["primary_overlay_publication"]
        evidence = {module: digest(manifest) for module, _, _, manifest, _ in source_dirs
                    if module in ("frontend_resource_prefix", "installed_overlay_provider")}
        if (publication["graph_pins"] != overlay["graph_pins"]
                or publication["incoming_receipt_sha256"] != evidence["frontend_resource_prefix"]
                or publication["constructor_receipt_sha256"] != evidence["installed_overlay_provider"]
                or publication["original_start"] != overlay["original_end"] or publication["original_end"] != 0x55D6C9
                or any(frontend["source_sha256"][name] != checksum
                       for name, checksum in publication["verified_active_frontend_source"].items())
                or any(overlay["sources_sha256"][name] != publication["source_sha256"][name]
                       for name in ("overlay_provider.cpp", "overlay_provider.hpp"))):
            raise ValueError("primary publication does not join the active mount and overlay reader")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "primary_overlay_publication")
        for name in names:
            if digest(source / name) != publication["source_sha256"][name]:
                raise ValueError(f"primary overlay mount source changed: {name}")
    if secure_profile_return is not None:
        returned = manifests["secure_profile_return"]
        if (returned["graph_pins"] != profile["graph_pins"]
                or returned["entry_va"] != profile["next_original_va"]
                or returned["return_to_original_va"] != profile["original_return_va"]
                or returned["mounted_aliases"] != ["/data/local/", "/pbhome/"]
                or not returned["cached_path_provider_survives"]
                or any(publication["source_sha256"][name] != returned["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp"))
                or any(profile["source_sha256"][name] != returned["source_sha256"][name]
                       for name in ("frontend_profile_prelude.cpp", "frontend_profile_prelude.hpp"))):
            raise ValueError("secure profile return does not join the verified profile and mount owners")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "secure_profile_return")
        for name in names:
            if digest(source / name) != returned["source_sha256"][name]:
                raise ValueError(f"secure profile publication source changed: {name}")
    if build_overlay_continuation is not None:
        build = manifests["build_overlay_continuation"]
        names, predecessor = next(
            (names, evidence) for module, _, names, evidence, _ in source_dirs
            if module == "primary_overlay_publication"
        )
        if (build["graph_pins"] != publication["graph_pins"] or
                build["incoming_receipt_sha256"] != digest(predecessor) or
                build["original_build_start"] != publication["original_end"] or build["original_build_end"] != 0x55D81C or
                build["overlay_sha256"] != overlay["installed_overlay"]["sha256"] or
                any(build["verified_primary_publication_source"][name] != publication["source_sha256"][name] for name in names)):
            raise ValueError("build overlay does not join the verified primary overlay resource phase")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "build_overlay_continuation")
        for name in names:
            if digest(source / name) != build["source_sha256"][name]:
                raise ValueError(f"build overlay source changed: {name}")
    if normal_profile_return is not None:
        normal = manifests["normal_profile_return"]
        if (normal["graph_pins"] != build["graph_pins"] or normal["original_overlay_join_va"] != build["original_build_end"]
                or normal["entry_va"] != profile["next_original_va"]
                or normal["overlay_references_preserved"] != [1, 1, 1, 1]
                or normal["cached_path_provider_references_preserved"] != 4
                or normal["installed_inputs"] != {"overlay-00.fbrb": build["overlay_sha256"],
                                                   "build_overlay-00.fbrb": build["build_overlay_sha256"],
                                                   "package.mft": profile["installed_manifest_sha256"]}
                or normal["return_to_original_va"] != profile["original_return_va"]
                or any(normal["source_sha256"][name] != build["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp"))
                or any(normal["source_sha256"][name] != profile["source_sha256"][name]
                       for name in ("frontend_profile_prelude.cpp", "frontend_profile_prelude.hpp"))
                or any(normal["source_sha256"][name] != returned["source_sha256"][name]
                       for name in ("frontend_profile_publication.cpp", "frontend_profile_publication.hpp"))):
            raise ValueError("normal profile return does not join the verified two-overlay and profile owners")
    if derived_config_prefix is not None:
        derived = manifests["derived_config_prefix"]
        if (derived["graph_pins"] != returned["graph_pins"]
                or derived["startup_begin"] != returned["return_to_original_va"]
                or normal_profile_return is not None and derived["startup_begin"] != normal["return_to_original_va"]
                or derived["provider_core_offset"] != original["core_slot"]
                or derived["provider_publication_va"] != original["local_publish"]
                or derived["prior_call_va"] != original["callsite"]
                or derived["state_flag_va"] != 0x155CCC4 or derived["scratch_index_count_va"] != 0x155CCC8
                or derived["next_call_boundary"] != 0x557655 or derived["next_target"] != original["mount_alias"]):
            raise ValueError("derived config prefix does not join the verified resource return and live Core mount")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "derived_config_prefix")
        for name in names:
            if digest(source / name) != derived["sources_sha256"][name]:
                raise ValueError(f"derived config source changed: {name}")
    if normal_scratch_handoff is not None:
        scratch = manifests["normal_scratch_handoff"]
        predecessor = {manifest.name: digest(manifest) for module, _, _, manifest, _ in source_dirs
                       if module in ("build_overlay_continuation", "normal_profile_return")}
        if (scratch["graph_pins"] != derived["graph_pins"] or scratch["caller_begin"] != derived["startup_begin"]
                or scratch["caller_end"] != 0x56606A
                or any(scratch["dependencies_sha256"].get(name) != checksum for name, checksum in predecessor.items())
                or scratch["installed_assets_sha256"] != [build["overlay_sha256"], build["build_overlay_sha256"]]
                or not scratch["derived_prefix_source_sha256"] or not scratch["mounted_cleanup_evidence"]):
            raise ValueError("normal scratch handoff does not join the verified derived config context")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "normal_scratch_handoff")
        for name in names:
            if digest(source / name) != scratch["source_sha256"][name]:
                raise ValueError(f"normal scratch source changed: {name}")
    if secure_scratch_handoff is not None:
        secure_scratch = manifests["secure_scratch_handoff"]
        if (secure_scratch["graph_pins"] != scratch["graph_pins"]
                or secure_scratch["entry_va"] != returned["return_to_original_va"]
                or secure_scratch["normal_regression_fixture_sha256"] != digest(normal_scratch_handoff / "build/fixture.exe")
                or secure_scratch["next_original_va"] != scratch["caller_end"]
                or secure_scratch["secure_physical_archive_probes"] != 0
                or secure_scratch["configuration_fallback"] != "absent"
                or secure_scratch["retained_core_reference_delta"] != 1
                or secure_scratch["mounted_scratch_references"] != 2
                or any(secure_scratch["source_sha256"][name] != scratch["source_sha256"][name]
                       for name in ("derived_config.cpp", "derived_config.hpp"))):
            raise ValueError("secure scratch receipt does not join the verified secure caller and retained scratch context")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "secure_scratch_handoff")
        for name in names:
            if digest(source / name) != secure_scratch["source_sha256"][name]:
                raise ValueError(f"secure scratch source changed: {name}")
    if live_config_registry is not None:
        live_config = manifests["live_config_registry"]
        incoming = next(manifest for module, _, _, manifest, _ in source_dirs if module == "normal_scratch_handoff")
        if (live_config["graph_pins"] != scratch["graph_pins"]
                or live_config["actual_caller_begin"] != scratch["caller_end"]
                or live_config["actual_caller_end"] != 0x5660FF
                or live_config["animation"]["descriptor_va"] != 0x1C0B858
                or live_config["animation"]["configuration_va"] != 0x18949D4
                or live_config["dependencies_sha256"].get(incoming.name) != digest(incoming)):
            raise ValueError("live config normalization does not join the verified normal scratch and Animation bindings")
        for module, dependency, names, manifest, _ in source_dirs:
            if module in ("config_root", "core_config", "live_forced_profile"):
                if (module == "live_forced_profile"
                        and live_config["dependencies_sha256"].get(manifest.name) != digest(manifest)):
                    raise ValueError("live config normalization used a different Render receipt")
                for name in names:
                    if name in live_config["source_sha256"] and digest(dependency / name) != live_config["source_sha256"][name]:
                        raise ValueError(f"live config registry dependency changed: {module}/{name}")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "live_config_registry")
        for name in names:
            if digest(source / name) != live_config["source_sha256"][name]:
                raise ValueError(f"live config registry source changed: {name}")
    if secure_config_registry is not None:
        secure_registry = manifests["secure_config_registry"]
        if (secure_registry["graph_pins"] != live_config["graph_pins"]
                or secure_registry["scratch_predecessor_sha256"] != secure_scratch["original_evidence_sha256"]
                or secure_registry["entry_va"] != secure_scratch["next_original_va"]
                or secure_registry["entry_va"] != live_config["actual_caller_begin"]
                or secure_registry["next_original_va"] != live_config["actual_caller_end"]
                or secure_registry["animation_descriptor_va"] != live_config["animation"]["descriptor_va"]
                or secure_registry["configuration_object_va"] != live_config["animation"]["configuration_va"]
                or any(secure_registry["source_sha256"][name] != live_config["source_sha256"][name]
                       for name in ("normalize_config.cpp", "normalize_config.hpp"))
                or any(secure_registry["source_sha256"][name] != secure_scratch["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp", "derived_config.cpp", "derived_config.hpp"))):
            raise ValueError("secure config normalization does not join the verified no-I/O scratch and live Animation bindings")
    if forced_secure_registry is not None:
        forced_secure = manifests["forced_secure_registry"]
        producer = forced_secure["forced_render"]
        normal = next(manifest for module, _, _, manifest, _ in source_dirs if module == "live_config_registry")
        if (forced_secure["graph_pins"] != secure_registry["graph_pins"]
                or forced_secure["scratch_predecessor_sha256"] != secure_registry["scratch_predecessor_sha256"]
                or forced_secure["entry_va"] != secure_registry["entry_va"]
                or forced_secure["next_original_va"] != secure_registry["next_original_va"]
                or forced_secure["animation_descriptor_va"] != secure_registry["animation_descriptor_va"]
                or forced_secure["configuration_object_va"] != secure_registry["configuration_object_va"]
                or producer["selectors"] != [9, 10, 11] or producer["producer"] != 0x5C1450
                or producer["producer_callsite"] != 0x7DCE64
                or producer["normal_manifest_sha256"] != digest(normal)
                or producer["normal_capture_sha256"] != digest(live_config_registry / "input-vectors.json")
                or any(forced_secure["source_sha256"][name] != secure_registry["source_sha256"][name]
                       for name in ("normalize_config.cpp", "normalize_config.hpp", "data_mount.cpp", "data_mount.hpp"))
                or any(forced_secure["source_sha256"][name] != live_config["source_sha256"][name]
                       for name in ("render_publication.cpp", "render_publication.hpp"))):
            raise ValueError("forced secure registry does not share the verified Render, scratch and Animation inputs")
    if live_game_guid is not None:
        guid = manifests["live_game_guid"]
        settings = manifests["live_settings_sequence"]
        for module in ("live_game_guid", "live_settings_sequence"):
            manifest = manifests[module]
            if manifest["graph_pins"] != live_config["graph_pins"]:
                raise ValueError(f"live settings graph pins changed: {module}")
            source, names = next((source, names) for candidate, source, names, _, _ in source_dirs
                                 if candidate == module)
            for name in names:
                if digest(source / name) != manifest.get("source_sha256", manifest.get("sources_sha256"))[name]:
                    raise ValueError(f"live settings source changed: {module}/{name}")
        live_receipts = {manifest.name: digest(manifest) for module, _, _, manifest, _ in source_dirs
                         if module in ("live_config_registry", "live_forced_profile")}
        if (guid["actual_caller_begin"] != live_config["actual_caller_end"]
                or guid["actual_caller_end"] != 0x56617A
                or guid["guid_descriptor"]["original_va"] != 0x1BF3BC0
                or guid["guid_descriptor"]["counter_offset"] != 0x20
                or guid["pool"]["owner_va"] != 0x155D0B4 or guid["pool"]["size"] != 0x280000
                or guid["pool"]["descriptor_lock_va"] != 0x1561AA0 or guid["pool"]["pool_lock_va"] != 0x1561CC0
                or any(guid["dependencies_sha256"].get(name) != checksum for name, checksum in live_receipts.items())
                or settings["start"] != live_config["actual_caller_end"] or settings["first_open"] != 0x566AE3
                or settings["forced_donor_sha256"] != digest(live_config_registry / "input-vectors.json")
                or settings["live_settings_count"] != 15 or settings["checked_owner_identity_offset"] != 4
                or settings["live_guid_hook"] != "bind_live_game_settings_callback"
                or settings["guid_pool"] != guid["pool"]["owner_va"]
                or settings["descriptor_lock"] != guid["pool"]["descriptor_lock_va"]
                or settings["guid_pool_lock"] != guid["pool"]["pool_lock_va"]):
            raise ValueError("live settings sequence does not join the published Animation registry and shared GUID pool")
        settings_sources = settings.get("source_sha256", settings.get("sources_sha256"))
        for name in ("game_guid_binding.cpp", "game_guid_binding.hpp", "live_guid_entropy.cpp", "live_guid_entropy.hpp",
                     "render_guid.cpp", "render_guid.hpp"):
            if settings_sources[name] != guid["source_sha256"][name]:
                raise ValueError(f"live settings publisher used a different GUID binding: {name}")
    if secure_live_settings is not None:
        secure_settings = manifests["secure_live_settings"]
        secure_registry_path = next(manifest for module, _, _, manifest, _ in source_dirs
                                    if module == "forced_secure_registry")
        shared_publisher = next(manifest for module, _, _, manifest, _ in source_dirs
                                if module == "live_settings_sequence")
        if (secure_settings["graph_pins"] != settings["graph_pins"]
                or secure_settings["shared_live_publisher_manifest_sha256"] != digest(shared_publisher)
                or secure_settings["entry_va"] != settings["start"]
                or secure_settings["next_original_va"] != settings["first_open"]
                or secure_settings["scratch_predecessor_sha256"] != secure_scratch["original_evidence_sha256"]
                or secure_settings["forced_secure_evidence_sha256"] != forced_secure["original_evidence_sha256"]
                or secure_settings["forced_secure_manifest_sha256"] != digest(secure_registry_path)
                or any(secure_settings["source_sha256"][name] != settings_sources[name]
                       for name in ("game_settings.cpp", "game_settings.hpp", "client_server_defaults.inc"))
                or any(secure_settings["source_sha256"][name] != guid["source_sha256"][name]
                       for name in ("game_guid_binding.cpp", "game_guid_binding.hpp", "render_guid.cpp", "render_guid.hpp"))
                or any(secure_settings["source_sha256"][name] != secure_scratch["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp", "derived_config.cpp", "derived_config.hpp"))):
            raise ValueError("secure settings do not share the verified live publisher and incoming registry context")
    if temporary_server is not None:
        duplicate = manifests["temporary_server"]
        server = duplicate["temporary_server"]
        if (duplicate["graph_pins"] != settings["graph_pins"] or duplicate["start"] != settings["first_open"]
                or duplicate["first_open"] != 0x566BC4
                or duplicate["forced_donor_sha256"] != settings["forced_donor_sha256"]
                or duplicate["live_guid_hook"] != settings["live_guid_hook"]
                or duplicate["checked_owner_identity_offset"] != settings["checked_owner_identity_offset"]
                or duplicate["guid_pool"] != settings["guid_pool"] or duplicate["descriptor_lock"] != settings["descriptor_lock"]
                or duplicate["guid_pool_lock"] != settings["guid_pool_lock"]
                or server["constructor"] != 0x1387890 or server["owner_bytes"] != 204 or server["descriptor"] != 0x1BF3B3C
                or server["processor_call"] != 0x566B22 or server["duplicate_lookup_call"] != 0x566B95
                or server["final_release_call"] != 0x566BC2 or server["next_call"] != 0x566BC8
                or any(duplicate["sources_sha256"][name] != guid["source_sha256"][name]
                       for name in ("game_guid_binding.cpp", "game_guid_binding.hpp", "render_guid.cpp", "render_guid.hpp",
                                    "live_guid_entropy.cpp", "live_guid_entropy.hpp"))):
            raise ValueError("temporary Server used a different settings publication, GUID binding or caller boundary")
        old_source = next(source for module, source, _, _, _ in source_dirs if module == "live_settings_sequence")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs if module == "temporary_server")
        for name in names:
            if digest(source / name) != duplicate["sources_sha256"][name]:
                raise ValueError(f"temporary Server source changed: {name}")
            prior_text = (old_source / name).read_bytes().rstrip()
            current_text = (source / name).read_bytes().rstrip()
            if (name.endswith(".inc") and current_text != prior_text or
                    not name.endswith(".inc") and not current_text.startswith(prior_text.removesuffix(b"}").rstrip())):
                raise ValueError(f"temporary Server alters the verified settings source: {name}")
    if secure_temporary_server is not None:
        secure_duplicate = manifests["secure_temporary_server"]
        predecessor = {module: digest(manifest) for module, _, _, manifest, _ in source_dirs
                       if module in ("temporary_server", "secure_live_settings")}
        if (secure_duplicate["graph_pins"] != duplicate["graph_pins"]
                or secure_duplicate["entry_va"] != secure_settings["next_original_va"]
                or secure_duplicate["entry_va"] != duplicate["start"] or secure_duplicate["next_original_va"] != duplicate["first_open"]
                or secure_duplicate["secure_settings_predecessor_manifest_sha256"] != predecessor["secure_live_settings"]
                or secure_duplicate["shared_live_publisher_manifest_sha256"] != predecessor["temporary_server"]
                or secure_duplicate["secure_settings_predecessor_evidence_sha256"] != secure_settings["original_evidence_sha256"]
                or secure_duplicate["scratch_predecessor_sha256"] != secure_scratch["original_evidence_sha256"]
                or secure_duplicate["forced_secure_evidence_sha256"] != forced_secure["original_evidence_sha256"]
                or secure_duplicate["processor_cache_va"] != 0x14F27E8
                or secure_duplicate["temporary_processor_query_va"] != 0x4BD060
                or secure_duplicate["cached_logical_processors"] != [2, 4]
                or secure_duplicate["typed_identity_callbacks_per_fixture"] != 16
                or any(secure_duplicate["source_sha256"][name] != duplicate["sources_sha256"][name]
                       for name in ("game_settings.cpp", "game_settings.hpp", "client_server_defaults.inc",
                                    "game_guid_binding.cpp", "game_guid_binding.hpp"))
                or any(secure_duplicate["source_sha256"][name] != secure_scratch["source_sha256"][name]
                       for name in ("data_mount.cpp", "data_mount.hpp", "derived_config.cpp", "derived_config.hpp"))):
            raise ValueError("secure temporary Server does not share the verified settings, cached CPU and scratch inputs")
    if startup_settings_tail is not None:
        tail = manifests["startup_settings_tail"]
        cleanup = manifests["startup_scratch_cleanup"]
        secure_cleanup = manifests["secure_startup_scratch_cleanup"]
        predecessor = next(manifest for module, _, _, manifest, _ in source_dirs if module == "temporary_server")
        if (tail["graph_pins"] != duplicate["graph_pins"] or cleanup["graph_pins"] != tail["graph_pins"]
                or secure_cleanup["graph_pins"] != tail["graph_pins"]
                or any(secure_cleanup["source_sha256"][name] != tail["source_sha256"][name]
                       for name in ("settings_tail.cpp", "settings_tail.hpp", "settings_processors.cpp", "settings_processors.hpp"))
                or tail["caller_begin"] != duplicate["first_open"] or tail["caller_end"] != 0x566C7F
                or secure_cleanup["entry_va"] != tail["caller_begin"]
                or tail["prior_manifest_sha256"] != digest(predecessor)
                or cleanup["original_start"] != 0x5414C0 or cleanup["original_end"] != 0x541521
                or secure_cleanup["original_tail_entry_va"] != duplicate["first_open"]
                or secure_cleanup["terminal_context_callee_va"] != cleanup["original_start"]
                or secure_cleanup["next_original_va"] != 0x566C88
                or secure_cleanup["temporary_predecessor_evidence_sha256"] != secure_duplicate["original_evidence_sha256"]):
            raise ValueError("Settings tail and Scratch teardown do not join the verified predecessors")
        for module, source, names, _, _ in source_dirs:
            if module in ("startup_settings_tail", "startup_scratch_cleanup"):
                for name in names:
                    if digest(source / name) != manifests[module]["source_sha256"][name]:
                        raise ValueError(f"Verified startup tail source changed: {name}")
        for name in ("data_mount.cpp", "data_mount.hpp"):
            normal_source = startup_scratch_cleanup / "source" / name
            secure_source = secure_startup_scratch_cleanup / "source" / name
            if (digest(secure_source) != secure_cleanup["source_sha256"][name]
                    or [line for line in secure_source.read_bytes().splitlines() if line.strip()]
                    != [line for line in normal_source.read_bytes().splitlines() if line.strip()]):
                raise ValueError(f"Scratch teardown source differs between normal and secure fixtures: {name}")
    if ea_jobs_arrays is not None:
        previous = secure_cleanup["next_original_va"]
        for module, source, sources, _, _ in source_dirs:
            if module in ("ea_jobs_startup", "ea_jobs_backend", "ea_jobs_arrays"):
                receipt = manifests[module]
                if (receipt["graph_pins"] != secure_cleanup["graph_pins"] or receipt["start"] != previous
                        or any(digest(source / name) != receipt["sources_sha256"][name] for name in sources)):
                    raise ValueError(f"EA Jobs does not preserve the verified predecessor or sources: {module}")
                previous = receipt["first_open"]
        if (previous != 0x557A72 or manifests["ea_jobs_startup"]["allocator_identity"] != 0x14F25D0
                or manifests["ea_jobs_backend"]["slot_count"] != 32
                or manifests["ea_jobs_arrays"]["reaches"] != previous):
            raise ValueError("EA Jobs startup does not preserve original allocation or array evidence")
        for module, path, sources, _, _ in source_dirs:
            if module in ("ea_jobs_startup", "ea_jobs_backend"):
                for name in sources:
                    if digest(path / name) != manifests["ea_jobs_arrays"]["sources_sha256"][name]:
                        raise ValueError(f"EA Jobs arrays used different prerequisite code: {name}")
    if ea_worker_request is not None:
        worker = manifests["ea_worker_request"]
        predecessor = next(manifest for module, _, _, manifest, _ in source_dirs if module == "ea_jobs_arrays")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "ea_worker_request")
        if (worker["graph_pins"] != manifests["ea_jobs_arrays"]["graph_pins"]
                or worker["preceding_manifest_sha256"] != digest(predecessor)
                or worker["external_call"] != 0x51B36E or worker["external_iat"] != 0x140560C
                or worker["original_worker_start_thunk"] != 0x51B180
                or any(digest(source / name) != worker["source_sha256"][name] for name in names)):
            raise ValueError("EA worker request used different arrays, call binding or source")
    if ea_worker_suspended is not None:
        suspended = manifests["ea_worker_suspended"]
        predecessor = next(manifest for module, _, _, manifest, _ in source_dirs if module == "ea_worker_request")
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "ea_worker_suspended")
        if (suspended["graph_pins"] != worker["graph_pins"]
                or suspended["preceding_manifest_sha256"] != digest(predecessor)
                or suspended["original_entry"] != worker["external_call"]
                or suspended["original_success_boundary"] != 0x51B3F0
                or any(digest(source / name) != suspended["source_sha256"][name] for name in names)):
            raise ValueError("Suspended EA worker used a different request, original boundary or source")
    if ea_startup_registration is not None:
        registration = manifests["ea_startup_registration"]
        source, names = next((source, names) for module, source, names, _, _ in source_dirs
                             if module == "ea_startup_registration")
        if (registration["graph_pins"] != suspended["graph_pins"]
                or registration["original_start"] != suspended["original_success_boundary"]
                or registration["original_return"] != 0x56EF18 or registration["job_completion_offset"] != 0x274
                or any(digest(source / name) != registration["source_sha256"][name] for name in names)):
            raise ValueError("EA startup registration differs from the suspended-worker evidence")
    if runtime_argv_format is not None:
        snapshot = manifests["runtime_argv_snapshot"]
        formatted = manifests["runtime_argv_format"]
        if (snapshot["graph_pins"] != registration["graph_pins"] or formatted["graph_pins"] != snapshot["graph_pins"]
                or snapshot["entry_va"] != registration["original_return"]
                or snapshot["next_original_va"] != formatted["entry_va"]
                or formatted["callsite_va"] != registration["original_next_after_format"]
                or formatted["next_original_va"] != 0x557CE0
                or formatted["owned_argv_manifest_sha256"] != snapshot["owned_argv_manifest_sha256"]
                or any(formatted["source_sha256"][name] != snapshot["source_sha256"][name]
                       for name in ("runtime_options.cpp", "runtime_options.hpp"))):
            raise ValueError("Runtime argument preparation did not preserve the worker return or argument source")
        for module, source, verified_sources, _, _ in source_dirs:
            if module in ("runtime_argv_snapshot", "runtime_argv_format"):
                if any(digest(source / name) != manifests[module]["source_sha256"][name] for name in verified_sources):
                    raise ValueError(f"Verified runtime argument source changed: {module}")
    if runtime_resource_manager is not None:
        resource_call = manifests["runtime_resource_prefix"]
        manager = manifests["runtime_resource_manager"]
        secure_manager = manifests["runtime_resource_manager_secure"]
        if (resource_call["graph_pins"] != formatted["graph_pins"] or manager["graph_pins"] != resource_call["graph_pins"]
                or resource_call["entry_va"] != formatted["next_original_va"] or resource_call["next_original_va"] != manager["entry_va"]
                or manager["next_original_va"] != 0x4B9F96
                or secure_manager["graph_pins"] != manager["graph_pins"]
                or secure_manager["entry_va"] != manager["entry_va"]
                or secure_manager["next_original_va"] != manager["next_original_va"]
                or manager["native_typed_fallback"] is not True or secure_manager["native_typed_fallback"] is not True
                or manager["fallback_flags"] != 1 or secure_manager["fallback_flags"] != 1
                or manager["secure_source_manifest_sha256"] != secure_manager["secure_source_manifest_sha256"]
                or not {0, 9, 10, 11}.issubset(manager["actual_installed_routes"])
                or any(manager["source_sha256"][name] != secure_manager["source_sha256"][name]
                       for name in ("resource_manager_prefix.cpp", "resource_manager_prefix.hpp",
                                    "default_resource_fallback.cpp", "default_resource_fallback.hpp"))):
            raise ValueError("Resource Manager receipts do not join the original formatted-argv call")
        for module, source, verified_sources, _, _ in source_dirs:
            if module in ("runtime_resource_prefix", "runtime_resource_manager"):
                if any(digest(source / name) != manifests[module]["source_sha256"][name] for name in verified_sources):
                    raise ValueError(f"Verified Resource Manager source changed: {module}")
    if resource_read_ahead is not None:
        auxiliary = manifests["resource_auxiliary_prefix"]
        request = manifests["resource_read_ahead"]
        secure_receipt = next(path for module, _, _, path, _ in source_dirs
                              if module == "runtime_resource_manager_secure")
        if (auxiliary["graph_pins"] != manager["graph_pins"] or request["graph_pins"] != auxiliary["graph_pins"]
                or auxiliary["entry_va"] != manager["next_original_va"]
                or auxiliary["preceding_manifest_sha256"] != digest(secure_receipt)
                or auxiliary["next_original_va"] != request["named_thread_constructor_va"]
                or request["external_create_pc"] != 0x517C18
                or request["original_guest_start"] != 0x517A60
                or request["registrar_manifest_sha256"] != registration["dependencies_sha256"]["registrar"]
                or auxiliary["auxiliary_bytes"] != 0x228 or auxiliary["read_ahead_bytes"] != 0x210
                or any(auxiliary["source_sha256"][name] != registration["source_sha256"][name]
                       for name in ("ea_job_completion.cpp", "ea_job_completion.hpp"))):
            raise ValueError("ReadAhead request does not match the verified Resource Manager and active job dependencies")
        for module, source, verified_sources, _, _ in source_dirs:
            if module in ("resource_auxiliary_prefix", "resource_read_ahead"):
                if any(digest(source / name) != manifests[module]["source_sha256"][name] for name in verified_sources):
                    raise ValueError(f"Verified ReadAhead startup source changed: {module}")
    if resource_read_ahead_pair is not None:
        retained = manifests["resource_read_ahead_retained"]
        pair_scope = manifests["resource_read_ahead_pair"]
        prior = {module: digest(path) for module, _, _, path, _ in source_dirs
                 if module in ("resource_read_ahead", "resource_read_ahead_retained", "resource_auxiliary_prefix")}
        if (retained["graph_pins"] != request["graph_pins"] or pair_scope["graph_pins"] != retained["graph_pins"]
                or retained["predecessor_manifest_sha256"] != {
                    "read_ahead_thread": prior["resource_read_ahead"],
                    "auxiliary": prior["resource_auxiliary_prefix"],
                    "registrar": registration["dependencies_sha256"]["registrar"],
                }
                or pair_scope["retained_predecessor_sha256"] != prior["resource_read_ahead_retained"]
                or pair_scope["auxiliary_predecessor_sha256"] != prior["resource_auxiliary_prefix"]
                or pair_scope["entry_va"] != retained["original_owner_store_pc"]
                or pair_scope["next_original_va"] != 0x4B9C99
                or retained["original_owner_thread_offset"] != pair_scope["owner_thread_offset"]
                or pair_scope["owner_thread_offset"] != 0x208):
            raise ValueError("The paired ReadAhead receipt does not preserve the first owner and timeout")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_read_ahead_pair")
        if any(digest(source / name) != pair_scope["source_sha256"][name] for name in verified_sources):
            raise ValueError("Verified ReadAhead pair sources changed")
        for name in ("ea_worker_registration.cpp", "ea_worker_registration.hpp",
                     "ea_job_completion.cpp", "ea_job_completion.hpp",
                     "resource_read_ahead_idle.cpp", "resource_read_ahead_idle.hpp"):
            if pair_scope["source_sha256"][name] != retained["source_sha256"][name]:
                raise ValueError(f"ReadAhead pair used a different retained worker or registrar: {name}")
    if resource_job_queue is not None:
        job_queue = manifests["resource_job_queue"]
        if (job_queue["graph_pins"] != pair_scope["graph_pins"]
                or job_queue["image_sha256"] != pair_scope["image_sha256"]
                or job_queue["second_owner_scope_sha256"] != pair_scope["original_scope_sha256"]
                or job_queue["entry_va"] != pair_scope["next_original_va"]
                or job_queue["original_main_stop"] != 0x4B9FFE
                or job_queue["original_worker_timeout_ms"] != 5000):
            raise ValueError("The resource job queue does not continue the verified ReadAhead pair")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_job_queue")
        for name in (*verified_sources, "ea_worker_registration.cpp", "ea_worker_registration.hpp",
                     "ea_job_completion.cpp", "ea_job_completion.hpp"):
            candidate_sha = job_queue["source_sha256"][name]
            active_sha = (digest(source / name) if name in verified_sources
                          else pair_scope["source_sha256"][name])
            if candidate_sha != active_sha:
                raise ValueError(f"Verified job queue dependency changed: {name}")
    if resource_database_provider is not None:
        database = manifests["resource_database_provider"]
        if (database["graph_pins"] != job_queue["graph_pins"]
                or database["image_sha256"] != job_queue["image_sha256"]
                or database["entry_va"] != 0x4DD840 or database["next_original_va"] != 0x4A8946
                or job_queue["original_main_stop"] != 0x4B9FFE
                or database["ordered_directory_offsets"] != [0x74, 0x78]
                or database["read_mode"] != 5 or database["allocator_flags_required"] is not True):
            raise ValueError("The database provider does not continue the verified Resource Manager")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_database_provider")
        if any(digest(source / name) != database["source_sha256"][name] for name in verified_sources):
            raise ValueError("Verified database provider source changed")
        predecessor_modules = {"startup_scratch_cleanup": ("data_mount.cpp", "data_mount.hpp"),
                               "installed_overlay_provider": ("overlay_provider.cpp", "overlay_provider.hpp"),
                               "normal_scratch_handoff": ("derived_config.hpp",)}
        predecessor_hashes = {
            (Path(path).parent.name, Path(path).name): value
            for path, value in database["predecessor_source_sha256"].items()
        }
        for module, directory, _, _, _ in source_dirs:
            for name in predecessor_modules.get(module, ()):
                if digest(directory / name) != predecessor_hashes.get((module, name)):
                    raise ValueError(f"Database provider used a different verified predecessor: {module}/{name}")
    if resource_manifest_xml is not None:
        manifest_xml = manifests["resource_manifest_xml"]
        if (manifest_xml["graph_pins"] != database["graph_pins"]
                or manifest_xml["image_sha256"] != database["image_sha256"]
                or manifest_xml["entry_va"] != database["next_original_va"]
                or manifest_xml["stop_va"] != 0x4A36B2
                or manifest_xml["classifier_probe_bytes"] != 8
                or manifest_xml["published_database"] is not False):
            raise ValueError("The XML parser does not continue the verified database provider")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_manifest_xml")
        if any(digest(source / name) != manifest_xml["source_sha256"][name] for name in verified_sources):
            raise ValueError("Verified XML adapter source changed")
    if resource_database_publication is not None:
        database_publication = manifests["resource_database_publication"]
        if (database_publication["graph_pins"] != manifest_xml["graph_pins"]
                or database_publication["image_sha256"] != manifest_xml["image_sha256"]
                or database_publication["entry_va"] != manifest_xml["stop_va"]
                or database_publication["stop_va"] != 0x4BA033
                or database_publication["verified_emergency_bindings"] != 3
                or not database_publication["registry_join"]):
            raise ValueError("The publisher does not continue the verified sealed Database route")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_database_publication")
        source_hashes = database_publication["source_sha256"]
        for name in verified_sources:
            if digest(source / name) != source_hashes[name]:
                raise ValueError(f"Verified Database publication source changed: {name}")
        for name in ("manifest_xml_adapter.cpp", "manifest_xml_adapter.hpp"):
            if source_hashes[name] != manifest_xml["source_sha256"][name]:
                raise ValueError(f"Database publication used a different manifest reader: {name}")
        if source_hashes["resource_database_pending.hpp"] != database["source_sha256"]["resource_database_pending.hpp"]:
            raise ValueError("Database publication used a different pending owner ABI")
    if resource_platform_publication is not None:
        resource_platform = manifests["resource_platform_publication"]
        if (resource_platform["graph_pins"] != database_publication["graph_pins"]
                or resource_platform["image_sha256"] != database_publication["image_sha256"]
                or resource_platform["entry_va"] != database_publication["stop_va"]
                or resource_platform["next_original_va"] != 0x4BA070
                or resource_platform["manager_database_offset"] != 0xA0
                or resource_platform["manager_platform_offset"] != 0xA4
                or resource_platform["selected_domain_descriptor_offset"] != 8
                or resource_platform["platform_descriptor_offset"] != 0xB4
                or resource_platform["sealed_publication_oracle_sha256"] != database_publication["sealed_emergency_fixture_sha256"]):
            raise ValueError("The platform publisher does not continue the verified Database owner")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_platform_publication")
        source_hashes = resource_platform["source_sha256"]
        for name in verified_sources:
            if digest(source / name) != source_hashes[name]:
                raise ValueError(f"Verified platform source changed: {name}")
        for name in ("resource_database_publication.cpp", "resource_database_publication.hpp"):
            if resource_platform["compiled_predecessor_sources_sha256"][name] != database_publication["source_sha256"][name]:
                raise ValueError(f"The platform uses a different published Database layout: {name}")
    if resource_async_loader is not None:
        async_loader = manifests["resource_async_loader"]
        if (async_loader["graph_pins"] != resource_platform["graph_pins"]
                or async_loader["image_sha256"] != resource_platform["image_sha256"]
                or async_loader["entry_va"] != resource_platform["next_original_va"]
                or async_loader["main_stop_va"] != 0x4BA0C6
                or async_loader["worker_stop_va"] != 0x5114FD
                or async_loader["worker_initial_wait_ms"] != 5000
                or async_loader["managed_worker_delta"] != 1
                or async_loader["original_sealed_platform_receipt_sha256"] !=
                   resource_platform["original_vector_sha256"]["sealed-platform-real-original.json"]):
            raise ValueError("The async loader does not continue the verified Win32 platform")
        source, verified_sources = next((source, files) for module, source, files, _, _ in source_dirs
                                        if module == "resource_async_loader")
        source_hashes = async_loader["source_sha256"]
        for name in verified_sources:
            if digest(source / name) != source_hashes[name]:
                raise ValueError(f"Verified async loader source changed: {name}")
        job_queue_path = next(path for module, _, _, path, _ in source_dirs if module == "resource_job_queue")
        if digest(job_queue_path) != async_loader["prior_job_queue_manifest_sha256"]:
            raise ValueError("The async loader used a different JobQueue receipt")
        for name in ("resource_job_queue.cpp", "resource_job_queue.hpp"):
            if async_loader["prior_job_queue_source_sha256"][name] != job_queue["source_sha256"][name]:
                raise ValueError(f"The async loader used a different JobQueue predecessor: {name}")
        for name in ("ea_worker_registration.cpp", "ea_worker_registration.hpp",
                     "ea_job_completion.cpp", "ea_job_completion.hpp",
                     "resource_auxiliary_prefix.hpp"):
            if source_hashes[name] != pair_scope["source_sha256"][name]:
                raise ValueError(f"The async loader used a different retained-worker dependency: {name}")
    image_ranges = {}
    range_constants = []
    for manifest in manifests.values():
        for name, binding in manifest.get("image_ranges", {}).items():
            offset, size = binding["file_offset"], binding["size"]
            if (re.fullmatch(r"[a-z][a-z0-9_]*", name) is None or name in image_ranges or
                    not (0 <= offset < 2**63 and 0 < size <= 4096)):
                raise ValueError(f"invalid or duplicate checkpoint image binding: {name}")
            image_ranges[name] = binding
            range_constants.extend((f"inline constexpr unsigned long long {name}_file_offset = {offset}ull;\n",
                                    f"inline constexpr unsigned {name}_size = {size}u;\n"))
    remaining = iter(extra)
    expected = next(remaining, None)
    for row in slots:
        if row["kind"] not in ("null", "prepare_main_arguments"):
            if expected is not None:
                if (row["target_va"], row["slot_va"]) != expected:
                    raise ValueError("verified initializer does not occupy the next unresolved slot")
                prefix.append(row["target_va"])
                expected = next(remaining, None)
                continue
            first_open = row
            break
        if row["target_va"] is not None:
            prefix.append(row["target_va"])
    else:
        first_open = None
    if expected is not None or len(prefix) != 1 + len(extra):
        raise ValueError("checkpoint requires the verified main-argument initializer prefix")
    module_hashes = {}
    out.mkdir(parents=True, exist_ok=False)
    for module, source, sources, manifest, behavior in source_dirs:
        destination = out / "src" / module
        destination.mkdir(parents=True)
        for name in sources:
            if (runtime_profile_handoff is not None and module == "game_runtime_settings"
                    and name in ("runtime_settings.cpp", "runtime_settings.hpp")):
                # The newer shared runtime implementation keeps the old ABI and exposes its constructor.
                continue
            if (dxgi_adapter_continuation is not None and module == "runtime_profile_handoff"
                    and name in ("first_runtime_owner.cpp", "first_runtime_owner.hpp",
                                 "runtime_profile_handoff.cpp", "runtime_profile_handoff.hpp")):
                continue
            if live_forced_profile is not None and (
                    module == "window_profile" or
                    (module == "runtime_profile_handoff" and name in ("runtime_render_bridge.cpp", "runtime_render_bridge.hpp"))):
                # The merged bridge passed both the legacy cold DXGI and live forced-profile comparisons.
                continue
            if (module == "data_mount" and local_mount_reacquire is not None
                    or module == "local_mount_reacquire" and published_package_mount is not None
                    or module == "published_package_mount" and frontend_resource_prefix is not None
                    or module == "frontend_resource_prefix" and primary_overlay_publication is not None
                    or module == "primary_overlay_publication" and build_overlay_continuation is not None
                    or module in ("build_overlay_continuation", "derived_config_prefix") and normal_scratch_handoff is not None):
                # The later verified mount implementation also provides and tests all earlier operations.
                continue
            if (module == "live_forced_profile" and live_game_guid is not None and
                    name in ("render_guid.cpp", "render_guid.hpp", "live_forced_profile.cpp", "live_forced_profile.hpp")):
                continue
            if module == "live_settings_sequence" and temporary_server is not None:
                continue
            if (module == "normal_scratch_handoff" and secure_scratch_handoff is not None
                    and name in ("data_mount.cpp", "data_mount.hpp")):
                continue
            if (module == "secure_scratch_handoff" and startup_scratch_cleanup is not None
                    and name in ("data_mount.cpp", "data_mount.hpp")):
                continue
            if module in ("ea_worker_request", "ea_worker_suspended") and ea_startup_registration is not None:
                continue
            if resource_read_ahead_pair is not None and (
                    module in ("resource_auxiliary_prefix", "resource_read_ahead") or
                    module == "ea_startup_registration" and name in
                    ("ea_worker_registration.cpp", "ea_worker_registration.hpp",
                     "ea_job_completion.cpp", "ea_job_completion.hpp")):
                continue
            if resource_database_provider is not None and (
                    module == "startup_scratch_cleanup" and name in ("data_mount.cpp", "data_mount.hpp")
                    or module == "installed_overlay_provider" and name in ("overlay_provider.cpp", "overlay_provider.hpp")):
                continue
            if (resource_async_loader is not None and module == "resource_job_queue"
                    and name in ("resource_job_queue.cpp", "resource_job_queue.hpp")):
                continue
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
            if registry_original_seal is not None and module == "post_e120_registry" and name == "post_e120_registry_checkpoint.inc":
                # These original receivers already own prior CRT children. Keep the native carrier
                # when the later wrapper registers each receiver and preserves its child chain.
                checkpoint = target.read_text(encoding="utf-8")
                anchor = "    if (!row.existing_receiver) return &post_e120_registry_objects[row.local_index];"
                if checkpoint.count(anchor) != 1:
                    raise ValueError("post-E120 inherited receiver dispatch changed")
                inherited = (
                    "    if (row.receiver == 0x1C10E8Cu) return &startup_registry_math_future_owner;\n"
                    "    if (row.receiver == 0x1C10EC4u) return &startup_embedded_pool_owner;\n"
                )
                target.write_text(checkpoint.replace(anchor, inherited + anchor), encoding="utf-8")
            files[target.relative_to(out).as_posix()] = digest(target)
        module_hashes[module] = {"source_manifest_sha256": digest(manifest),
                                 "behavior_report_sha256": digest(behavior)}

    shim = out / "fixtures"
    shim.mkdir()
    embedded_manifest = embedded_image is not None and vc80_string_startup is not None
    if embedded_image is not None:
        for leaf in embed_image_inputs(shim, embedded_image, binary_hash, image_ranges, embedded_manifest):
            path = shim / leaf
            files[path.relative_to(out).as_posix()] = digest(path)
    if between_bindings:
        bindings_path = shim / "between_release_checkpoint_bindings.hpp"
        bindings_path.write_text(between_bindings, encoding="ascii")
        files[bindings_path.relative_to(out).as_posix()] = digest(bindings_path)
    for name, source in havok_dispatch.items():
        path = shim / name
        path.write_text(source, encoding="ascii")
        files[path.relative_to(out).as_posix()] = digest(path)
    entry_source = Path(__file__).resolve().parent / "fixtures/recovered_project_entry.cpp"
    shutil.copyfile(entry_source, shim / "entry.cpp")
    if registry_parent_inventory is not None:
        from emit_registry_owner_audit import emit_registry_owner_candidates
        output = shim / "registry_owner_candidates.inc"
        emit_registry_owner_candidates(
            registry_parent_inventory, output, entry_source,
            {module: source for module, source, _, _, _ in source_dirs},
            binary_hash, manifests["early_registry_headers"]["inventory_sha256"],
        )
        files[output.relative_to(out).as_posix()] = digest(output)
        if registry_original_order is not None or registry_original_seal is not None:
            if None in (registry_original_order, registry_original_seal):
                raise ValueError("live sealing needs both the original vector order and exact seal oracle")
            from emit_registry_owner_audit import emit_original_registry_seal
            seal_data = shim / "registry_seal_expected.inc"
            emit_original_registry_seal(
                seal_data, registry_original_order, registry_original_seal, binary_hash,
                manifests["early_registry_headers"]["inventory_sha256"],
                manifests["frontend_type_ranges"]["graph_pins"],
            )
            files[seal_data.relative_to(out).as_posix()] = digest(seal_data)
        # The grouped CRT runner is the stable observation boundary for native append order.
        entry_text = (shim / "entry.cpp").read_text(encoding="utf-8")
        start = entry_text.index("void __cdecl run_cpp() {")
        end = entry_text.index("\nvoid report_checkpoint(", start)
        observed = re.sub(r"(?m)^    (run_[A-Za-z0-9_]+)\(\);$", r"    WIN2WIN_TRACE_REGISTRY_STEP(\1);",
                          entry_text[start:end])
        (shim / "entry.cpp").write_text(entry_text[:start] + observed + entry_text[end:], encoding="utf-8")
    (shim / "checkpoint.hpp").write_text(
        f"#pragma once\n#define WIN2WIN_RECOVERED_PLATFORM {int(platform is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LIFETIME {int(lifetime is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SHARED_MANAGER {int(shared_manager is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CLOCK {int(clock is not None)}\n"
        f"#define WIN2WIN_RECOVERED_OBJECTS {int(objects is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LOOKUPS {int(lookups is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POOL {int(pool is not None)}\n"
        f"#define WIN2WIN_RECOVERED_BUCKETS {int(buckets is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCES {int(resources is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY {int(registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_COMPOSITE {int(composite is not None)}\n"
        f"#define WIN2WIN_RECOVERED_COPY_REGISTRY {int(copy_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RELEASE_CRC {int(release_crc is not None)}\n"
        f"#define WIN2WIN_RECOVERED_IMAGE_BUFFER {int(image_buffer is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CONFIG_RESOURCE {int(config_resource is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TREE_POOL {int(tree_pool is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RECORD_POOL {int(record_pool is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_VARIANTS {int(registry_variants is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DERIVED_REGISTRY {int(derived_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STARTUP_RESERVE_POOL {int(startup_reserve_pool is not None)}\n"
        f"inline constexpr unsigned startup_reserve_bytes = {reserve_bytes}u;\n"
        f"#define WIN2WIN_RECOVERED_PRIME_BUCKET_TABLE {int(prime_bucket_table is not None)}\n"
        f"inline constexpr unsigned prime_bucket_request = {prime_bucket_request}u;\n"
        f"#define WIN2WIN_RECOVERED_INLINE_REGISTRY {int(inline_registry is not None)}\n"
        f"inline constexpr unsigned inline_registry_slot_count = {inline_registry_slot_count}u;\n"
        f"#define WIN2WIN_RECOVERED_X87_LIFECYCLE {int(x87_lifecycle is not None)}\n"
        f"inline constexpr unsigned x87_lock_index = {x87_lock_index}u;\n"
        f"inline constexpr unsigned x87_tls_index = {x87_tls_index}u;\n"
        f"inline constexpr unsigned char x87_tls_skip = {x87_tls_skip}u;\n"
        f"inline constexpr unsigned x87_scale_bits = {x87_scale_bits}u;\n"
        f"inline constexpr unsigned x87_reciprocal_bits = {x87_reciprocal_bits}u;\n"
        f"#define WIN2WIN_RECOVERED_VALUE_FACTORY_REGISTRY {int(value_factory_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STARTUP_TRIPLETS {int(startup_triplets is not None)}\n"
        f"#define WIN2WIN_RECOVERED_BASE_REGISTRY_GROUP {int(base_registry_group is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LOCK_CLEANUP_STARTUP {int(lock_cleanup_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_BINDING_RANGE_STARTUP {int(binding_range_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_MIXED_FRONTIER_STARTUP {int(mixed_frontier_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESET_TREE_STARTUP {int(reset_tree_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PAIRED_POOL_STARTUP {int(paired_pool_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_MATH_STARTUP {int(registry_math_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_OWNED_CELL_STARTUP {int(owned_cell_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_COMPOSITE_MANAGER_STARTUP {int(composite_manager_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_ORDERED_LOCK_REGISTRY_STARTUP {int(ordered_lock_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TRIPLET_REGISTRY_STARTUP {int(triplet_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POINTER_REGISTRY_STARTUP {int(pointer_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_MIXED_POOL_REGISTRY_STARTUP {int(mixed_pool_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REFERENCE_TIMER_STARTUP {int(reference_timer_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SCALAR_REGISTRY_STARTUP {int(scalar_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_VC80_STRING_STARTUP {int(vc80_string_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REPEAT_COMPOSITE_STARTUP {int(repeat_composite_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_BEFORE_LOCK {int(registry_before_lock_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SETTINGS_REGISTRY_STARTUP {int(settings_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STRING_CLEANUP_STARTUP {int(string_cleanup_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_TRIPLET_FRONTIER {int(registry_triplet_frontier is not None)}\n"
        f"#define WIN2WIN_RECOVERED_GAME_SOOT_STARTUP {int(game_soot_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EVENT_HANDOFF {int(event_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FOLLOWING_POOL_STARTUP {int(following_pool_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FOLLOWING_BASE_ROWS {int(following_base_rows is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SMALL_STARTUP_POOL {int(small_startup_pool is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DEFERRED_REGISTRY_FACTORY {int(deferred_registry_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FALLBACK_STRING_TREE {int(fallback_string_tree is not None)}\n"
        f"#define WIN2WIN_RECOVERED_NONLINEAR_REGISTRY {int(nonlinear_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_REGISTRY_VECTOR {int(late_registry_vector is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TOKEN_LIST_STARTUP {int(token_list_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_AFTER_LIST_REGISTRY {int(after_list_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SIMD_DEFAULTS_STARTUP {int(simd_defaults_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_INTERLEAVED_HAVOK_REFLECTION {int(interleaved_havok_reflection is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EXPANDED_HAVOK_MEMBER_STORAGE {int(expanded_havok_member_storage is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_TABLE_HANDOFF {int(havok_table_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TLS_MUTABLE_HANDOFF {int(tls_mutable_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_MIXED_TYPE_INFO_HANDOFF {int(mixed_type_info_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_SHARED_PATCHES {int(havok_shared_patches is not None)}\n"
        f"#define WIN2WIN_RECOVERED_ORDERED_HAVOK_HANDOFF {int(ordered_havok_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_HAVOK_PUBLICATIONS {int(late_havok_publications is not None)}\n"
        f"#define WIN2WIN_RECOVERED_NEXT_HAVOK_MUTABLE {int(next_havok_mutable is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TERRAIN_HAVOK_HANDOFF {int(terrain_havok_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EXPANDED_HAVOK_MEMBERS {int(expanded_havok_members is not None)}\n"
        f"#define WIN2WIN_RECOVERED_INHERITED_HAVOK_MEMBERS {int(inherited_havok_members is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_PUBLICATION_SERIES {int(havok_publication_series is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_SERIES_HAVOK_PATCHES {int(post_series_havok_patches is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_PUBLICATION_RUN_TWO {int(havok_publication_run_two is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_PUBLICATION_RUN_THREE {int(havok_publication_run_three is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FINAL_HAVOK_SIMD {int(simd_spin_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_SIMD_SCALARS {int(post_simd_scalar_copies is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PLASMA_AND_REGISTRY {int(plasma_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_OBSTACLE_REGISTRY {int(obstacle_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_KYNAPSE_REGISTRY {int(kynapse_registration is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DETACHED_REGISTRY_ANIMATION {int(detached_registry_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PHYSICS_REGISTRY {int(post_physics_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_TOKEN_REGISTRY {int(late_token_bridges is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DATA_MOUNT {int(data_mount is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POLICY_OPTIONS {int(policy_options is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CORE_CONFIG {int(core_config is not None)}\n"
        f"#define WIN2WIN_RECOVERED_WRAPPER_CHECKPOINT {int(wrapper_checkpoint is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RUNTIME_PROFILE_HANDOFF {int(runtime_profile_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DXGI_ADAPTER_CONTINUATION {int(dxgi_adapter_continuation is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PACKAGE_PROFILE {int(package_provider is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PACKAGE_CORE {int(package_core is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FRONTEND_BOOTSTRAP {int(frontend_bootstrap is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LIVE_FORCED_PROFILE {int(live_forced_profile is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_OWNER_AUDIT {int(registry_parent_inventory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LIVE_REGISTRY_SEAL {int(registry_original_seal is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LOCAL_REACQUIRE {int(local_mount_reacquire is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PUBLISHED_PACKAGE_MOUNT {int(published_package_mount is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FRONTEND_RESOURCE_PREFIX {int(frontend_resource_prefix is not None)}\n"
        f"#define WIN2WIN_RECOVERED_INSTALLED_OVERLAY_PROVIDER {int(installed_overlay_provider is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_PROFILE_PRELUDE {int(secure_profile_prelude is not None)}\n"
        f"#define WIN2WIN_RECOVERED_PRIMARY_OVERLAY_PUBLICATION {int(primary_overlay_publication is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_PROFILE_RETURN {int(secure_profile_return is not None)}\n"
        f"#define WIN2WIN_RECOVERED_BUILD_OVERLAY {int(build_overlay_continuation is not None)}\n"
        f"#define WIN2WIN_RECOVERED_NORMAL_PROFILE_RETURN {int(normal_profile_return is not None)}\n"
        f"#define WIN2WIN_RECOVERED_DERIVED_CONFIG_PREFIX {int(derived_config_prefix is not None)}\n"
        f"#define WIN2WIN_RECOVERED_NORMAL_SCRATCH_HANDOFF {int(normal_scratch_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_SCRATCH_HANDOFF {int(secure_scratch_handoff is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LIVE_CONFIG_REGISTRY {int(live_config_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_CONFIG_REGISTRY {int(secure_config_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FORCED_SECURE_REGISTRY {int(forced_secure_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LIVE_SETTINGS {int(live_settings_sequence is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_LIVE_SETTINGS {int(secure_live_settings is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TEMPORARY_SERVER {int(temporary_server is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SECURE_TEMPORARY_SERVER {int(secure_temporary_server is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STARTUP_SETTINGS_TAIL {int(startup_settings_tail is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EA_JOBS {int(ea_jobs_arrays is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EA_WORKER_REQUEST {int(ea_worker_request is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EA_WORKER_SUSPENDED {int(ea_worker_suspended is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EA_STARTUP_REGISTRATION {int(ea_startup_registration is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RUNTIME_ARGV_FORMAT {int(runtime_argv_format is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RUNTIME_RESOURCE_MANAGER {int(runtime_resource_manager is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_READ_AHEAD {int(resource_read_ahead is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_READ_AHEAD_PAIR {int(resource_read_ahead_pair is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_JOB_QUEUE {int(resource_job_queue is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_DATABASE_PROVIDER {int(resource_database_provider is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_MANIFEST_XML {int(resource_manifest_xml is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_DATABASE_PUBLICATION {int(resource_database_publication is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_PLATFORM_PUBLICATION {int(resource_platform_publication is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RESOURCE_ASYNC_LOADER {int(resource_async_loader is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POLICY_BOOTSTRAP {int(policy_bootstrap is not None)}\n"
        f"#define WIN2WIN_RECOVERED_ARGV_DESCRIPTOR {int(argv_descriptor_registration is not None)}\n"
        f"#define WIN2WIN_RECOVERED_WINMAIN_OWNERSHIP {int(winmain_instance_gate is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REAL_PROCESS_STARTUP {int(real_process_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CRT_TLS_NOTIFICATION {int(crt_tls_notification is not None)}\n"
        f"#define WIN2WIN_RECOVERED_COMPLETE_CRT_TAIL {int(complete_crt_tail is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_KYNAPSE_DATA {int(post_kynapse_data is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FINAL_ACCESSOR_TAIL {int(final_named_banks is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SCALAR_BUILDER_TAIL {int(startup_scalar is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_ACCESSOR_TAIL {int(late_accessor_tail is not None)}\n"
        f"#define WIN2WIN_RECOVERED_MIXED_BUILDER_TAIL {int(reused_named_banks is not None)}\n"
        f"#define WIN2WIN_RECOVERED_KYNAPSE_BUILDER {int(kynapse_builder is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TYPED_AI_TAIL {int(typed_ai_tail is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_OBJECTS {int(late_object_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CONFIGURATION_FACTORY_RUNTIME {int(configuration_factory_runtime is not None)}\n"
        f"#define WIN2WIN_RECOVERED_CONFIGURATION_FACTORY_KEYS {int(configuration_factory_key_runtime is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SOOT_INSTANCE_STARTUP {int(soot_instance_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_6700_SPLIT_REGISTRY {int(post_6700_split_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SHARED_POST_6700_REGISTRY {int(shared_post_6700_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SIMD_TLS_BRIDGE {int(simd_tls_bridge is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EXPANDED_HAVOK_REFLECTION {int(expanded_havok_reflection is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TOKEN_VECTOR_TAIL {int(token_vector_tail is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_STARTUP_TOKEN_LOCK {int(late_startup_token_lock is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_6330_REGISTRY {int(post_6330_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_6570_REGISTRY {int(post_6570_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SHARED_POST_6570_REGISTRY {int(shared_post_6570_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STARTUP_RECORDS_MODES {int(startup_records_modes is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_THREE_SLOT_REGISTRY {int(post_three_slot_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SHARED_LIVE_REGISTRY {int(shared_live_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_FINAL_STARTUP_SCALARS {int(final_startup_scalars is not None)}\n"
        f"#define WIN2WIN_RECOVERED_BETWEEN_LOCK_REGISTRY {int(between_lock_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_SCALAR_LOCK_REGISTRY {int(post_scalar_lock_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_MEMBER_LOOKUP {int(havok_member_lookup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_ALTERNATE_TEXT_FACTORY {int(alternate_text_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_NESTED_TEXT_FACTORY {int(nested_text_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EMBEDDED_IMAGE_INPUTS {int(embedded_image is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EMBEDDED_VC80_MANIFEST {int(embedded_manifest)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_REFLECTION_MIXED {int(havok_reflection_mixed is not None)}\n"
        f"#define WIN2WIN_RECOVERED_STARTUP_POOLS_TLS {int(startup_pools_tls is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TAIL_STARTUP_LOCK {int(tail_startup_lock is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_REFLECTION_LATE {int(havok_reflection_late is not None)}\n"
        f"#define WIN2WIN_RECOVERED_TAIL_TOKEN_RECORDS {int(tail_token_records is not None)}\n"
        f"#define WIN2WIN_RECOVERED_SHARED_CONFIG_FACTORY {int(shared_config_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_LATE_DEFERRED_REGISTRY_FACTORY {int(late_deferred_registry_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_HAVOK_REFLECTION {int(havok_reflection is not None)}\n"
        f"#define WIN2WIN_RECOVERED_REGISTRY_BOUND_FACTORY {int(registry_bound_factory is not None)}\n"
        f"#define WIN2WIN_RECOVERED_RELEASE_COHORT {int(release_cell_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_COLLISION_COHORT {int(collision_startup is not None)}\n"
        f"#define WIN2WIN_RECOVERED_AFTER_SIMD_REGISTRY {int(after_simd_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_CLEANUP_REGISTRY {int(post_cleanup_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_POST_SMALL_POOL {int(post_small_pool is not None)}\n"
        f"#define WIN2WIN_RECOVERED_EVENT_ADJACENT_REGISTRY {int(event_adjacent_registry is not None)}\n"
        f"#define WIN2WIN_RECOVERED_OWNED_SETTINGS_TRIPLE {int(owned_settings_triple is not None)}\n"
        f"inline constexpr unsigned registry_triplet_frontier_cleanup_count = {registry_triplet_frontier_cleanup_count}u;\n"
        f"inline constexpr unsigned string_cleanup_startup_count = {string_cleanup_count}u;\n"
        f"inline constexpr unsigned settings_registry_cleanup_count = {settings_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned registry_before_lock_wrapper = {registry_before_lock_wrapper}u;\n"
        f"inline constexpr unsigned vc80_string_cleanup_count = {vc80_string_cleanup_count}u;\n"
        f"inline constexpr unsigned scalar_registry_cleanup_count = {scalar_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned mixed_pool_registry_cleanup_count = {mixed_pool_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned pointer_registry_cleanup_count = {pointer_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned triplet_registry_cleanup_count = {triplet_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned ordered_lock_registry_cleanup_count = {ordered_lock_registry_cleanup_count}u;\n"
        f"inline constexpr unsigned registry_math_cleanup_count = {registry_math_cleanup_count}u;\n"
        f"inline constexpr unsigned registry_math_expected[] = {{{', '.join(f'{word:#x}u' for word in registry_math_outputs)}}};\n"
        f"inline constexpr unsigned paired_pool_cleanup_count = {paired_pool_cleanup_count}u;\n"
        f"inline constexpr unsigned reset_tree_cleanup_count = {reset_tree_cleanup_count}u;\n"
        f"inline constexpr unsigned mixed_frontier_cleanup_count = {mixed_frontier_cleanup_count}u;\n"
        f"inline constexpr unsigned binding_range_cleanup_count = {binding_range_cleanup_count}u;\n"
        f"inline constexpr unsigned lock_cleanup_registration_count = {lock_cleanup_steps}u;\n"
        f"inline constexpr unsigned base_registry_cleanup_count = {base_registry_cleanup_count}u;\n"
        f"inline constexpr int prior_base_group_owner_indices[] = {{{', '.join(map(str, prior_base_group_owner_indices)) or '-1'}}};\n"
        f"inline constexpr unsigned triplet_output_bits[] = {{{', '.join(f'{bits:#x}u' for bits in triplet_output_bits)}}};\n"
        f"inline constexpr unsigned value_factory_slot_count = {value_factory_slot_count}u;\n"
        f"inline constexpr unsigned value_factory_owner_count = {len(external_factory_owners)}u;\n"
        f"inline constexpr unsigned value_factory_owner_vas[] = {{{', '.join(hex(va) for va in external_factory_owners) or '0'}}};\n"
        f"inline constexpr unsigned derived_lock_indices[] = {{{derived_locks[0]}u, {derived_locks[1]}u}};\n"
        f"inline constexpr unsigned registry_lock_wrapper_index = {registry_lock_index}u;\n"
        f"inline constexpr unsigned record_lock_wrapper_index = {record_lock_index}u;\n"
        f"inline constexpr unsigned record_empty_cleanup_count = {record_empty_count}u;\n"
        f"#define WIN2WIN_RECOVERED_GAME_ENTRY_PREFIX {int(game_entry_prefix is not None)}\n"
        f"#define WIN2WIN_RECOVERED_GAME_RUNTIME_SETTINGS {int(game_runtime_settings is not None)}\n"
        f"inline constexpr unsigned first_open_initializer = {(first_open or {}).get('target_va', 0):#x}u;\n" + "".join(range_constants),
        encoding="ascii")
    cpp = "\n".join(f"    {name}" for name in files if name.endswith(".cpp"))
    includes = "\n".join(f"    src/{module}" for module, *_ in modules)
    rc_language = " RC" if embedded_manifest else ""
    rc_source = "    fixtures/checkpoint_activation.rc\n" if embedded_manifest else ""
    manifest_flag = " /MANIFEST:NO" if embedded_manifest else ""
    winmm_link = "target_link_libraries(startup_checkpoint PRIVATE winmm)\n" if wrapper_checkpoint else ""
    shell_link = "target_link_libraries(startup_checkpoint PRIVATE shell32)\n" if secure_profile_prelude else ""
    manifest_xml_link = "target_link_libraries(startup_checkpoint PRIVATE xmllite)\n" if resource_manifest_xml else ""
    overlay_link = """
find_program(CARGO_EXECUTABLE cargo REQUIRED)
set(overlay_deflate_src "${CMAKE_CURRENT_SOURCE_DIR}/src/installed_overlay_provider/deflate")
set(overlay_deflate_target "${CMAKE_CURRENT_BINARY_DIR}/overlay-deflate")
set(overlay_deflate_lib "${overlay_deflate_target}/i686-pc-windows-msvc/release/overlay_deflate.lib")
add_custom_command(
    OUTPUT "${overlay_deflate_lib}"
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release
            --manifest-path "${overlay_deflate_src}/Cargo.toml"
            --target i686-pc-windows-msvc --target-dir "${overlay_deflate_target}"
    DEPENDS "${overlay_deflate_src}/Cargo.toml" "${overlay_deflate_src}/Cargo.lock" "${overlay_deflate_src}/src/lib.rs"
    VERBATIM
)
add_custom_target(overlay_deflate DEPENDS "${overlay_deflate_lib}")
add_dependencies(startup_checkpoint overlay_deflate)
target_link_libraries(startup_checkpoint PRIVATE "${overlay_deflate_lib}" ucrt vcruntime)
""" if installed_overlay_provider else ""
    (out / "CMakeLists.txt").write_text(f"""cmake_minimum_required(VERSION 3.20)
if(CMAKE_BUILD_TYPE AND NOT CMAKE_TRY_COMPILE_CONFIGURATION)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${{CMAKE_BUILD_TYPE}}")
endif()
project(Win2WinRecoveredStartup LANGUAGES CXX{rc_language})
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "Configure this checkpoint with an MSVC x86 toolchain")
endif()
add_executable(startup_checkpoint
    fixtures/entry.cpp
{rc_source}{cpp}
)
target_include_directories(startup_checkpoint PRIVATE
{includes}
)
{winmm_link}{shell_link}{overlay_link}{manifest_xml_link}target_compile_features(startup_checkpoint PRIVATE cxx_std_20)
target_compile_options(startup_checkpoint PRIVATE /EHsc)
set_property(TARGET startup_checkpoint PROPERTY MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
target_link_options(startup_checkpoint PRIVATE /ENTRY:fixture_start /SUBSYSTEM:CONSOLE /Brepro /INCREMENTAL:NO{manifest_flag})
""", encoding="utf-8")
    for name in ("CMakeLists.txt", "fixtures/checkpoint.hpp", "fixtures/entry.cpp"):
        files[name] = digest(out / name)
    result = {"schema": "win2win.recovered-startup-project.v1", "original_image_sha256": binary_hash,
              "image_ranges": image_ranges,
              "sources_sha256": files, "module_evidence": module_hashes,
              "verified_ordered_cpp_prefix": prefix, "first_unresolved_initializer": first_open,
              "winmain_boundary_va": manifests["game_entry"]["game_entry_va"],
              "checkpoint_next_original_va": (
                  0x570430 if dxgi_adapter_continuation else None if runtime_profile_handoff
                  else 0x570410 if wrapper_checkpoint else 0xBDB186 if core_config else None
              ),
              "runtime_conditioned_frontiers": [0x570430, 0x7E1E94] if runtime_profile_handoff else [],
              "isolated_profile_package_boundary_va": 0x57047A if package_provider else None,
              "isolated_profile_core_boundaries": [
                  0x5704BE,
                  0x566BC4 if temporary_server else 0x566AE3 if live_settings_sequence else 0x5660FF if live_config_registry else 0x56606A if normal_scratch_handoff else 0x557655 if derived_config_prefix and normal_profile_return else 0x56EEF7 if normal_profile_return else 0x55D81C if build_overlay_continuation else
                  0x55D6C9 if primary_overlay_publication else 0x55D662 if installed_overlay_provider else 0x55D642 if frontend_resource_prefix else 0x55D502 if published_package_mount else 0x55D4AF if local_mount_reacquire
                  else 0x56EED8 if registry_original_seal else 0x56EED3 if frontend_bootstrap else 0x56EE66
              ] if package_core else [],
              "game_entry_execution": (
                  "blocked by the ordered initializer gap" if first_open else "bounded startup checkpoint"
              ),
              "image_input_storage": "embedded" if embedded_image is not None else "external_pe",
              "runtime_dependencies": "the checkpoint uses controlled legacy CRT bindings"}
    (out / "project-manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "startup", "c-initializers", "cpp-initializers", "game-handoff"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--platform-initializer", type=Path)
    parser.add_argument("--lifetime-initializers", type=Path)
    parser.add_argument("--shared-manager-initializer", type=Path)
    parser.add_argument("--clock-initializer", type=Path)
    parser.add_argument("--object-initializers", type=Path)
    parser.add_argument("--lookup-initializers", type=Path)
    parser.add_argument("--pool-initializers", type=Path)
    parser.add_argument("--bucket-initializers", type=Path)
    parser.add_argument("--resource-initializers", type=Path)
    parser.add_argument("--registry-initializers", type=Path)
    parser.add_argument("--composite-initializers", type=Path)
    parser.add_argument("--copy-registry-initializers", type=Path)
    parser.add_argument("--release-crc-initializers", type=Path)
    parser.add_argument("--image-buffer-initializers", type=Path)
    parser.add_argument("--config-initializers", type=Path)
    parser.add_argument("--tree-pool-initializers", type=Path)
    parser.add_argument("--record-pool-initializers", type=Path)
    parser.add_argument("--registry-variants", type=Path)
    parser.add_argument("--derived-registry", type=Path)
    parser.add_argument("--startup-reserve-pool", type=Path)
    parser.add_argument("--prime-bucket-table", type=Path)
    parser.add_argument("--inline-registry", type=Path)
    parser.add_argument("--x87-lifecycle", type=Path)
    parser.add_argument("--value-factory-registry", type=Path)
    parser.add_argument("--startup-triplets", type=Path)
    parser.add_argument("--base-registry-group", type=Path)
    parser.add_argument("--lock-cleanup-startup", type=Path)
    parser.add_argument("--binding-range-startup", type=Path)
    parser.add_argument("--mixed-frontier-startup", type=Path)
    parser.add_argument("--reset-tree-startup", type=Path)
    parser.add_argument("--paired-pool-startup", type=Path)
    parser.add_argument("--registry-math-startup", type=Path)
    parser.add_argument("--owned-cell-startup", type=Path)
    parser.add_argument("--composite-manager-startup", type=Path)
    parser.add_argument("--ordered-lock-registry-startup", type=Path)
    parser.add_argument("--triplet-registry-startup", type=Path)
    parser.add_argument("--pointer-registry-startup", type=Path)
    parser.add_argument("--mixed-pool-registry-startup", type=Path)
    parser.add_argument("--reference-timer-startup", type=Path)
    parser.add_argument("--scalar-registry-startup", type=Path)
    parser.add_argument("--vc80-string-startup", type=Path)
    parser.add_argument("--repeat-composite-startup", type=Path)
    parser.add_argument("--registry-before-lock-startup", type=Path)
    parser.add_argument("--settings-registry-startup", type=Path)
    parser.add_argument("--string-cleanup-startup", type=Path)
    parser.add_argument("--registry-triplet-frontier", type=Path)
    parser.add_argument("--game-soot-startup", type=Path)
    parser.add_argument("--event-handoff", type=Path)
    parser.add_argument("--following-pool-startup", type=Path)
    parser.add_argument("--following-base-rows", type=Path)
    parser.add_argument("--small-startup-pool", type=Path)
    parser.add_argument("--deferred-registry-factory", type=Path)
    parser.add_argument("--fallback-string-tree", type=Path)
    parser.add_argument("--nonlinear-registry", type=Path)
    parser.add_argument("--late-registry-vector", type=Path)
    parser.add_argument("--token-list-startup", type=Path)
    parser.add_argument("--after-list-registry", type=Path)
    parser.add_argument("--simd-defaults-startup", type=Path)
    parser.add_argument("--havok-reflection-mixed", type=Path)
    parser.add_argument("--startup-pools-tls", type=Path)
    parser.add_argument("--tail-startup-lock", type=Path)
    parser.add_argument("--havok-reflection-late", type=Path)
    parser.add_argument("--tail-token-records", type=Path)
    parser.add_argument("--interleaved-havok-reflection", type=Path)
    parser.add_argument("--expanded-havok-member-storage", type=Path)
    parser.add_argument("--havok-table-handoff", type=Path)
    parser.add_argument("--tls-mutable-handoff", type=Path)
    parser.add_argument("--mixed-type-info-handoff", type=Path)
    parser.add_argument("--havok-shared-patches", type=Path)
    parser.add_argument("--ordered-havok-handoff", type=Path)
    parser.add_argument("--late-havok-publications", type=Path)
    parser.add_argument("--late-havok-reflection", type=Path)
    parser.add_argument("--next-havok-mutable", type=Path)
    parser.add_argument("--next-havok-reflection", type=Path)
    parser.add_argument("--terrain-havok-handoff", type=Path)
    parser.add_argument("--terrain-havok-reflection", type=Path)
    parser.add_argument("--inherited-havok-members", type=Path)
    parser.add_argument("--havok-publication-series", type=Path)
    parser.add_argument("--havok-publication-descriptors", type=Path)
    parser.add_argument("--post-series-havok-patches", type=Path)
    parser.add_argument("--post-series-havok-descriptors", type=Path)
    parser.add_argument("--havok-publication-run-two", type=Path)
    parser.add_argument("--havok-run-two-descriptors", type=Path)
    parser.add_argument("--havok-publication-run-three", type=Path)
    parser.add_argument("--late-havok-distinct", type=Path)
    parser.add_argument("--havok-run-three-descriptors", type=Path)
    parser.add_argument("--final-havok-copies", type=Path)
    parser.add_argument("--final-havok-descriptors", type=Path)
    parser.add_argument("--simd-spin-startup", type=Path)
    parser.add_argument("--post-simd-scalar-copies", type=Path)
    parser.add_argument("--plasma-startup", type=Path)
    parser.add_argument("--post-c130-registry", type=Path)
    parser.add_argument("--expanded-havok-members", type=Path)
    parser.add_argument("--configuration-factory-runtime", type=Path)
    parser.add_argument("--configuration-factory-key-runtime", type=Path)
    parser.add_argument("--game-entry-prefix", type=Path)
    parser.add_argument("--game-runtime-settings", type=Path)
    parser.add_argument("--late-token-bridges", type=Path)
    parser.add_argument("--post-e120-registry", type=Path)
    parser.add_argument("--late-object-startup", type=Path)
    parser.add_argument("--post-array-registry", type=Path)
    parser.add_argument("--late-token-tail", type=Path)
    parser.add_argument("--nav-accessor-group", type=Path)
    parser.add_argument("--kynapse-bank-continuation", type=Path)
    parser.add_argument("--typed-ai-tail", type=Path)
    parser.add_argument("--kynapse-builder", type=Path)
    parser.add_argument("--reused-named-banks", type=Path)
    parser.add_argument("--kynapse-builder-ef30", type=Path)
    parser.add_argument("--late-accessor-tail", type=Path)
    parser.add_argument("--startup-scalar", type=Path)
    parser.add_argument("--kynapse-builder-f330", type=Path)
    parser.add_argument("--extended-accessor-startup", type=Path)
    parser.add_argument("--final-named-banks", type=Path)
    parser.add_argument("--kynapse-builder-fe20", type=Path)
    parser.add_argument("--startup-scalar-pair", type=Path)
    parser.add_argument("--final-registry-late", type=Path)
    parser.add_argument("--post-kynapse-data", type=Path)
    parser.add_argument("--startup-inline-names", type=Path)
    parser.add_argument("--complete-crt-tail", type=Path)
    parser.add_argument("--crt-tls-notification", type=Path)
    parser.add_argument("--real-process-startup", type=Path)
    parser.add_argument("--winmain-instance-gate", type=Path)
    parser.add_argument("--command-options-phase", type=Path)
    parser.add_argument("--argv-descriptor-registration", type=Path)
    parser.add_argument("--policy-bootstrap", type=Path)
    parser.add_argument("--policy-option-lookup", type=Path)
    parser.add_argument("--data-mount", type=Path)
    parser.add_argument("--policy-options", type=Path)
    parser.add_argument("--config-root", type=Path)
    parser.add_argument("--core-config", type=Path)
    parser.add_argument("--policy-wrapper-handoff", type=Path)
    parser.add_argument("--wrapper-checkpoint", type=Path)
    parser.add_argument("--runtime-profile-handoff", type=Path)
    parser.add_argument("--dxgi-adapter-continuation", type=Path)
    parser.add_argument("--window-profile", type=Path)
    parser.add_argument("--defaults-persistence", type=Path)
    parser.add_argument("--second-apply", type=Path)
    parser.add_argument("--package-provider", type=Path)
    parser.add_argument("--heartbeat-core", type=Path)
    parser.add_argument("--core-main", type=Path)
    parser.add_argument("--package-core", type=Path)
    parser.add_argument("--frontend-bootstrap", type=Path)
    parser.add_argument("--live-forced-profile", type=Path)
    parser.add_argument("--early-registry-headers", type=Path)
    parser.add_argument("--frontend-type-ranges", type=Path)
    parser.add_argument("--registry-parent-inventory", type=Path)
    parser.add_argument("--registry-original-order", type=Path)
    parser.add_argument("--registry-original-seal", type=Path)
    parser.add_argument("--local-mount-reacquire", type=Path)
    parser.add_argument("--published-package-mount", type=Path)
    parser.add_argument("--frontend-resource-prefix", type=Path)
    parser.add_argument("--installed-overlay-provider", type=Path)
    parser.add_argument("--secure-profile-prelude", type=Path)
    parser.add_argument("--primary-overlay-publication", type=Path)
    parser.add_argument("--secure-profile-return", type=Path)
    parser.add_argument("--build-overlay-continuation", type=Path)
    parser.add_argument("--normal-profile-return", type=Path)
    parser.add_argument("--derived-config-prefix", type=Path)
    parser.add_argument("--normal-scratch-handoff", type=Path)
    parser.add_argument("--secure-scratch-handoff", type=Path)
    parser.add_argument("--live-config-registry", type=Path)
    parser.add_argument("--secure-config-registry", type=Path)
    parser.add_argument("--forced-secure-registry", type=Path)
    parser.add_argument("--live-game-guid", type=Path)
    parser.add_argument("--live-settings-sequence", type=Path)
    parser.add_argument("--secure-live-settings", type=Path)
    parser.add_argument("--temporary-server", type=Path)
    parser.add_argument("--secure-temporary-server", type=Path)
    parser.add_argument("--startup-settings-tail", type=Path)
    parser.add_argument("--startup-scratch-cleanup", type=Path)
    parser.add_argument("--secure-startup-scratch-cleanup", type=Path)
    parser.add_argument("--ea-jobs-startup", type=Path)
    parser.add_argument("--ea-jobs-backend", type=Path)
    parser.add_argument("--ea-jobs-arrays", type=Path)
    parser.add_argument("--ea-worker-request", type=Path)
    parser.add_argument("--ea-worker-suspended", type=Path)
    parser.add_argument("--ea-startup-registration", type=Path)
    parser.add_argument("--runtime-argv-snapshot", type=Path)
    parser.add_argument("--runtime-argv-format", type=Path)
    parser.add_argument("--runtime-resource-prefix", type=Path)
    parser.add_argument("--runtime-resource-manager", type=Path)
    parser.add_argument("--resource-auxiliary-prefix", type=Path)
    parser.add_argument("--resource-read-ahead", type=Path)
    parser.add_argument("--resource-read-ahead-retained", type=Path)
    parser.add_argument("--resource-read-ahead-pair", type=Path)
    parser.add_argument("--resource-job-queue", type=Path)
    parser.add_argument("--resource-database-provider", type=Path)
    parser.add_argument("--resource-manifest-xml", type=Path)
    parser.add_argument("--resource-database-publication", type=Path)
    parser.add_argument("--resource-platform-publication", type=Path)
    parser.add_argument("--resource-async-loader", type=Path)
    parser.add_argument("--obstacle-startup", type=Path)
    parser.add_argument("--unknown-startup", type=Path)
    parser.add_argument("--post-plasma-registry-continuation", type=Path)
    parser.add_argument("--late-startup-defaults", type=Path)
    parser.add_argument("--kynapse-registration", type=Path)
    parser.add_argument("--named-accessor-startup", type=Path)
    parser.add_argument("--first-later-registry", type=Path)
    parser.add_argument("--detached-registry-startup", type=Path)
    parser.add_argument("--post-5007c0-registry", type=Path)
    parser.add_argument("--animation-startup", type=Path)
    parser.add_argument("--post-dee0-registry", type=Path)
    parser.add_argument("--late-singleton-locks", type=Path)
    parser.add_argument("--post-physics-registry", type=Path)
    parser.add_argument("--soot-instance-startup", type=Path)
    parser.add_argument("--post-6700-split-registry", type=Path)
    parser.add_argument("--shared-post-6700-registry", type=Path)
    parser.add_argument("--simd-tls-bridge", type=Path)
    parser.add_argument("--expanded-havok-reflection", type=Path)
    parser.add_argument("--token-vector-tail", type=Path)
    parser.add_argument("--late-startup-token-lock", type=Path)
    parser.add_argument("--post-6330-registry", type=Path)
    parser.add_argument("--post-6570-registry", type=Path)
    parser.add_argument("--shared-post-6570-registry", type=Path)
    parser.add_argument("--startup-records-modes", type=Path)
    parser.add_argument("--post-three-slot-registry", type=Path)
    parser.add_argument("--shared-live-registry", type=Path)
    parser.add_argument("--final-startup-scalars", type=Path)
    parser.add_argument("--between-lock-registry", type=Path)
    parser.add_argument("--post-scalar-lock-registry", type=Path)
    parser.add_argument("--havok-member-lookup", type=Path)
    parser.add_argument("--alternate-text-factory", type=Path)
    parser.add_argument("--nested-text-factory", type=Path)
    parser.add_argument("--embedded-image", type=Path)
    parser.add_argument("--shared-config-factory", type=Path)
    parser.add_argument("--late-deferred-registry-factory", type=Path)
    parser.add_argument("--havok-reflection", type=Path)
    parser.add_argument("--registry-bound-factory", type=Path)
    parser.add_argument("--release-cell-startup", type=Path)
    parser.add_argument("--between-release-first", type=Path)
    parser.add_argument("--between-release-second", type=Path)
    parser.add_argument("--after-release-registry", type=Path)
    parser.add_argument("--collision-startup", type=Path)
    parser.add_argument("--before-collision-registry", type=Path)
    parser.add_argument("--after-simd-registry", type=Path)
    parser.add_argument("--post-cleanup-registry", type=Path)
    parser.add_argument("--post-small-pool", type=Path)
    parser.add_argument("--event-adjacent-registry", type=Path)
    parser.add_argument("--owned-settings-triple", type=Path)
    args = parser.parse_args()
    try:
        result = assemble(args.out, (args.startup, args.c_initializers, args.cpp_initializers, args.game_handoff),
                          args.platform_initializer, args.lifetime_initializers, args.shared_manager_initializer,
                          args.clock_initializer, args.object_initializers, args.lookup_initializers,
                          args.pool_initializers, args.bucket_initializers, args.resource_initializers,
                          args.registry_initializers, args.composite_initializers, args.copy_registry_initializers,
                          args.release_crc_initializers, args.image_buffer_initializers, args.config_initializers,
                          args.tree_pool_initializers, args.record_pool_initializers, args.registry_variants,
                          args.derived_registry, args.startup_reserve_pool, args.prime_bucket_table, args.inline_registry,
                          args.x87_lifecycle, args.value_factory_registry, args.startup_triplets, args.base_registry_group,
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
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    boundary = result["first_unresolved_initializer"]
    if boundary is None:
        print("Checkpoint source assembled with the complete initializer table.")
    else:
        print(f"Checkpoint source assembled. First unresolved initializer: {boundary['target_va']:#x}")


if __name__ == "__main__":
    main()
