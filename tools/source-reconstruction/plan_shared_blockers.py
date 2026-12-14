"""Plan verifier batches around callees shared by independently indexed x86 entries."""
import argparse
from collections import defaultdict
from hashlib import file_digest, sha256
from heapq import merge
from itertools import groupby
import json
from pathlib import Path

import pefile

from plan_image import has_pc, indexed_functions, load_pcs
from reconstruction_coverage import EDGE, PINNED_KINDS

LINEAR_EDGES = {PINNED_KINDS["fallthrough"], PINNED_KINDS["call_continuation"]}
DIRECT_CALL = PINNED_KINDS["call_direct"]


def read(path):
    return json.loads(path.read_bytes())


def verify_graph(directory, pins):
    if not {"pcs.u32le", "edges.u32le"} <= pins.keys():
        raise ValueError("a batch plan requires instruction and edge pins")
    for name, expected in pins.items():
        if Path(name).name != name:
            raise ValueError("expected a plain pinned graph filename")
        with (directory / name).open("rb") as stream:
            if file_digest(stream,"sha256").hexdigest() != expected:
                raise ValueError(f"pinned graph changed: {name}")


def edge_records(data):
    if len(data) % EDGE.size:
        raise ValueError("pinned edge stream contains a partial record")
    previous = -1
    for source, _, _ in EDGE.iter_unpack(data):
        if source < previous:
            return iter(sorted(EDGE.iter_unpack(data)))
        previous = source
    return EDGE.iter_unpack(data)


def matches_identity(doc, image, pins, path):
    if doc["image_sha256"] != image or doc["graph_pins"] != pins:
        raise ValueError(f"{path}: evidence belongs to a different image or pinned graph")


def indirect_records(paths, image, pins, pcs):
    by_site = defaultdict(set)
    for path in paths:
        doc = read(path)
        matches_identity(doc, image, pins, path)
        observations = doc.get("observed_indirect_dispatch")
        if observations is None:
            observations = doc.get("graph", {}).get("observed_indirect_dispatch")
        if not isinstance(observations, list):
            raise ValueError(f"{path}: missing indirect dispatch observations")
        for site, target, kind in observations:
            if kind == "guest-code":
                if not has_pc(pcs, site) or not has_pc(pcs, target):
                    raise ValueError(f"{path}: guest indirect transfer lacks a pinned PC")
                by_site[site].add(target)
    return by_site


def collect(records, entries, eligible, unknown, indirect):
    """Attribute only site PCs reached by an unambiguous forward entry-prefix chain."""
    pending = {}
    blockers = defaultdict(lambda: defaultdict(set))
    unresolved_sites = set()

    # Merge indirect-only sites into the scan even if the pinned graph has no
    # outgoing direct record for the site.
    indirect_sites = ((site, None, None) for site in sorted(indirect))
    combined = merge(records, indirect_sites, key=lambda row: row[0])
    for site, edges in groupby(combined, key=lambda row: row[0]):
        owner = pending.pop(site, None)
        if site in entries:
            owner = site
        observed = indirect.get(site, ())
        for target in observed:
            if owner in eligible and target in unknown and owner != target:
                blockers[target][owner].add((site, "observed_indirect"))
            elif target in unknown and owner not in entries:
                unresolved_sites.add((site, target, "observed_indirect"))
        for _, target, kind in edges:
            if kind in LINEAR_EDGES and target > site and target not in entries:
                # A merge of two owners is ambiguous and stays ambiguous.
                incoming = pending.get(target, owner)
                if owner is not None:
                    pending[target] = owner if incoming == owner else -1
            elif kind == DIRECT_CALL and target in unknown:
                if owner in eligible and owner != target:
                    blockers[target][owner].add((site, "pinned_direct"))
                elif owner not in entries:
                    unresolved_sites.add((site, target, "pinned_direct"))
    return blockers, len(unresolved_sites)


def prioritize(blockers, focus, limit):
    """Score distinct marginal entries so overlapping groups do not inflate coverage."""
    covered = set()
    candidates = {target: dict(callers) for target, callers in blockers.items()
                  if len(callers) >= 2 or target in focus or any(caller in focus for caller in callers)}
    candidate_count = len(candidates)
    all_callers = {caller for callers in candidates.values() for caller in callers}
    batches = []
    while candidates and len(batches) < limit:
        # First address an explicit startup focus, then maximize distinct entries.
        def priority(target):
            callers = candidates[target]
            fresh = callers.keys() - covered
            return (not fresh, -(target in focus or bool(fresh & focus)), -len(fresh), -len(callers), target)

        target = min(candidates, key=priority)
        callers = candidates.pop(target)
        fresh = callers.keys() - covered
        if not fresh:
            break
        covered.update(fresh)
        batches.append(dict(target_va=target, candidate_callers=len(callers), newly_scheduled_callers=len(fresh),
            caller_evidence=[dict(entry_va=entry, newly_scheduled=entry in fresh,
                sites=[dict(site_va=site, kind=kind) for site,kind in sorted(callers[entry])])
                for entry in sorted(callers)]))
    return batches, candidate_count, len(all_callers), len(covered)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "index", "graph", "out"):
        cli.add_argument("--"+name,type=Path,required=True)
    cli.add_argument("--verified",type=Path,action="append",default=[],
                     help="image- and graph-bound JSON with verified_body_entries")
    cli.add_argument("--verified-out", type=Path,
                     help="write the deduplicated verified body ledger and input receipt hashes")
    cli.add_argument("--dispatch",type=Path,action="append",default=[],
                     help="image- and graph-bound JSON with observed_indirect_dispatch (top-level or under graph)")
    cli.add_argument("--focus",type=lambda value:int(value,0),action="append",default=[])
    cli.add_argument("--limit",type=int,default=20)
    args=cli.parse_args()
    if args.limit<1:
        cli.error("--limit must be positive")
    if args.verified_out is not None:
        inputs = [args.image, args.index, args.graph, args.out, *args.verified, *args.dispatch]
        if args.verified_out.resolve() in {path.resolve() for path in inputs}:
            cli.error("--verified-out must be distinct from the other paths")
    with args.image.open("rb") as stream:
        image=file_digest(stream,"sha256").hexdigest()
    index_bytes=args.index.read_bytes()
    index=json.loads(index_bytes)
    with pefile.PE(str(args.image),fast_load=True) as pe:
        functions=indexed_functions(index,pe,image)
    graph=read(args.graph)
    directory=Path(graph["directory"])
    pins=graph["sha256"]
    verify_graph(directory,pins)
    pcs=load_pcs(directory/"pcs.u32le",pins["pcs.u32le"])
    entries={row["preferred_va"] for row in functions}
    admitted={row["preferred_va"] for row in functions
              if row["translation_status"]=="admitted" and has_pc(pcs,row["preferred_va"])}
    verified=set()
    evidence_sha256 = []
    for path in args.verified:
        evidence = path.read_bytes()
        doc=json.loads(evidence)
        matches_identity(doc,image,pins,path)
        entries_in_receipt=set(doc["verified_body_entries"])
        if not entries_in_receipt<=admitted:
            raise ValueError(f"{path}: evidence contains a nonadmitted entry")
        verified.update(entries_in_receipt)
        evidence_sha256.append(sha256(evidence).hexdigest())
    focus=set(args.focus)
    if not focus<=admitted:
        cli.error("--focus must identify an admitted indexed entry")
    candidate_entries=admitted-verified
    indirect=indirect_records(args.dispatch,image,pins,pcs)
    edge_bytes=(directory/"edges.u32le").read_bytes()
    if sha256(edge_bytes).hexdigest()!=pins["edges.u32le"]:
        raise ValueError("pinned graph changed before ranking")
    blockers,unattributed=collect(edge_records(edge_bytes),entries,candidate_entries,candidate_entries,indirect)
    batches,targets,available,scheduled=prioritize(blockers,focus,args.limit)
    verify_graph(directory,pins)
    index_sha256=sha256(index_bytes).hexdigest()
    result=dict(schema="win2win.shared-blocker-plan.v1",image_sha256=image,index_sha256=index_sha256,
                graph_pins=pins,indexed_entries=len(entries),admitted_pinned_entries=len(admitted),
                supplied_verified_body_entries=len(verified),candidate_blockers=targets,
                candidate_callers=available,scheduled_distinct_callers=scheduled,
                unattributed_transfer_sites=unattributed,observed_guest_indirect_sites=len(indirect),
                observed_guest_indirect_edges=sum(len(destinations) for destinations in indirect.values()),
                focus=sorted(focus),batches=batches,
                scope="Candidate entry-prefix witnesses only. Each caller needs its own verification.")
    args.out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    if args.verified_out is not None:
        ledger = dict(schema="win2win.verified-body-ledger.v1", image_sha256=image,
                      graph_pins=pins, index_sha256=index_sha256, indexed_functions=len(entries),
                      verified_body_entries=sorted(verified), verified_body_count=len(verified),
                      input_receipt_sha256=sorted(set(evidence_sha256)))
        args.verified_out.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    print(f"{len(batches)} batches, {scheduled} distinct scheduled candidate callers, {targets} qualifying blockers")


if __name__=="__main__":
    main()
