"""Compatibility entry point for the core graph pin verifier."""

from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from graph_export_verification import (
    FULL_GRAPH_FILES,
    INGRESS_RECORDS,
    MANIFEST_FILE,
    PROVENANCE,
    RECORDS,
    check_ingress,
    compare,
    digest,
    iter_records,
    load_manifest,
    main,
    read_json,
    record_delta,
    stream_count,
)


if __name__ == "__main__":
    sys.exit(main())
