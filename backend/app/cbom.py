"""Re-export CycloneDX 1.6 CBOM builder from `quantumpatch_engine.cbom`."""

from quantumpatch_engine.cbom import ALGO_OIDS, PQC_TARGETS, build_cbom, generate_cbom

__all__ = ["ALGO_OIDS", "PQC_TARGETS", "build_cbom", "generate_cbom"]
