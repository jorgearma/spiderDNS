import asyncio
from collections import defaultdict
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult


class ReconEngine:
    def __init__(self, modules: list[BaseModule]):
        self.modules = modules

    async def run(
        self, target: Target, callback=None
    ) -> tuple[list[ReconResult], dict[str, Exception]]:
        """
        Run all compatible modules concurrently.
        callback(module_name, results, error) is called as each module finishes.
        Returns (all_results, errors).
        """
        tasks = {
            mod.name: asyncio.create_task(self._safe_run(mod, target))
            for mod in self.modules
            if mod.supports_target(target)
        }

        all_results: list[ReconResult] = []
        errors: dict[str, Exception]   = {}

        for name, task in tasks.items():
            results, err = await task
            if err:
                errors[name] = err
            all_results.extend(results)
            if callback:
                callback(name, results, err)

        return all_results, errors

    @staticmethod
    async def _safe_run(
        mod: BaseModule, target: Target
    ) -> tuple[list[ReconResult], Exception | None]:
        try:
            return await mod.run(target), None
        except Exception as exc:
            return [], exc

    @staticmethod
    def filter_by_apex(merged: dict[str, dict], apex: str) -> dict[str, dict]:
        """Keeps only hosts that are the apex domain or subdomains of it."""
        suffix = f".{apex}"
        return {
            k: v for k, v in merged.items()
            if k == apex or k.endswith(suffix)
        }

    @staticmethod
    def deduplicate(results: list[ReconResult]) -> dict[str, dict]:
        """
        Merge results with the same host across sources.
        Returns {host: {sources, ips, record_types, metadata}}.
        """
        merged: dict[str, dict] = {}
        for r in results:
            key = r.host.lower()
            if key not in merged:
                merged[key] = {
                    "host":         r.host,
                    "sources":      [],
                    "ips":          set(),
                    "record_types": set(),
                    "metadata":     {},
                }
            entry = merged[key]
            if r.source not in entry["sources"]:
                entry["sources"].append(r.source)
            entry["ips"].update(r.ips)
            if r.record_type:
                entry["record_types"].add(r.record_type)
            entry["metadata"].update(r.metadata)

        return merged
