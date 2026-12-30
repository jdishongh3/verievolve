from __future__ import annotations

import difflib
import re

START_MARKER = "# EVOLVE-BLOCK-START"
END_MARKER = "# EVOLVE-BLOCK-END"

DIFF_PATTERN = re.compile(
    r"<<<<<<< SEARCH\r?\n(.*?)\r?\n=======\r?\n(?:(.*?)\r?\n)?>>>>>>> REPLACE",
    re.DOTALL,
)


class PatchApplicationError(ValueError):
    """Raised when an LLM mutation violates mutable block boundaries or fails matching."""


def split_evolve_scaffold(source: str) -> tuple[str, str, str]:
    normalized = source.replace("\r\n", "\n")
    lines = normalized.splitlines(keepends=True)
    starts = [idx for idx, ln in enumerate(lines) if ln.strip() == START_MARKER]
    ends = [idx for idx, ln in enumerate(lines) if ln.strip() == END_MARKER]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise PatchApplicationError(
            "Target file must contain exactly one valid # EVOLVE-BLOCK-START / # EVOLVE-BLOCK-END pair."
        )
    s_idx, e_idx = starts[0], ends[0]
    return (
        "".join(lines[: s_idx + 1]),
        "".join(lines[s_idx + 1 : e_idx]),
        "".join(lines[e_idx:]),
    )


def apply_bounded_diffs(parent_source: str, raw_response: str) -> str:
    header, mutable, footer = split_evolve_scaffold(parent_source)
    cleaned_response = raw_response.replace("\r\n", "\n")
    patches = DIFF_PATTERN.findall(cleaned_response)
    if not patches:
        raise PatchApplicationError("No <<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE block found.")

    updated = mutable
    for search_block, replace_block in patches:
        if not search_block.strip():
            raise PatchApplicationError("SEARCH block must not be empty or whitespace-only.")
        if START_MARKER in replace_block or END_MARKER in replace_block:
            raise PatchApplicationError("Attempted to forge or modify EVOLVE-BLOCK fence markers.")

        if search_block in updated:
            if replace_block == "" and (search_block + "\n") in updated:
                updated = updated.replace(search_block + "\n", "", 1)
            else:
                updated = updated.replace(search_block, replace_block, 1)
            continue

        # Fallback: O(M) trailing-whitespace-insensitive line matching
        search_lines = search_block.splitlines()
        search_len = len(search_lines)
        if search_len == 0:
            raise PatchApplicationError("SEARCH block must contain at least one line.")
        norm_search = [line.rstrip() for line in search_lines]
        mut_lines = updated.splitlines(keepends=True)
        norm_mut = [line.rstrip() for line in mut_lines]
        matched_span: tuple[int, int] | None = None
        for i in range(len(norm_mut) - search_len + 1):
            if norm_mut[i : i + search_len] == norm_search:
                matched_span = (i, i + search_len)
                break

        if matched_span is None:
            raise PatchApplicationError(
                "SEARCH block did not match verbatim lines inside mutable region."
            )
        lo, hi = matched_span
        if replace_block == "":
            mut_lines[lo:hi] = []
        else:
            rep_with_nl = replace_block if replace_block.endswith("\n") else replace_block + "\n"
            mut_lines[lo:hi] = [rep_with_nl]
        updated = "".join(mut_lines)

    if updated == mutable:
        raise PatchApplicationError("Applied patch produced an identical no-op program.")
    if updated and not updated.endswith("\n"):
        updated += "\n"
    if START_MARKER in updated or END_MARKER in updated:
        raise PatchApplicationError("Attempted to forge or modify EVOLVE-BLOCK fence markers.")

    result = f"{header}{updated}{footer}"
    res_header, _, res_footer = split_evolve_scaffold(result)
    if res_header != header or res_footer != footer:
        raise PatchApplicationError("Applied patch corrupted EVOLVE-BLOCK scaffold boundaries.")
    return result


def generate_unified_git_patch(
    original_source: str,
    optimized_source: str,
    target_filename: str = "target.py",
) -> str:
    orig_lines = original_source.replace("\r\n", "\n").splitlines(keepends=True)
    opt_lines = optimized_source.replace("\r\n", "\n").splitlines(keepends=True)
    return "".join(
        difflib.unified_diff(
            orig_lines,
            opt_lines,
            fromfile=f"a/{target_filename}",
            tofile=f"b/{target_filename}",
        )
    )
