# AGENTS.md

Engineering standards for all Rust code in `/home/e/Projects/ai-terminal`.

- **`unsafe` code is strictly banned.** Every crate root (`lib.rs`, `main.rs`, `src/bin/*.rs`) must declare `#![forbid(unsafe_code)]`.

## High-Assurance Rust & Decision-Logic Standards

### 1. Encode Invariants in Types First
- **Eliminate boolean blindness:** Never accept 2+ raw `bool` parameters in a function signature or store loosely coupled flags in a struct. Model mutually exclusive states and modes as explicit `enum`s and validated newtypes.
- **Parse, don't validate:** Push boundary validation to constructors (`TryFrom` / `new() -> Result<Self, E>`) so downstream decision logic operates only on valid domain types.
- **No silent fallbacks or panics in library/production code:** Do not use `.unwrap()`, `.expect()`, unchecked indexing (`slice[i]`), or lossy `as` casts outside `#[cfg(test)]`. Propagate typed errors or handle every variant explicitly.

### 2. Pattern Matching & Decision Hygiene
- **Ban catch-all wildcards on domain enums:** Never use `_ =>` when matching on project-owned enums. Match every variant explicitly so future variant additions fail compilation instead of silently falling through.
- **Keep `match` arms flat and inspectable:** Avoid complex compound boolean expressions in `if` match guards (`if a || b && !c`). Extract non-trivial predicates into pure, named helper functions or lift them into a match tuple over explicit enums.
- **Zero dead or redundant clauses:** Every `match` arm, OR-pattern branch (`A | B`), and boolean sub-expression must be reachable and necessary. Never leave shadowed patterns or redundant conditions.

### 3. Behavioral Verification (Rust MC/DC Equivalent)
Line and branch coverage are insufficient for decision logic. For any function containing compound booleans, multi-arm `match` expressions, OR-patterns, range patterns, or match guards:

- **Subpattern independence (MC/DC rule):** Write tests proving that *each* refutable subpattern, OR-pattern alternative, range boundary, and guard clause can independently flip the outcome while all other inputs are held constant.
  - *Example:* For `(Role::Admin | Role::Ops, State::Active, 1..=10) if !is_locked`, tests must independently isolate `Admin` vs non-privileged, `Ops` vs non-privileged, `Active` vs inactive, range boundaries (`0`, `1`, `10`, `11`), and `is_locked` `false` vs `true`.
- **Exhaustive matrices for finite state/policy logic:** When a decision function takes small finite enums (total combinations <= 256), test the **entire Cartesian product** of inputs against a clear specification or oracle rather than hand-picking a few examples.
- **Property tests for open domains:** When inputs include integers, strings, slices, or state sequences, add `proptest` invariants covering boundary values and state-transition rules rather than relying only on fixed unit examples.
- **No tautological tests:** Every test must assert externally observable outputs or state transitions. Never mirror the implementation's branching logic inside the test body.

### 4. Mandatory Verification Gate
Before marking any task complete or opening a PR, run and pass all checks:

1. `cargo clippy --lib --bins --all-features -- -D warnings -D clippy::wildcard_enum_match_arm -D clippy::match_wildcard_for_single_variants -D clippy::unwrap_used -D clippy::indexing_slicing`
2. `cargo test --all-targets --all-features`
3. **If `cargo-mutants` is installed** and you modified decision, auth, parsing, or state-machine logic: run `cargo mutants --in-diff <diff_file>` (or scope with `-f <modified_file>`) and kill all non-equivalent surviving mutants before finishing.
4. **If `kani` harnesses exist** for the touched module: run `cargo kani` on the affected proofs.

If a check fails, fix the underlying type design, logic, or test gap—never add `#[allow(...)]` or weaken assertions without an explicit justification and human review.

## Zellij `0.45.1` & Security Lessons Learned
- **Plugin routing:** Always pass matching `--plugin-configuration pipe_name=<NAME>` whenever `--plugin <URL>` is supplied; Zellij `0.45.1` treats differing configs as distinct plugin instances.
- **Literal URL matching:** Zellij matches `file:...` plugin URLs literally (not canonicalized across symlinks like `/home` → `/var/home`).
- **Payload transport:** Pass JSON payloads to `zellij pipe` via **stdin** rather than positional CLI arguments to avoid leaking commands/secrets in `/proc/<pid>/cmdline` and hitting `ARG_MAX`.
- **UI integrity:** Escape ANSI/CSI/OSC/C0/C1 control characters and Unicode bidi/zero-width format characters in all untrusted display fields; warn visibly if `send_text` contains `\n` or `\r`; never silently truncate payloads without scroll/overflow indicators.
- **Queue & timeout hygiene:** Bound queue length and payload size; track request expiration so timed-out MCP calls cannot be accidentally executed later; restrict accepted `PipeSource` to `Cli` unless explicitly configured.
- **MCP robustness:** Reject non-object `arguments`, non-ASCII digits in pane IDs, non-positive/non-finite timeouts, and always spawn `zellij` with `shell=false` semantics (`Command::new`) and explicit argument separation (`--`).
