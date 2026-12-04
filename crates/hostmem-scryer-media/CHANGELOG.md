# Changelog

## 0.1.0

- `host_memory`: physical memory, narrowed by the tightest cgroup v1 or v2
  memory limit on the process's cgroup or its ancestors on Linux. Moved out of
  `par2-rs` so `par3-rs` sizes its default budgets the same way.
- An internal crate of the scryer-media archive crates (`par2-rs`,
  `par3-rs`), published only so they can depend on it. Its API carries no
  stability promise and outside use is not supported.
