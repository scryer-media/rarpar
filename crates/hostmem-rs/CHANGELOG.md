# Changelog

## 0.1.0

- `host_memory`: physical memory, narrowed by the tightest cgroup v1 or v2
  memory limit on the process's cgroup or its ancestors on Linux. Moved out of
  `par2-rs` so `par3-rs` sizes its default budgets the same way.
