# hostmem-scryer-media

How much memory the host gives this process: the machine's physical memory,
narrowed on Linux by the memory limit of the process's cgroup and every
ancestor cgroup (cgroup v1 `memory.limit_in_bytes` or v2 `memory.max`, found
through `/proc/self/mountinfo`).

```rust
let bytes = hostmem_scryer_media::host_memory();
// Size a default budget from it, with a fallback when it cannot be read.
let budget = bytes.map_or(256 << 20, |bytes| bytes / 8);
```

`par2-rs` and `par3-rs` size their default memory budgets from it.
`host_memory` returns `None` when neither the operating system nor the
cgroup files answer, for example on WASI.

## License

Apache-2.0.
