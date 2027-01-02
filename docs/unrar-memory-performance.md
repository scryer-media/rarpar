# RAR extraction: instructions and memory

`unrar-rs` 0.17.3 extracts RAR archives with fewer instructions and a smaller memory footprint. Extracting an encrypted stored member from several volumes peaks at 3.8 MB instead of 5.9 MB, and RAR5 members compressed with the fastest method take 6 to 7% fewer instructions. The bytes written are unchanged.

## Results

From 0.17.3 without these changes to 0.17.3, for one extraction of the whole archive. Instructions and cycles cover every thread of the process. Footprint is the process's peak physical footprint, peak heap the most bytes allocated at once. MB are 10⁶ bytes.

### Stored archives

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 84 MB | 60.0 → 57.9 (−3.4%) | 26.9 → 24.5 (−9.0%) | 4.7 → 3.6 | 3.2 → 2.1 | 161 → 130 |
| RAR5: 25 MB, 4 volumes | 20.1 → 18.7 (−6.8%) | 8.7 → 7.7 (−11.9%) | 4.6 → 3.6 | 4.2 → 4.2 | 222 → 167 |
| RAR5: 252 KB, 64 volumes | 17.0 → 6.6 (−61.1%) | 5.2 → 1.7 (−67.6%) | 2.8 → 3.0 | 0.7 → 0.7 | 3,285 → 2,187 |
| RAR5: 168 MB, 11 volumes | 120 → 116 (−2.7%) | 47.7 → 45.0 (−5.6%) | 4.8 → 3.8 | 4.2 → 4.2 | 790 → 645 |
| RAR5: 12.6 MB, 2 volumes, encrypted | 58.3 → 56.9 (−2.4%) | 16.8 → 15.6 (−7.2%) | 5.8 → 3.6 | 5.3 → 4.2 | 146 → 103 |
| RAR5: 12.6 MB, 2 volumes, encrypted headers | 58.4 → 57.0 (−2.3%) | 16.9 → 15.6 (−7.2%) | 5.8 → 3.6 | 5.3 → 4.2 | 176 → 130 |
| RAR5: 168 MB, encrypted | 553 → 550 (−0.6%) | 109 → 102 (−6.9%) | 4.7 → 3.6 | 3.2 → 2.1 | 255 → 221 |
| RAR5: 168 MB, 11 volumes, encrypted | 601 → 598 (−0.6%) | 114 → 107 (−6.2%) | 5.9 → 3.8 | 5.3 → 4.2 | 858 → 693 |
| RAR5: 168 MB, 11 volumes, encrypted headers | 602 → 599 (−0.6%) | 113 → 106 (−6.0%) | 6.0 → 3.8 | 5.3 → 4.2 | 1,144 → 958 |
| RAR5: 168 MB, BLAKE2sp | 1,032 → 1,031 (0.0%) | 405 → 404 (−0.1%) | 8.9 → 8.9 | 7.4 → 7.4 | 252 → 237 |
| RAR5: 168 MB, 11 volumes, BLAKE2sp | 1,982 → 1,981 (0.0%) | 741 → 741 (0.0%) | 9.1 → 9.1 | 7.4 → 7.4 | 845 → 680 |
| RAR5: 4,000 files, 28 MB | 218 → 174 (−20.3%) | 55.7 → 45.4 (−18.4%) | 7.1 → 7.0 | 3.8 → 3.8 | 160,064 → 116,057 |
| RAR5: 512 files, 2.1 MB, 3 volumes, encrypted | 51.4 → 44.7 (−13.2%) | 16.3 → 14.8 (−9.3%) | 2.3 → 2.2 | 0.5 → 0.5 | 26,250 → 19,562 |
| RAR5: the same, four members at once | 114 → 107 (−5.8%) | 79.7 → 73.8 (−7.4%) | 2.6 → 2.5 | 0.5 → 0.5 | 29,133 → 22,459 |
| RAR4: 86 MB | 62.5 → 60.5 (−3.3%) | 28.2 → 25.3 (−10.2%) | 4.8 → 3.7 | 3.2 → 2.1 | 147 → 122 |
| RAR4: 16.8 MB, 3 volumes, encrypted | 81.4 → 79.9 (−1.8%) | 34.5 → 33.1 (−4.1%) | 5.9 → 3.7 | 5.3 → 4.2 | 189 → 145 |
| RAR4: 168 MB, 11 volumes | 121 → 118 (−2.4%) | 48.4 → 45.8 (−5.5%) | 4.8 → 3.8 | 4.2 → 4.2 | 589 → 539 |
| RAR4: 168 MB, 11 volumes, encrypted | 497 → 494 (−0.6%) | 108 → 102 (−5.7%) | 5.9 → 3.8 | 5.3 → 4.2 | 658 → 588 |

### Compressed archives, default threads

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 86 MB, fastest | 1,435 → 1,334 (−7.1%) | 923 → 808 (−12.4%) | 68.6 → 43.0 | 48.0 → 41.9 | 31,908 → 2,130 |
| RAR5: 86 MB, fastest, 3 volumes | 1,454 → 1,352 (−7.0%) | 924 → 814 (−11.9%) | 68.6 → 43.0 | 48.0 → 41.9 | 32,018 → 2,213 |
| RAR5: 86 MB, fastest, encrypted headers ¹ | 1,660 → 1,560 (−6.0%) | 963 → 842 (−12.6%) | 68.9 → 43.2 | 48.0 → 41.9 | 31,937 → 2,156 |
| RAR5: 3 files, 258 MB, fastest | 4,228 → 3,939 (−6.8%) | 2,626 → 2,401 (−8.5%) | 74.2 → 43.1 | 48.5 → 41.9 | 94,779 → 5,746 |
| RAR5: the same, four members at once | 4,359 → 4,108 (−5.7%) | 2,829 → 2,544 (−10.1%) | 388.1 → 376.3 | 385.7 → 374.2 | 97,459 → 14,834 |
| RAR5: 3 files, 86 MB, fastest, solid | 1,435 → 1,332 (−7.1%) | 928 → 807 (−13.0%) | 68.6 → 43.0 | 47.7 → 41.6 | 31,985 → 2,187 |
| RAR5: 2 files, 112 MB, fastest, solid, encrypted ¹ | 2,152 → 2,025 (−5.9%) | 1,233 → 1,088 (−11.8%) | 68.9 → 45.1 | 46.3 → 43.9 | 41,537 → 2,714 |
| RAR5: 4 files, 69 MB, best, solid | 704 → 450 (−36.1%) | 285 → 222 (−22.3%) | 50.0 → 43.2 | 45.8 → 41.6 | 20,135 → 1,052 |
| RAR5: 76 MB source text | 769 → 745 (−3.1%) | 294 → 283 (−3.8%) | 66.0 → 56.5 | 56.6 → 51.1 | 2,176 → 730 |
| RAR5: 76 MB source text, 3 volumes | 770 → 747 (−2.9%) | 292 → 280 (−4.3%) | 68.4 → 56.2 | 57.7 → 51.1 | 2,277 → 813 |
| RAR5: 76 MB source text, encrypted ¹ | 804 → 782 (−2.7%) | 319 → 292 (−8.4%) | 66.2 → 56.6 | 55.8 → 51.1 | 2,186 → 741 |
| RAR5: 76 MB source text, BLAKE2sp | 1,214 → 1,207 (−0.5%) | 465 → 463 (−0.4%) | 69.2 → 61.5 | 59.8 → 57.4 | 2,285 → 855 |
| RAR5: 3 files, 76 MB source text, solid | 713 → 687 (−3.6%) | 261 → 248 (−5.2%) | 57.1 → 44.8 | 45.7 → 44.0 | 1,807 → 209 |
| RAR5: 53 MB executables | 943 → 915 (−3.0%) | 423 → 407 (−3.7%) | 66.6 → 58.3 | 55.1 → 51.7 | 4,315 → 1,025 |
| RAR5: 2 files, 5.2 MB | 96.4 → 92.5 (−4.1%) | 51.4 → 49.6 (−3.4%) | 21.5 → 20.2 | 17.1 → 19.9 | 2,212 → 339 |
| RAR5: 227 KB | 3.5 → 3.2 (−8.8%) | 0.9 → 0.8 (−7.6%) | 6.8 → 2.5 | 5.0 → 0.9 | 82 → 61 |
| RAR5: 4,000 files, 28 MB | 942 → 879 (−6.6%) | 305 → 292 (−4.4%) | 6.4 → 6.8 | 8.2 → 4.2 | 186,407 → 142,400 |
| RAR5: 4,000 files, 28 MB, solid | 542 → 494 (−8.9%) | 169 → 157 (−6.9%) | 35.2 → 35.1 | 41.5 → 37.6 | 159,974 → 114,701 |
| RAR5: 4,000 files, 28 MB, encrypted | 1,012 → 949 (−6.2%) | 327 → 309 (−5.4%) | 6.5 → 6.8 | 8.2 → 4.2 | 222,411 → 178,404 |
| RAR4: 86 MB, fastest, 3 volumes | 1,486 → 1,465 (−1.4%) | 755 → 745 (−1.3%) | 16.0 → 7.5 | 12.4 → 8.2 | 191 → 232 |
| RAR4: 3 files, 86 MB, fastest, solid | 1,468 → 1,447 (−1.4%) | 752 → 742 (−1.3%) | 16.0 → 7.5 | 12.1 → 7.9 | 187 → 219 |
| RAR4: 3 files, 79 MB, fastest, encrypted | 1,507 → 1,487 (−1.3%) | 721 → 712 (−1.3%) | 14.9 → 7.5 | 12.4 → 8.2 | 256 → 241 |
| RAR4: 34 MB, PPMd | 36,633 → 36,623 (0.0%) | 17,114 → 17,109 (0.0%) | 30.7 → 24.3 | 29.1 → 24.9 | 90 → 92 |
| RAR4: 4 files, 379 KB, mixed methods | 5.6 → 5.6 (−0.5%) | 1.3 → 1.3 (+0.8%) | 2.8 → 2.6 | 1.3 → 1.0 | 176 → 136 |
| RAR4: 76 MB source text | 986 → 968 (−1.8%) | 329 → 322 (−2.2%) | 14.0 → 7.4 | 12.4 → 8.2 | 108 → 153 |
| RAR4: 76 MB source text, 3 volumes | 987 → 972 (−1.6%) | 329 → 322 (−2.0%) | 15.5 → 12.5 | 13.0 → 10.8 | 200 → 236 |
| RAR4: 53 MB executables | 1,069 → 1,051 (−1.8%) | 395 → 388 (−1.7%) | 23.7 → 13.0 | 12.4 → 8.9 | 753 → 739 |
| RAR4: 4,000 files, 28 MB | 1,031 → 1,005 (−2.5%) | 316 → 312 (−1.5%) | 6.5 → 6.8 | 4.6 → 4.6 | 156,055 → 120,053 |
| RAR4: 4,000 files, 28 MB, solid | 744 → 723 (−2.8%) | 221 → 216 (−1.9%) | 11.2 → 11.1 | 8.5 → 8.5 | 148,064 → 112,062 |

### Compressed RAR5 archives, one decode thread

With `RarArchive::set_max_decode_threads` at 1. Stored and RAR4 archives decode on one thread in either case, and their figures are the same as above.

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 86 MB, fastest | 1,456 → 1,437 (−1.3%) | 749 → 742 (−1.0%) | 43.2 → 37.8 | 41.8 → 37.5 | 114 → 144 |
| RAR5: 86 MB, fastest, 3 volumes | 1,473 → 1,456 (−1.2%) | 750 → 743 (−0.9%) | 43.1 → 37.8 | 41.8 → 37.5 | 223 → 227 |
| RAR5: 86 MB, fastest, encrypted headers ¹ | 1,681 → 1,661 (−1.1%) | 780 → 771 (−1.1%) | 43.1 → 37.8 | 41.8 → 37.5 | 142 → 171 |
| RAR5: 3 files, 258 MB, fastest | 4,311 → 4,255 (−1.3%) | 2,220 → 2,197 (−1.0%) | 43.2 → 37.8 | 41.8 → 37.5 | 301 → 385 |
| RAR5: the same, four members at once | 4,469 → 4,411 (−1.3%) | 2,307 → 2,280 (−1.2%) | 373.6 → 361.9 | 372.4 → 360.9 | 261 → 153 |
| RAR5: 3 files, 86 MB, fastest, solid | 1,456 → 1,435 (−1.5%) | 748 → 740 (−1.1%) | 43.2 → 37.8 | 41.5 → 37.2 | 189 → 195 |
| RAR5: 2 files, 112 MB, fastest, solid, encrypted ¹ | 2,185 → 2,153 (−1.5%) | 1,014 → 1,049 (+3.5%) | 49.5 → 37.8 | 43.5 → 37.2 | 196 → 216 |
| RAR5: 4 files, 69 MB, best, solid | 667 → 463 (−30.5%) | 240 → 208 (−13.4%) | 44.3 → 37.8 | 41.5 → 37.2 | 490 → 401 |
| RAR5: 76 MB source text | 702 → 688 (−2.0%) | 258 → 248 (−3.6%) | 44.6 → 41.6 | 42.4 → 40.1 | 123 → 144 |
| RAR5: 76 MB source text, 3 volumes | 706 → 690 (−2.2%) | 256 → 249 (−2.5%) | 44.6 → 41.6 | 42.4 → 40.1 | 224 → 227 |
| RAR5: 76 MB source text, encrypted ¹ | 742 → 726 (−2.2%) | 266 → 261 (−2.0%) | 45.6 → 41.6 | 43.4 → 40.1 | 136 → 156 |
| RAR5: 76 MB source text, BLAKE2sp | 1,113 → 1,117 (+0.4%) | 410 → 412 (+0.3%) | 46.7 → 48.2 | 44.5 → 45.3 | 131 → 171 |
| RAR5: 3 files, 76 MB source text, solid | 706 → 687 (−2.7%) | 262 → 249 (−4.8%) | 54.0 → 41.8 | 42.0 → 40.3 | 237 → 203 |
| RAR5: 53 MB executables | 828 → 806 (−2.6%) | 345 → 333 (−3.5%) | 52.8 → 41.7 | 41.6 → 38.3 | 340 → 316 |
| RAR5: 2 files, 5.2 MB | 91.6 → 91.4 (−0.2%) | 46.5 → 46.5 (−0.1%) | 15.9 → 12.7 | 13.4 → 12.3 | 115 → 93 |
| RAR5: 227 KB | 3.2 → 3.2 (−0.9%) | 0.8 → 0.8 (0.0%) | 2.5 → 2.5 | 1.3 → 1.1 | 74 → 59 |
| RAR5: 4,000 files, 28 MB | 1,024 → 896 (−12.5%) | 334 → 298 (−10.6%) | 6.3 → 6.8 | 4.0 → 4.6 | 181,038 → 133,032 |
| RAR5: 4,000 files, 28 MB, solid | 638 → 493 (−22.7%) | 204 → 160 (−21.7%) | 35.0 → 35.0 | 37.4 → 37.9 | 152,396 → 104,390 |
| RAR5: 4,000 files, 28 MB, encrypted | 1,090 → 963 (−11.7%) | 352 → 316 (−10.2%) | 6.4 → 6.8 | 4.0 → 4.6 | 217,042 → 169,036 |

¹ The cycles of these rows also depend on where the heap places the AES key schedule. When it crosses a page boundary, decryption takes more cycles for the same instructions.

Archives of 4,000 small compressed members that are not solid take 2.5 to 12.5% fewer instructions, with a footprint 0.3 to 0.5 MB larger.

## What changed

- The CRC32 of a large member is taken on the calling thread on Apple Silicon when it is the only hash, which saves the hashing thread and its buffers.
- CRC32 values of adjacent ranges are combined with `crc-turbo`.
- Decoded output is written in pieces of at most 1 MiB, and reads of stored data return to whole 1 MiB spans after a volume boundary.
- The multi-threaded RAR5 decoder rebuilds its Huffman tables in place, and its input stage is sized to the member, up to 4 MiB.
- RAR5 delta filters run on NEON.
- A compressed member with less than 256 KiB of packed data is read straight into the decoder's input buffer, and the RAR5 decoder keeps that buffer from one member to the next on one thread too.
- Extracting a member builds its `MemberInfo` only when something asks for it.
- RAR5 headers are read with two reads each instead of three, and opening a member or volume allocates less.

## Measurement

Apple M5 Max, macOS, the workspace release profile. Figures are medians of five interleaved rounds. Each archive was extracted one member at a time, except where noted, to a writer that discards its input; archives too small to measure on their own were extracted repeatedly, and the figures are for one extraction. The extracted bytes of both builds were compared first, for every archive and both thread settings. Archives are from RAR 6.24 and 7.20 and the test corpus.
