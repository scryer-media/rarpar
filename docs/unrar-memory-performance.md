# RAR extraction: instructions and memory

`unrar-rs` 0.17.3 extracts RAR archives with fewer instructions and a smaller memory footprint. Extracting an encrypted stored member from several volumes peaks at 3.8 MB instead of 5.9 MB, and RAR5 members compressed with the fastest method take 6 to 7% fewer instructions. The bytes written are unchanged.

## Results

From 0.17.3 without these changes to 0.17.3, for one extraction of the whole archive. Instructions and cycles cover every thread of the process. Footprint is the process's peak physical footprint, peak heap the most bytes allocated at once. MB are 10⁶ bytes.

### Stored archives

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 84 MB | 60.0 → 57.9 (−3.4%) | 25.6 → 23.0 (−10.2%) | 4.7 → 3.6 | 3.2 → 2.1 | 161 → 133 |
| RAR5: 25 MB, 4 volumes | 20.1 → 18.7 (−6.8%) | 9.1 → 8.0 (−12.8%) | 4.6 → 3.6 | 4.2 → 4.2 | 222 → 170 |
| RAR5: 252 KB, 64 volumes | 17.0 → 6.6 (−61.0%) | 5.2 → 1.7 (−68.0%) | 2.8 → 3.0 | 0.7 → 0.7 | 3,285 → 2,190 |
| RAR5: 168 MB, 11 volumes | 119 → 116 (−2.6%) | 48.0 → 45.7 (−4.6%) | 4.8 → 3.7 | 4.2 → 4.2 | 790 → 648 |
| RAR5: 12.6 MB, 2 volumes, encrypted | 58.3 → 56.9 (−2.4%) | 16.5 → 15.6 (−5.6%) | 5.8 → 3.6 | 5.3 → 4.2 | 146 → 106 |
| RAR5: 12.6 MB, 2 volumes, encrypted headers | 58.3 → 57.0 (−2.3%) | 16.7 → 15.6 (−6.7%) | 5.8 → 3.6 | 5.3 → 4.2 | 176 → 133 |
| RAR5: 168 MB, encrypted | 553 → 550 (−0.6%) | 105 → 102 (−2.9%) | 4.7 → 3.6 | 3.2 → 2.1 | 255 → 224 |
| RAR5: 168 MB, 11 volumes, encrypted | 601 → 598 (−0.6%) | 111 → 107 (−3.3%) | 5.9 → 3.8 | 5.3 → 4.2 | 858 → 696 |
| RAR5: 168 MB, 11 volumes, encrypted headers | 602 → 599 (−0.5%) | 110 → 106 (−3.3%) | 6.0 → 3.8 | 5.3 → 4.2 | 1,144 → 961 |
| RAR5: 168 MB, BLAKE2sp | 1,031 → 1,031 (0.0%) | 403 → 403 (0.0%) | 8.9 → 8.9 | 7.4 → 7.4 | 252 → 240 |
| RAR5: 168 MB, 11 volumes, BLAKE2sp | 1,982 → 1,981 (0.0%) | 738 → 738 (0.0%) | 9.1 → 9.0 | 7.4 → 7.4 | 845 → 683 |
| RAR5: 4,000 files, 28 MB | 218 → 182 (−16.4%) | 56.2 → 47.7 (−15.1%) | 7.1 → 7.0 | 3.8 → 3.8 | 160,064 → 128,057 |
| RAR5: 512 files, 2.1 MB, 3 volumes, encrypted | 51.4 → 45.8 (−11.0%) | 16.2 → 14.9 (−7.7%) | 2.3 → 2.2 | 0.5 → 0.5 | 26,250 → 21,098 |
| RAR5: the same, four members at once | 114 → 106 (−6.5%) | 74.1 → 71.7 (−3.3%) | 2.6 → 2.6 | 0.5 → 0.5 | 29,133 → 23,995 |
| RAR4: 86 MB | 62.5 → 60.5 (−3.2%) | 26.7 → 24.9 (−6.7%) | 4.8 → 3.7 | 3.2 → 2.1 | 147 → 126 |
| RAR4: 16.8 MB, 3 volumes, encrypted | 81.4 → 80.0 (−1.7%) | 33.9 → 33.0 (−2.7%) | 5.9 → 3.7 | 5.3 → 4.2 | 189 → 148 |
| RAR4: 168 MB, 11 volumes | 121 → 118 (−2.4%) | 49.1 → 46.3 (−5.7%) | 4.8 → 3.8 | 4.2 → 4.2 | 589 → 542 |
| RAR4: 168 MB, 11 volumes, encrypted | 497 → 494 (−0.6%) | 106 → 101 (−4.1%) | 5.9 → 3.8 | 5.3 → 4.2 | 658 → 591 |

### Compressed archives, default threads

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 86 MB, fastest | 1,434 → 1,332 (−7.1%) | 920 → 803 (−12.7%) | 68.6 → 43.0 | 48.0 → 41.9 | 31,914 → 2,133 |
| RAR5: 86 MB, fastest, 3 volumes | 1,452 → 1,350 (−7.0%) | 921 → 805 (−12.6%) | 68.6 → 43.0 | 48.0 → 41.9 | 32,021 → 2,220 |
| RAR5: 86 MB, fastest, encrypted headers ¹ | 1,659 → 1,558 (−6.1%) | 949 → 832 (−12.3%) | 68.8 → 43.2 | 48.0 → 41.9 | 31,939 → 2,167 |
| RAR5: 3 files, 258 MB, fastest | 4,223 → 3,939 (−6.7%) | 2,705 → 2,377 (−12.1%) | 74.1 → 43.0 | 48.4 → 41.9 | 94,782 → 5,768 |
| RAR5: the same, four members at once | 4,354 → 4,090 (−6.1%) | 2,823 → 2,510 (−11.1%) | 387.2 → 376.2 | 384.7 → 374.2 | 97,364 → 14,833 |
| RAR5: 3 files, 86 MB, fastest, solid | 1,434 → 1,332 (−7.1%) | 917 → 803 (−12.5%) | 68.6 → 43.0 | 47.7 → 41.6 | 31,989 → 2,201 |
| RAR5: 2 files, 112 MB, fastest, solid, encrypted ¹ | 2,151 → 2,027 (−5.8%) | 1,219 → 1,133 (−7.1%) | 68.9 → 45.1 | 46.3 → 44.0 | 41,541 → 2,728 |
| RAR5: 4 files, 69 MB, best, solid | 704 → 450 (−36.0%) | 281 → 220 (−21.6%) | 50.0 → 43.2 | 45.8 → 41.6 | 20,137 → 1,066 |
| RAR5: 76 MB source text | 766 → 742 (−3.0%) | 282 → 272 (−3.6%) | 65.7 → 55.8 | 55.8 → 51.1 | 2,179 → 735 |
| RAR5: 76 MB source text, 3 volumes | 768 → 745 (−3.0%) | 282 → 271 (−3.9%) | 65.5 → 55.5 | 55.8 → 51.1 | 2,278 → 818 |
| RAR5: 76 MB source text, encrypted ¹ | 804 → 780 (−3.0%) | 293 → 282 (−3.6%) | 66.5 → 55.4 | 55.8 → 51.1 | 2,190 → 748 |
| RAR5: 76 MB source text, BLAKE2sp | 1,213 → 1,207 (−0.5%) | 458 → 453 (−1.1%) | 68.3 → 61.3 | 59.0 → 57.4 | 2,284 → 861 |
| RAR5: 3 files, 76 MB source text, solid | 711 → 686 (−3.4%) | 252 → 242 (−4.2%) | 57.1 → 44.8 | 45.7 → 44.0 | 1,807 → 218 |
| RAR5: 53 MB executables | 943 → 914 (−3.0%) | 410 → 397 (−3.1%) | 67.3 → 57.2 | 55.1 → 51.7 | 4,313 → 1,032 |
| RAR5: 2 files, 5.2 MB | 96.3 → 92.3 (−4.1%) | 50.5 → 48.7 (−3.6%) | 21.5 → 20.1 | 17.1 → 19.9 | 2,213 → 346 |
| RAR5: 227 KB | 3.5 → 3.2 (−8.8%) | 0.9 → 0.8 (−9.8%) | 6.8 → 2.5 | 5.0 → 1.2 | 82 → 64 |
| RAR5: 4,000 files, 28 MB | 941 → 959 (+1.8%) | 306 → 314 (+2.4%) | 6.4 → 6.7 | 8.2 → 4.2 | 186,407 → 154,400 |
| RAR5: 4,000 files, 28 MB, solid | 540 → 501 (−7.4%) | 162 → 153 (−5.7%) | 35.2 → 35.1 | 41.5 → 37.6 | 159,974 → 126,701 |
| RAR5: 4,000 files, 28 MB, encrypted | 1,012 → 1,030 (+1.8%) | 327 → 333 (+2.0%) | 6.5 → 6.7 | 8.2 → 4.2 | 222,411 → 190,404 |
| RAR4: 86 MB, fastest, 3 volumes | 1,486 → 1,465 (−1.4%) | 754 → 745 (−1.2%) | 16.0 → 7.5 | 12.4 → 8.2 | 191 → 236 |
| RAR4: 3 files, 86 MB, fastest, solid | 1,468 → 1,447 (−1.4%) | 751 → 742 (−1.2%) | 16.0 → 7.5 | 12.1 → 7.9 | 187 → 228 |
| RAR4: 3 files, 79 MB, fastest, encrypted | 1,506 → 1,487 (−1.3%) | 718 → 710 (−1.2%) | 14.9 → 7.5 | 12.4 → 8.2 | 256 → 250 |
| RAR4: 34 MB, PPMd | 36,633 → 36,624 (0.0%) | 14,588 → 14,630 (+0.3%) | 30.7 → 24.3 | 29.1 → 24.9 | 90 → 95 |
| RAR4: 4 files, 379 KB, mixed methods | 5.6 → 5.6 (−0.2%) | 1.3 → 1.3 (−1.5%) | 2.8 → 2.8 | 1.3 → 1.3 | 176 → 148 |
| RAR4: 76 MB source text | 986 → 968 (−1.8%) | 328 → 321 (−2.2%) | 14.0 → 7.5 | 12.4 → 8.2 | 108 → 156 |
| RAR4: 76 MB source text, 3 volumes | 987 → 972 (−1.6%) | 328 → 322 (−1.7%) | 15.4 → 12.5 | 13.0 → 10.8 | 200 → 239 |
| RAR4: 53 MB executables | 1,069 → 1,051 (−1.8%) | 393 → 387 (−1.6%) | 23.7 → 12.9 | 12.4 → 8.9 | 753 → 742 |
| RAR4: 4,000 files, 28 MB | 1,030 → 1,020 (−1.0%) | 319 → 316 (−0.8%) | 6.5 → 6.4 | 4.6 → 4.6 | 156,055 → 136,053 |
| RAR4: 4,000 files, 28 MB, solid | 744 → 732 (−1.5%) | 218 → 217 (−0.7%) | 11.2 → 11.1 | 8.5 → 8.5 | 148,064 → 128,062 |

### Compressed RAR5 archives, one decode thread

With `RarArchive::set_max_decode_threads` at 1. Stored and RAR4 archives decode on one thread in either case, and their figures are the same as above.

| Archive | Instructions (M) | Cycles (M) | Footprint (MB) | Peak heap (MB) | Allocations |
|---|---:|---:|---:|---:|---:|
| RAR5: 86 MB, fastest | 1,455 → 1,435 (−1.4%) | 749 → 741 (−1.1%) | 43.1 → 37.8 | 41.8 → 37.5 | 114 → 147 |
| RAR5: 86 MB, fastest, 3 volumes | 1,473 → 1,453 (−1.3%) | 751 → 742 (−1.2%) | 43.1 → 37.8 | 41.8 → 37.5 | 223 → 230 |
| RAR5: 86 MB, fastest, encrypted headers ¹ | 1,679 → 1,659 (−1.2%) | 777 → 767 (−1.2%) | 43.2 → 37.8 | 41.8 → 37.5 | 142 → 174 |
| RAR5: 3 files, 258 MB, fastest | 4,309 → 4,255 (−1.3%) | 2,215 → 2,194 (−0.9%) | 43.2 → 37.8 | 41.8 → 37.5 | 301 → 396 |
| RAR5: the same, four members at once | 4,453 → 4,396 (−1.3%) | 2,295 → 2,266 (−1.3%) | 371.5 → 361.9 | 370.3 → 360.9 | 259 → 162 |
| RAR5: 3 files, 86 MB, fastest, solid | 1,455 → 1,435 (−1.4%) | 749 → 741 (−1.1%) | 43.1 → 37.8 | 41.5 → 37.2 | 189 → 206 |
| RAR5: 2 files, 112 MB, fastest, solid, encrypted ¹ | 2,182 → 2,153 (−1.3%) | 1,012 → 999 (−1.3%) | 49.4 → 37.8 | 43.5 → 37.2 | 196 → 223 |
| RAR5: 4 files, 69 MB, best, solid | 665 → 461 (−30.6%) | 238 → 204 (−14.1%) | 44.3 → 37.8 | 41.5 → 37.2 | 490 → 416 |
| RAR5: 76 MB source text | 702 → 685 (−2.3%) | 248 → 241 (−2.7%) | 44.6 → 41.6 | 42.4 → 40.1 | 123 → 147 |
| RAR5: 76 MB source text, 3 volumes | 704 → 688 (−2.3%) | 247 → 241 (−2.6%) | 44.6 → 41.6 | 42.4 → 40.1 | 224 → 230 |
| RAR5: 76 MB source text, encrypted ¹ | 739 → 723 (−2.2%) | 257 → 251 (−2.6%) | 44.6 → 41.6 | 42.4 → 40.1 | 135 → 159 |
| RAR5: 76 MB source text, BLAKE2sp | 1,113 → 1,117 (+0.4%) | 402 → 404 (+0.5%) | 46.7 → 48.2 | 44.5 → 45.3 | 131 → 174 |
| RAR5: 3 files, 76 MB source text, solid | 706 → 686 (−2.9%) | 249 → 241 (−3.6%) | 54.0 → 41.8 | 42.0 → 40.3 | 237 → 214 |
| RAR5: 53 MB executables | 828 → 804 (−2.8%) | 337 → 328 (−2.5%) | 52.8 → 41.7 | 41.6 → 38.3 | 340 → 319 |
| RAR5: 2 files, 5.2 MB | 91.6 → 91.3 (−0.3%) | 46.3 → 46.2 (−0.2%) | 15.9 → 12.7 | 13.4 → 12.3 | 115 → 99 |
| RAR5: 227 KB | 3.2 → 3.2 (−0.6%) | 0.8 → 0.8 (−2.4%) | 2.5 → 2.5 | 1.3 → 1.3 | 74 → 62 |
| RAR5: 4,000 files, 28 MB | 1,022 → 987 (−3.5%) | 334 → 327 (−2.0%) | 6.3 → 6.3 | 4.0 → 4.0 | 181,038 → 149,031 |
| RAR5: 4,000 files, 28 MB, solid | 637 → 602 (−5.5%) | 199 → 190 (−4.3%) | 35.0 → 35.0 | 37.4 → 37.4 | 152,396 → 120,389 |
| RAR5: 4,000 files, 28 MB, encrypted | 1,089 → 1,052 (−3.4%) | 354 → 346 (−2.3%) | 6.4 → 6.3 | 4.0 → 4.0 | 217,042 → 185,035 |

¹ The cycles of these rows also depend on where the heap places the AES key schedule. When it crosses a page boundary, decryption takes more cycles for the same instructions.

An archive of many small members that are compressed and not solid takes 1.8% more instructions than before with the default thread count, and 3.5% fewer with one decode thread. The RAR5 input stage is now sized to the member, and one that small is cleared for each. Its peak heap is half what it was.

## What changed

- The CRC32 of a large member is taken on the calling thread on Apple Silicon when it is the only hash, which saves the hashing thread and its buffers.
- CRC32 values of adjacent ranges are combined with `crc-turbo`.
- Decoded output is written in pieces of at most 1 MiB, and reads of stored data return to whole 1 MiB spans after a volume boundary.
- The multi-threaded RAR5 decoder rebuilds its Huffman tables in place, and its input stage is sized to the member, up to 4 MiB.
- RAR5 delta filters run on NEON.
- RAR5 headers are read with two reads each instead of three, and opening a member or volume allocates less.

## Measurement

Apple M5 Max, macOS, the workspace release profile. Figures are medians of five interleaved rounds. Each archive was extracted one member at a time, except where noted, to a writer that discards its input; archives too small to measure on their own were extracted repeatedly, and the figures are for one extraction. The extracted bytes of both builds were compared first, for every archive and both thread settings. Archives are from RAR 6.24 and 7.20 and the test corpus.
