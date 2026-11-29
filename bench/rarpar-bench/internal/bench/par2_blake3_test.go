package bench

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/scryer-media/rarpar/bench/rarpar-bench/internal/procmeasure"
)

var blake3CLI = flag.String("par2-blake3-cli", "", "release rarpar executable for the paired PAR2 benchmark")
var blake3Layouts = flag.String("par2-blake3-layouts", "", "JSON object of named layouts with lengths, slice and rows")

type blake3Layout struct {
	Lengths []int64 `json:"lengths"`
	Slice   int     `json:"slice"`
	Rows    int     `json:"rows"`
}

// BenchmarkPAR2Blake3 times the two CLI modes on the same source files.
// Alternate their order for each pair. Warmup and fixture setup are outside
// the reported child metrics. Use -benchtime=4x for four paired observations.
func BenchmarkPAR2Blake3(b *testing.B) {
	if *blake3CLI == "" {
		b.Skip("pass -par2-blake3-cli to benchmark a release binary")
	}
	binary, err := filepath.Abs(*blake3CLI)
	if err != nil {
		b.Fatal(err)
	}
	layouts := map[string]blake3Layout{"1GiB": {Lengths: []int64{1 << 30}, Slice: 512 << 10, Rows: 205}}
	if *blake3Layouts != "" {
		data, err := os.ReadFile(*blake3Layouts)
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Unmarshal(data, &layouts); err != nil {
			b.Fatal(err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(layouts)) {
		layout := layouts[name]
		b.Run(name, func(b *testing.B) {
			root := b.TempDir()
			var files []string
			rng := rand.New(rand.NewSource(1))
			for i, length := range layout.Lengths {
				name := fmt.Sprintf("item-%03d.bin", i)
				f, err := os.Create(filepath.Join(root, name))
				if err != nil {
					b.Fatal(err)
				}
				_, writeErr := io.CopyN(f, rng, length)
				closeErr := f.Close()
				if writeErr != nil {
					b.Fatal(writeErr)
				}
				if closeErr != nil {
					b.Fatal(closeErr)
				}
				files = append(files, name)
			}
			warm := func() {
				for _, name := range files {
					f, err := os.Open(filepath.Join(root, name))
					if err != nil {
						b.Fatal(err)
					}
					_, readErr := io.Copy(io.Discard, f)
					closeErr := f.Close()
					if readErr != nil {
						b.Fatal(readErr)
					}
					if closeErr != nil {
						b.Fatal(closeErr)
					}
				}
			}
			metrics := make(map[string]float64)
			measure := func(dir, label string, args []string) {
				warm()
				r := procmeasure.Run(b.Context(), procmeasure.Command{Path: binary, Dir: dir, Args: args})
				if r.Err != nil || r.ExitCode != 0 || r.MaxRSSBytes == 0 || strings.Contains(r.Stderr, "using standard PAR2 checks") {
					b.Fatalf("%s: %v, exit %d, RSS %d: %s", label, r.Err, r.ExitCode, r.MaxRSSBytes, r.Stderr)
				}
				metrics[label+"-wall-s"] += r.WallSeconds
				metrics[label+"-CPU-s"] += r.UserSeconds + r.SysSeconds
				metrics[label+"-peak-MiB"] += float64(r.MaxRSSBytes) / (1 << 20)
				b.Logf("%s wall=%.6fs cpu=%.6fs peak=%.2fMiB", label, r.WallSeconds, r.UserSeconds+r.SysSeconds, float64(r.MaxRSSBytes)/(1<<20))

			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				modes := [2]string{"md5", "blake3"}
				if i%2 == 1 {
					modes[0], modes[1] = modes[1], modes[0]
				}
				iteration, err := os.MkdirTemp(root, "pair-")
				if err != nil {
					b.Fatal(err)
				}
				var extended string
				for _, mode := range modes {
					dir := filepath.Join(iteration, mode)
					if err := os.Mkdir(dir, 0700); err != nil {
						b.Fatal(err)
					}
					for _, name := range files {
						if err := os.Link(filepath.Join(root, name), filepath.Join(dir, name)); err != nil {
							b.Fatal(err)
						}
					}
					args := []string{"par", "create", "--quiet", "-s", strconv.Itoa(layout.Slice), "--recovery-count", strconv.Itoa(layout.Rows)}
					if mode == "blake3" {
						args = append(args, "--experimental-blake3")
					}
					measure(dir, "create-"+mode, append(append(args, "set.par2"), files...))
					if mode == "blake3" {
						extended = dir
					}
				}
				for _, mode := range modes {
					// The normal diagnostic tells the benchmark if BLAKE3 fell back.
					args := []string{"par", "verify"}
					if mode == "blake3" {
						args = append(args, "--experimental-blake3")
					}
					measure(extended, "verify-"+mode, append(args, "set.par2"))
				}
				if err := os.RemoveAll(iteration); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(0, "ns/op")
			for label, total := range metrics {
				b.ReportMetric(total/float64(b.N), label+"/op")
			}
		})
	}
}
