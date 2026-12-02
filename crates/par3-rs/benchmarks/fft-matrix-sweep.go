//go:build darwin || linux

// Measure repairs against the 1 GiB fixture described in fft-matrix-repair.md.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ck(e error) {
	if e != nil {
		panic(e)
	}
}
func digest(p string) string {
	f, e := os.Open(p)
	ck(e)
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	ck(e)
	return string(h.Sum(nil))
}
func main() {
	if len(os.Args) < 5 {
		fmt.Fprintln(os.Stderr, "usage: fft-matrix-sweep ENGINE FIXTURE_ROOT REPEATS LOSS [LOSS ...]")
		os.Exit(2)
	}
	bin, root := os.Args[1], os.Args[2]
	reps, e := strconv.Atoi(os.Args[3])
	ck(e)
	good := filepath.Join(root, "good", "data.bin")
	expect := digest(good)
	selection := os.Getenv("COMPARE_MODES")
	if selection == "" {
		selection = "hybrid,fft,cauchy"
	}
	modes := strings.Split(selection, ",")
	startBlock, step := 29, 379
	if os.Getenv("COMPARE_LAYOUT") == "clustered" {
		startBlock, step = 311, 1
	}
	copyFlag := "-c"
	rssUnit := float64(1 << 20)
	if runtime.GOOS == "linux" {
		copyFlag = "--reflink=auto"
		rssUnit = 1024
	}
	fmt.Println("loss,rep,mode,wall,cpu,rss_mib,decode,repair,source_read_calls")
	for rep := 0; rep < reps; rep++ {
		for i, arg := range os.Args[4:] {
			loss, e := strconv.Atoi(arg)
			ck(e)
			if reps < 1 || loss < 1 || loss > 103 {
				panic("use positive repetitions and a loss count between 1 and 103")
			}
			for j := range modes {
				mode := modes[(j+i+rep)%len(modes)]
				dir, e := os.MkdirTemp(root, "run-")
				ck(e)
				p := filepath.Join(dir, "data.bin")
				ck(exec.Command("/bin/cp", copyFlag, good, p).Run())
				f, e := os.OpenFile(p, os.O_RDWR, 0)
				ck(e)
				for k := 0; k < loss; k++ {
					off := int64(((startBlock+step*k)%1024)*1048576 + 777)
					var b [1]byte
					_, e = f.ReadAt(b[:], off)
					ck(e)
					b[0] ^= 1
					_, e = f.WriteAt(b[:], off)
					ck(e)
				}
				ck(f.Close())
				codec := "fft"
				engine := bin
				selector := "0"
				switch mode {
				case "old":
					engine = os.Getenv("COMPARE_OLD")
					selector = "1"
				case "matrix":
					selector = "1"
				case "hybrid":
					selector = "auto"
				case "fft":
				case "cauchy":
					codec = "cauchy"
				default:
					panic(mode)
				}
				cmd := exec.Command(engine, "repair", dir, filepath.Join(root, codec), dir, "16", "512")
				cmd.Env = append(os.Environ(), "RARPAR_SPIKE_FFT_MATRIX="+selector)
				start := time.Now()
				raw, e := cmd.CombinedOutput()
				wall := time.Since(start).Seconds()
				if e != nil {
					panic(string(raw) + e.Error())
				}
				if digest(p) != expect {
					panic("output mismatch")
				}
				var dec, repair float64
				var lost, reads int
				sc := bufio.NewScanner(bytes.NewReader(raw))
				for sc.Scan() {
					var m map[string]any
					ck(json.Unmarshal(sc.Bytes(), &m))
					if m["stage"] == "repair" {
						repair = m["seconds"].(float64)
					}
					if m["internal_stage"] == "Decode" {
						dec = m["seconds"].(float64)
					}
					if l, ok := m["lost_blocks"]; ok {
						lost = int(l.(float64))
					}
					if count, ok := m["source_read_calls"]; ok {
						reads = int(count.(float64))
					}
				}
				ck(sc.Err())
				if lost != loss || repair == 0 || reads == 0 {
					panic(string(raw))
				}
				fmt.Printf("%d,%d,%s,%.5f,%.5f,%.1f,%.5f,%.5f,%d\n", loss, rep, mode, wall, (cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()).Seconds(), float64(cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss)/rssUnit, dec, repair, reads)
				ck(os.RemoveAll(dir))
			}
		}
	}
}
