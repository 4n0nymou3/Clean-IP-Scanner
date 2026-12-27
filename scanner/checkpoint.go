package scanner

import (
	"encoding/json"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	checkpointFile    = "scan_checkpoint.json"
	saveIntervalMode1 = 2000
	saveIntervalMode2 = 500
)

type CheckpointPhase string

const (
	PhasePing  CheckpointPhase = "ping"
	PhaseSpeed CheckpointPhase = "speed"
	PhaseDone  CheckpointPhase = "done"
)

type cpPingResult struct {
	IP       string `json:"ip"`
	Port     int    `json:"port,omitempty"`
	Sended   int    `json:"sended"`
	Received int    `json:"received"`
	DelayMs  int64  `json:"delay_ms"`
}

type Checkpoint struct {
	Mode          int             `json:"mode"`
	Workers       int             `json:"workers"`
	Port          int             `json:"port"`
	Ports         []int           `json:"ports,omitempty"`
	Phase         CheckpointPhase `json:"phase"`
	Completed     bool            `json:"completed"`
	ProgressIndex int             `json:"progress_index"`
	TotalIPs      int             `json:"total_ips"`
	Seed          int64           `json:"seed"`
	PingResults   []cpPingResult  `json:"ping_results"`
	SavedAt       string          `json:"saved_at"`
	Game          bool            `json:"game,omitempty"`
}

type pendingCheckpoint struct {
	snapshot Checkpoint
	seq      uint64
}

var (
	checkpointWriteMu      sync.Mutex
	checkpointCommittedSeq uint64
	checkpointNextSeq      uint64
	asyncSaveMu            sync.Mutex
	asyncSaveIdle          = sync.NewCond(&asyncSaveMu)
	asyncSaveRunning       bool
	asyncSavePending       *pendingCheckpoint
	checkpointBeforeCommit func(seq uint64)
	writeCheckpointTemp    = writeSyncedFile
)

func NewCheckpoint(mode, workers int, ports []int, totalIPs int, seed int64) *Checkpoint {
	cp := &Checkpoint{
		Mode:     mode,
		Workers:  workers,
		Phase:    PhasePing,
		TotalIPs: totalIPs,
		Seed:     seed,
	}
	cp.Ports = append([]int(nil), ports...)
	if len(ports) == 1 {
		cp.Port = ports[0]
	}
	return cp
}

func (c *Checkpoint) GetPorts() []int {
	if len(c.Ports) > 0 {
		return normalizePorts(c.Ports)
	}
	if c.Port > 0 {
		return normalizePorts([]int{c.Port})
	}
	return nil
}

func (c *Checkpoint) UniqueIPCount() int {
	seen := make(map[string]bool, len(c.PingResults))
	for _, r := range c.PingResults {
		seen[r.IP] = true
	}
	return len(seen)
}

func (c *Checkpoint) SetPingResults(results []PingResult) {
	c.PingResults = make([]cpPingResult, len(results))
	for i, r := range results {
		c.PingResults[i] = cpPingResult{
			IP:       r.IP.String(),
			Port:     r.Port,
			Sended:   r.Sended,
			Received: r.Received,
			DelayMs:  r.Delay.Milliseconds(),
		}
	}
}

func (c *Checkpoint) GetPingResults() []PingResult {
	results := make([]PingResult, 0, len(c.PingResults))
	fallbackPort := 0
	if ports := c.GetPorts(); len(ports) == 1 {
		fallbackPort = ports[0]
	}
	for _, r := range c.PingResults {
		ipAddr, err := net.ResolveIPAddr("ip", r.IP)
		if err != nil {
			continue
		}
		resultPort := r.Port
		if resultPort == 0 {
			resultPort = fallbackPort
		}
		results = append(results, PingResult{
			IP:       ipAddr,
			Port:     resultPort,
			Sended:   r.Sended,
			Received: r.Received,
			Delay:    time.Duration(r.DelayMs) * time.Millisecond,
		})
	}
	return results
}

func writeSyncedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func takeCheckpointSnapshot(c *Checkpoint) pendingCheckpoint {
	return pendingCheckpoint{snapshot: *c, seq: atomic.AddUint64(&checkpointNextSeq, 1)}
}

func commitCheckpoint(p pendingCheckpoint) error {
	if hook := checkpointBeforeCommit; hook != nil {
		hook(p.seq)
	}
	checkpointWriteMu.Lock()
	defer checkpointWriteMu.Unlock()
	if p.seq < checkpointCommittedSeq {
		return nil
	}
	p.snapshot.SavedAt = time.Now().Format("2006-01-02 15:04:05")
	data, err := json.MarshalIndent(&p.snapshot, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := checkpointFile + ".tmp"
	if err := writeCheckpointTemp(tmpPath, data); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, checkpointFile); err != nil {
		os.Remove(tmpPath)
		return err
	}
	checkpointCommittedSeq = p.seq
	return nil
}

func (c *Checkpoint) save() error {
	return commitCheckpoint(takeCheckpointSnapshot(c))
}

func (c *Checkpoint) Save() {
	c.save()
}

func (c *Checkpoint) SaveAsync() {
	p := takeCheckpointSnapshot(c)
	asyncSaveMu.Lock()
	asyncSavePending = &p
	if asyncSaveRunning {
		asyncSaveMu.Unlock()
		return
	}
	asyncSaveRunning = true
	asyncSaveMu.Unlock()
	go drainAsyncSaves()
}

func drainAsyncSaves() {
	for {
		asyncSaveMu.Lock()
		p := asyncSavePending
		asyncSavePending = nil
		if p == nil {
			asyncSaveRunning = false
			asyncSaveIdle.Broadcast()
			asyncSaveMu.Unlock()
			return
		}
		asyncSaveMu.Unlock()
		commitCheckpoint(*p)
	}
}

func waitForPendingCheckpointSaves() {
	asyncSaveMu.Lock()
	for asyncSaveRunning {
		asyncSaveIdle.Wait()
	}
	asyncSaveMu.Unlock()
}

func (c *Checkpoint) MarkPingDone(allPingResults []PingResult) {
	c.Phase = PhaseSpeed
	c.ProgressIndex = c.TotalIPs
	c.SetPingResults(allPingResults)
	c.save()
}

func (c *Checkpoint) MarkCompleted() error {
	completed, phase := c.Completed, c.Phase
	c.Completed = true
	c.Phase = PhaseDone
	err := c.save()
	if err != nil {
		c.Completed, c.Phase = completed, phase
	}
	return err
}

func (c *Checkpoint) RecordSpeedOutcome(reason StopReason) {
	if c == nil || !reason.CompletesScan() {
		return
	}
	c.MarkCompleted()
}

func LoadCheckpoint() *Checkpoint {
	data, err := os.ReadFile(checkpointFile)
	if err != nil {
		return nil
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil
	}
	if cp.Completed || cp.TotalIPs == 0 || cp.Seed == 0 {
		return nil
	}
	return &cp
}

func DeleteCheckpoint() {
	waitForPendingCheckpointSaves()
	checkpointWriteMu.Lock()
	defer checkpointWriteMu.Unlock()
	os.Remove(checkpointFile)
	os.Remove(checkpointFile + ".tmp")
}