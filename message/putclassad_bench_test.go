package message

import (
	"context"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
)

// discardStream accepts every frame and keeps nothing: the benchmarks measure
// serialization, not I/O.
type discardStream struct{}

func (discardStream) ReadFrame(context.Context) ([]byte, bool, error) { return nil, true, nil }
func (discardStream) WriteFrame(context.Context, []byte, bool) error  { return nil }
func (discardStream) IsEncrypted() bool                               { return false }

// benchJobAd is a job ad of the size a schedd query returns: 70 attributes of
// mixed types, as in the reply the fake schedd tore (golang-htcondor).
func benchJobAd(b *testing.B) *classad.ClassAd {
	b.Helper()
	src := `[MyType = "Job"; TargetType = "Machine"; ClusterId = 12757633; ProcId = 0; JobStatus = 2;
		Owner = "alice"; User = "alice@ap2001.chtc.wisc.edu"; Cmd = "/home/alice/run.sh";
		Arguments = "--input data.csv --threads 4"; Iwd = "/home/alice/work"; JobUniverse = 5;
		RequestCpus = 4; RequestMemory = 8192; RequestDisk = 1048576; QDate = 1764979200;
		EnteredCurrentStatus = 1764979300; Requirements = (TARGET.Arch == "X86_64") && (TARGET.OpSys == "LINUX") && (TARGET.Disk >= RequestDisk) && (TARGET.Memory >= RequestMemory);
		Environment = "OMP_NUM_THREADS=4 PATH=/usr/bin:/bin"; TransferInput = "data.csv,lib.tar.gz";
		Rank = 0.0; WantRemoteIO = true; ShouldTransferFiles = "YES"; WhenToTransferOutput = "ON_EXIT";
		Out = "job.out"; Err = "job.err"; UserLog = "/home/alice/work/job.log"; NumJobStarts = 1;
		JobPrio = 0; NiceUser = false; LeaveJobInQueue = false; MaxHosts = 1; MinHosts = 1;
		AccountingGroup = "group_physics.alice"; JobLeaseDuration = 2400; CommittedTime = 0;
		RemoteUserCpu = 1234.5; RemoteSysCpu = 56.25; ImageSize = 2097152; ResidentSetSize = 1572864;
		DiskUsage = 524288; LastMatchTime = 1764979290; JobRunCount = 1; RemoteHost = "slot1_3@e2501.chtc.wisc.edu";
		StartdPrincipal = "execute-side@matchsession/10.0.0.5"; GlobalJobId = "ap2001#12757633.0#1764979200";
		OnExitHold = false; OnExitRemove = true; PeriodicHold = false; PeriodicRelease = false; PeriodicRemove = false;
		ExitBySignal = false; CompletionDate = 0; JobCurrentStartDate = 1764979300; NumCkpts = 0;
		CumulativeSlotTime = 3600.0; CumulativeSuspensionTime = 0; DiskUsage_RAW = 524000;
		MemoryUsage = ((ResidentSetSize + 1023) / 1024); BytesSent = 0.0; BytesRecvd = 1048576.0;
		TransferIn = false; StreamOut = false; StreamErr = false; CoreSize = 0; KillSig = "SIGTERM";
		BufferSize = 524288; BufferBlockSize = 32768; ExecutableSize = 25; ExecutableSize_RAW = 25;
		JobNotification = 0; MyProxy = undefined; LastJobStatus = 1; NumShadowStarts = 1;
		ProjectName = "physics-sim"; WantCheckpoint = false; HoldReasonCode = 16]`
	ad, err := classad.Parse(src)
	if err != nil {
		b.Fatal(err)
	}
	if n := len(ad.GetAttributes()); n < 70 {
		b.Fatalf("bench ad has %d attributes, want at least 70", n)
	}
	return ad
}

func BenchmarkPutClassAd(b *testing.B) {
	ctx := context.Background()
	ad := benchJobAd(b)
	cases := []struct {
		name string
		cfg  *PutClassAdConfig
	}{
		{"default", nil},
		{"include-private", &PutClassAdConfig{Options: PutClassAdIncludePrivate}},
		{"whitelist-10", &PutClassAdConfig{Whitelist: []string{"ClusterId", "ProcId", "JobStatus", "Owner",
			"RequestCpus", "RequestMemory", "QDate", "RemoteHost", "GlobalJobId", "HoldReasonCode"}}},
		{"server-time", &PutClassAdConfig{Options: PutClassAdServerTime}},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				m := NewMessageForStream(discardStream{})
				if err := m.PutClassAdWithOptions(ctx, ad, c.cfg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
