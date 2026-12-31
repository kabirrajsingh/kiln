package virtaxclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	clusterpb "github.com/kabirrajsingh/kiln/gen/virtax/cluster"
	clusterctlpb "github.com/kabirrajsingh/kiln/gen/virtax/control/cluster"
	diskpb "github.com/kabirrajsingh/kiln/gen/virtax/control/disk"
	guestservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/guest_service"
	hostservicepb "github.com/kabirrajsingh/kiln/gen/virtax/control/host_service"
	insidepb "github.com/kabirrajsingh/kiln/gen/virtax/control/inside"
	machinepb "github.com/kabirrajsingh/kiln/gen/virtax/control/machine"
	networkpb "github.com/kabirrajsingh/kiln/gen/virtax/control/network"
	pointpb "github.com/kabirrajsingh/kiln/gen/virtax/control/point"
	secretpb "github.com/kabirrajsingh/kiln/gen/virtax/control/secret"
	machinemodelpb "github.com/kabirrajsingh/kiln/gen/virtax/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const testAPIKey = "vtx_test_secret_key"

type fakeVirtaxServer struct {
	addr   string
	server *grpc.Server
	lis    net.Listener

	mu                 sync.Mutex
	apiKey             string
	leaderName         string
	leaderAt           string
	seq                int
	disks              map[string]*machinemodelpb.Disk
	diskGetCount       map[string]int
	diskReadyUnimpl    bool
	diskReadyAfterPoll int
	diskFailMsg        map[string]string
	machines           map[string]*clusterpb.Placed
	machineGetCount    map[string]int
	machineCreateReqs  []*machinepb.CreateRequest
	eventsUnimpl       bool
	eventsEOF          bool
	eventsStarted      chan struct{}
	eventsReqs         []*clusterctlpb.EventsRequest
	eventSubs          map[chan *clusterctlpb.Event]string
	points             map[string]*machinemodelpb.Point
	pointGetCount      map[string]int
	pointReadyUnimpl   bool
	pointReadyAfter    int
	pointFailMsg       map[string]string
	networks           map[string]*machinemodelpb.Network
	secrets            map[string]*machinemodelpb.SecretStore
	hostServices       []*clusterpb.HostService
	guestServices      []*clusterpb.GuestService
	lastCallStart      *insidepb.CallStart
	lastCallChunks     int
	lastCallPayloadLen int
	execHandler        func(start *insidepb.ExecStart, stdin []byte, stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written]) error
	failNextVersion    atomic.Int32
}

func (f *fakeVirtaxServer) nextID(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s-%d", prefix, f.seq)
}

func (f *fakeVirtaxServer) checkAuth(ctx context.Context) error {
	if f.apiKey == "" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	want := "Bearer " + f.apiKey
	for _, v := range vals {
		if v == want {
			return nil
		}
	}
	return status.Error(codes.Unauthenticated, "invalid bearer token")
}

func (f *fakeVirtaxServer) unaryAuth(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := f.checkAuth(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (f *fakeVirtaxServer) streamAuth(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := f.checkAuth(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

// --- Cluster ---

func (f *fakeVirtaxServer) Leadership(_ *clusterctlpb.LeadershipRequest, stream grpc.ServerStreamingServer[clusterctlpb.LeadershipAnswer]) error {
	f.mu.Lock()
	name, at := f.leaderName, f.leaderAt
	f.mu.Unlock()
	if err := stream.Send(&clusterctlpb.LeadershipAnswer{
		Leader: &clusterpb.Control{Name: name, At: at},
	}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (f *fakeVirtaxServer) Version(context.Context, *clusterctlpb.VersionRequest) (*clusterctlpb.VersionAnswer, error) {
	if f.failNextVersion.Load() > 0 {
		f.failNextVersion.Add(-1)
		return nil, status.Error(codes.Unavailable, "leader election in progress")
	}
	return &clusterctlpb.VersionAnswer{Build: "v0.1.20-fake", Rules: 9}, nil
}

func (f *fakeVirtaxServer) Nodes(context.Context, *clusterctlpb.NodesRequest) (*clusterctlpb.NodesAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	leader := f.leaderName
	return &clusterctlpb.NodesAnswer{
		Controls: []*clusterpb.Control{{Name: leader, At: f.leaderAt}},
		Members: []*clusterpb.Member{{
			Node: &clusterpb.Learner{
				Kind: &clusterpb.Learner_Worker{Worker: &clusterpb.Worker{Name: "w1", At: "10.0.0.2:7400"}},
			},
			Health: clusterpb.Health_HEALTH_ALIVE,
		}},
		Leader: &leader,
	}, nil
}

func (f *fakeVirtaxServer) Pool(context.Context, *clusterctlpb.PoolRequest) (*clusterctlpb.PoolAnswer, error) {
	return &clusterctlpb.PoolAnswer{
		Volumes: []*clusterctlpb.PoolVolumeSeen{{Volume: "vol-1", Size: 10 << 30, Used: 2 << 30}},
		Reserve: 512 << 20,
	}, nil
}

func (f *fakeVirtaxServer) Events(req *clusterctlpb.EventsRequest, stream grpc.ServerStreamingServer[clusterctlpb.Event]) error {
	f.mu.Lock()
	f.eventsReqs = append(f.eventsReqs, proto.Clone(req).(*clusterctlpb.EventsRequest))
	unimpl := f.eventsUnimpl
	eof := f.eventsEOF
	started := f.eventsStarted
	f.eventsStarted = nil
	if unimpl {
		f.mu.Unlock()
		if started != nil {
			close(started)
		}
		return status.Error(codes.Unimplemented, "Events RPC disabled")
	}
	if eof {
		f.mu.Unlock()
		if started != nil {
			close(started)
		}
		return nil
	}
	ch := make(chan *clusterctlpb.Event, 8)
	f.eventSubs[ch] = req.GetMachine()
	f.mu.Unlock()

	if started != nil {
		close(started)
	}
	defer func() {
		f.mu.Lock()
		delete(f.eventSubs, ch)
		f.mu.Unlock()
	}()

	for {
		select {
		case <-stream.Context().Done():
			return nil
		case ev := <-ch:
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
	}
}

func (f *fakeVirtaxServer) emitEvent(machineID string, ev *clusterctlpb.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ch, filter := range f.eventSubs {
		if filter != "" && filter != machineID {
			continue
		}
		select {
		case ch <- ev:
		default:
		}
	}
}

// --- Disk ---

func (f *fakeVirtaxServer) Create(_ context.Context, req *diskpb.CreateRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID("disk")
	d := &machinemodelpb.Disk{
		Id:     id,
		Size:   req.GetSize(),
		Ready:  true,
		Name:   req.GetDescribed().GetName(),
		Labels: req.GetDescribed().GetLabels().GetLabels(),
		Made:   timestamppb.Now(),
	}
	f.disks[id] = d
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

func (f *fakeVirtaxServer) FromImage(_ context.Context, req *diskpb.FromImageRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID("disk")
	d := &machinemodelpb.Disk{
		Id:     id,
		Size:   1 << 30,
		Ready:  f.diskReadyAfterPoll == 0 && !f.diskReadyUnimpl,
		Name:   req.GetDescribed().GetName(),
		Labels: req.GetDescribed().GetLabels().GetLabels(),
		Says:   &machinemodelpb.ImageSays{Image: req.GetImage()},
		Made:   timestamppb.Now(),
	}
	if req.Architecture != nil {
		arch := req.GetArchitecture()
		d.Architecture = &arch
	}
	f.disks[id] = d
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

func (f *fakeVirtaxServer) Copy(_ context.Context, req *diskpb.CopyRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.disks[req.GetDisk()]
	if !ok {
		return nil, status.Error(codes.NotFound, "disk not found")
	}
	id := f.nextID("disk")
	d := proto.Clone(src).(*machinemodelpb.Disk)
	d.Id = id
	d.Name = req.GetDescribed().GetName()
	d.Labels = req.GetDescribed().GetLabels().GetLabels()
	d.Ready = true
	f.disks[id] = d
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

func (f *fakeVirtaxServer) Get(_ context.Context, req *diskpb.GetRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.disks[req.GetDisk()]
	if !ok {
		return nil, status.Error(codes.NotFound, "disk not found")
	}
	f.diskGetCount[req.GetDisk()]++
	if msg := f.diskFailMsg[req.GetDisk()]; msg != "" {
		d.Failed = &msg
		d.Ready = false
	} else if f.diskReadyAfterPoll > 0 && f.diskGetCount[req.GetDisk()] >= f.diskReadyAfterPoll {
		d.Ready = true
	}
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

func (f *fakeVirtaxServer) List(_ context.Context, _ *diskpb.ListRequest) (*diskpb.ListAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*machinemodelpb.Disk, 0, len(f.disks))
	for _, d := range f.disks {
		out = append(out, proto.Clone(d).(*machinemodelpb.Disk))
	}
	return &diskpb.ListAnswer{Disks: out}, nil
}

func (f *fakeVirtaxServer) Ready(_ context.Context, req *diskpb.ReadyRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	unimpl := f.diskReadyUnimpl
	d, ok := f.disks[req.GetDisk()]
	failMsg := f.diskFailMsg[req.GetDisk()]
	f.mu.Unlock()
	if unimpl {
		return nil, status.Error(codes.Unimplemented, "Ready RPC disabled")
	}
	if !ok {
		return nil, status.Error(codes.NotFound, "disk not found")
	}
	if failMsg != "" {
		d = proto.Clone(d).(*machinemodelpb.Disk)
		d.Failed = &failMsg
		d.Ready = false
		return d, nil
	}
	f.mu.Lock()
	d.Ready = true
	cp := proto.Clone(d).(*machinemodelpb.Disk)
	f.mu.Unlock()
	return cp, nil
}

func (f *fakeVirtaxServer) Remove(_ context.Context, req *diskpb.RemoveRequest) (*diskpb.RemoveAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.disks, req.GetDisk())
	return &diskpb.RemoveAnswer{Removed: req.GetDisk()}, nil
}

func (f *fakeVirtaxServer) Pin(_ context.Context, req *diskpb.PinRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.disks[req.GetDisk()]
	if !ok {
		return nil, status.Error(codes.NotFound, "disk not found")
	}
	d.Pinned = &machinemodelpb.Pinned{To: req.GetOn(), Workers: uint32(len(req.GetOn()))}
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

func (f *fakeVirtaxServer) Unpin(_ context.Context, req *diskpb.UnpinRequest) (*machinemodelpb.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.disks[req.GetDisk()]
	if !ok {
		return nil, status.Error(codes.NotFound, "disk not found")
	}
	d.Pinned = nil
	return proto.Clone(d).(*machinemodelpb.Disk), nil
}

// --- Machine (disambiguated via wrapper structs below) ---

type fakeClusterSvc struct {
	clusterctlpb.UnimplementedClusterServer
	f *fakeVirtaxServer
}

type fakeInsideSvc struct {
	insidepb.UnimplementedInsideServer
	f *fakeVirtaxServer
}

func (s *fakeClusterSvc) Leadership(req *clusterctlpb.LeadershipRequest, stream grpc.ServerStreamingServer[clusterctlpb.LeadershipAnswer]) error {
	return s.f.Leadership(req, stream)
}
func (s *fakeClusterSvc) Version(ctx context.Context, req *clusterctlpb.VersionRequest) (*clusterctlpb.VersionAnswer, error) {
	return s.f.Version(ctx, req)
}
func (s *fakeClusterSvc) Nodes(ctx context.Context, req *clusterctlpb.NodesRequest) (*clusterctlpb.NodesAnswer, error) {
	return s.f.Nodes(ctx, req)
}
func (s *fakeClusterSvc) Pool(ctx context.Context, req *clusterctlpb.PoolRequest) (*clusterctlpb.PoolAnswer, error) {
	return s.f.Pool(ctx, req)
}
func (s *fakeClusterSvc) Events(req *clusterctlpb.EventsRequest, stream grpc.ServerStreamingServer[clusterctlpb.Event]) error {
	return s.f.Events(req, stream)
}

func (s *fakeInsideSvc) Exec(stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written]) error {
	return s.f.Exec(stream)
}
func (s *fakeInsideSvc) Call(stream grpc.BidiStreamingServer[insidepb.CallRequest, insidepb.Chunk]) error {
	return s.f.Call(stream)
}

type fakeMachineSvc struct {
	machinepb.UnimplementedMachineServer
	f *fakeVirtaxServer
}

type fakeDiskSvc struct {
	diskpb.UnimplementedDiskServer
	f *fakeVirtaxServer
}

type fakePointSvc struct {
	pointpb.UnimplementedPointServer
	f *fakeVirtaxServer
}

type fakeNetworkSvc struct {
	networkpb.UnimplementedNetworkServer
	f *fakeVirtaxServer
}

type fakeSecretSvc struct {
	secretpb.UnimplementedSecretServer
	f *fakeVirtaxServer
}

type fakeHostServiceSvc struct {
	hostservicepb.UnimplementedHostServiceServer
	f *fakeVirtaxServer
}

type fakeGuestServiceSvc struct {
	guestservicepb.UnimplementedGuestServiceServer
	f *fakeVirtaxServer
}

// Override registration with clean per-service structs so method names like
// Create/Get/List/Remove/Pin/Unpin/Ready never collide across services.
func newCleanFakeServer(t *testing.T, apiKey string) *fakeVirtaxServer {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeVirtaxServer{
		addr:          lis.Addr().String(),
		lis:           lis,
		apiKey:        apiKey,
		leaderName:    "ctrl-1",
		disks:         make(map[string]*machinemodelpb.Disk),
		diskGetCount:  make(map[string]int),
		diskFailMsg:   make(map[string]string),
		machines:        make(map[string]*clusterpb.Placed),
		machineGetCount: make(map[string]int),
		eventSubs:       make(map[chan *clusterctlpb.Event]string),
		points:        make(map[string]*machinemodelpb.Point),
		pointGetCount: make(map[string]int),
		pointFailMsg:  make(map[string]string),
		networks:      make(map[string]*machinemodelpb.Network),
		secrets:       make(map[string]*machinemodelpb.SecretStore),
		hostServices: []*clusterpb.HostService{
			{Name: "kiln-egress", At: "10.0.0.1:9000", Image: "ghcr.io/kiln/egress:latest"},
		},
		guestServices: []*clusterpb.GuestService{
			{Name: "kiln-guest", Image: "ghcr.io/kiln/guest:latest", Hooks: []clusterpb.Hook{clusterpb.Hook_HOOK_BEFORE_CAPTURE}},
		},
	}
	f.leaderAt = f.addr

	srv := grpc.NewServer(
		grpc.UnaryInterceptor(f.unaryAuth),
		grpc.StreamInterceptor(f.streamAuth),
		grpc.MaxRecvMsgSize(16<<20),
	)
	clusterctlpb.RegisterClusterServer(srv, &fakeClusterSvc{f: f})
	machinepb.RegisterMachineServer(srv, &fakeMachineSvc{f: f})
	diskpb.RegisterDiskServer(srv, &fakeDiskSvc{f: f})
	pointpb.RegisterPointServer(srv, &fakePointSvc{f: f})
	networkpb.RegisterNetworkServer(srv, &fakeNetworkSvc{f: f})
	insidepb.RegisterInsideServer(srv, &fakeInsideSvc{f: f})
	secretpb.RegisterSecretServer(srv, &fakeSecretSvc{f: f})
	hostservicepb.RegisterHostServiceServer(srv, &fakeHostServiceSvc{f: f})
	guestservicepb.RegisterGuestServiceServer(srv, &fakeGuestServiceSvc{f: f})

	f.server = srv
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return f
}

func (s *fakeDiskSvc) Create(ctx context.Context, req *diskpb.CreateRequest) (*machinemodelpb.Disk, error) {
	return s.f.Create(ctx, req)
}
func (s *fakeDiskSvc) FromImage(ctx context.Context, req *diskpb.FromImageRequest) (*machinemodelpb.Disk, error) {
	return s.f.FromImage(ctx, req)
}
func (s *fakeDiskSvc) Copy(ctx context.Context, req *diskpb.CopyRequest) (*machinemodelpb.Disk, error) {
	return s.f.Copy(ctx, req)
}
func (s *fakeDiskSvc) Get(ctx context.Context, req *diskpb.GetRequest) (*machinemodelpb.Disk, error) {
	return s.f.Get(ctx, req)
}
func (s *fakeDiskSvc) List(ctx context.Context, req *diskpb.ListRequest) (*diskpb.ListAnswer, error) {
	return s.f.List(ctx, req)
}
func (s *fakeDiskSvc) Ready(ctx context.Context, req *diskpb.ReadyRequest) (*machinemodelpb.Disk, error) {
	return s.f.Ready(ctx, req)
}
func (s *fakeDiskSvc) Remove(ctx context.Context, req *diskpb.RemoveRequest) (*diskpb.RemoveAnswer, error) {
	return s.f.Remove(ctx, req)
}
func (s *fakeDiskSvc) Pin(ctx context.Context, req *diskpb.PinRequest) (*machinemodelpb.Disk, error) {
	return s.f.Pin(ctx, req)
}
func (s *fakeDiskSvc) Unpin(ctx context.Context, req *diskpb.UnpinRequest) (*machinemodelpb.Disk, error) {
	return s.f.Unpin(ctx, req)
}

func (s *fakeMachineSvc) Create(_ context.Context, req *machinepb.CreateRequest) (*clusterpb.Placed, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID("vm")
	f.machineCreateReqs = append(f.machineCreateReqs, proto.Clone(req).(*machinepb.CreateRequest))
	m := &clusterpb.Placed{
		Id:     id,
		Name:   req.GetDescribed().GetName(),
		Labels: req.GetDescribed().GetLabels().GetLabels(),
		Tags:   req.GetDescribed().GetTags().GetTags(),
		Phase:  machinemodelpb.Phase_PHASE_STOPPED,
		Wanted: machinemodelpb.Phase_PHASE_STOPPED,
		Made:   timestamppb.Now(),
		Shape:  &machinemodelpb.Shape{Devices: req.GetDevices()},
	}
	if req.On != nil {
		on := req.GetOn()
		m.On = &on
	}
	if oci := req.GetStart().GetOci(); oci != nil {
		m.Shape.Cpus = oci.GetSize().GetCpus()
		m.Shape.Memory = oci.GetSize().GetMemory()
		m.Inside = oci.GetInside()
	}
	if pt := req.GetStart().GetPoint(); pt != nil {
		from := pt.GetPoint()
		m.From = &from
	}
	f.machines[id] = m
	return proto.Clone(m).(*clusterpb.Placed), nil
}

func (s *fakeMachineSvc) Get(_ context.Context, req *machinepb.GetRequest) (*clusterpb.Placed, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.machines[req.GetMachine()]
	if !ok {
		return nil, status.Error(codes.NotFound, "machine not found")
	}
	f.machineGetCount[req.GetMachine()]++
	return proto.Clone(m).(*clusterpb.Placed), nil
}

func (s *fakeMachineSvc) List(_ context.Context, _ *machinepb.ListRequest) (*machinepb.ListAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*clusterpb.Placed, 0, len(f.machines))
	for _, m := range f.machines {
		out = append(out, proto.Clone(m).(*clusterpb.Placed))
	}
	return &machinepb.ListAnswer{Machines: out}, nil
}

func (s *fakeMachineSvc) Update(_ context.Context, req *machinepb.UpdateRequest) (*clusterpb.Placed, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.machines[req.GetMachine()]
	if !ok {
		return nil, status.Error(codes.NotFound, "machine not found")
	}
	if req.GetDescribed().Name != nil {
		m.Name = req.GetDescribed().GetName()
	}
	if req.GetDescribed().Labels != nil {
		m.Labels = req.GetDescribed().GetLabels().GetLabels()
	}
	if req.GetDescribed().Tags != nil {
		m.Tags = req.GetDescribed().GetTags().GetTags()
	}
	return proto.Clone(m).(*clusterpb.Placed), nil
}

func (s *fakeMachineSvc) Remove(_ context.Context, req *machinepb.RemoveRequest) (*machinepb.RemoveAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.machines, req.GetMachine())
	return &machinepb.RemoveAnswer{Removed: req.GetMachine(), Left: []string{"disk-1"}}, nil
}

func (s *fakeMachineSvc) setPhase(id string, phase machinemodelpb.Phase, gently *uint64) (*clusterpb.Wanted, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.machines[id]
	if !ok {
		return nil, status.Error(codes.NotFound, "machine not found")
	}
	m.Wanted = phase
	m.Phase = phase
	m.Gently = gently
	return &clusterpb.Wanted{Machine: id, Wanted: phase, Gently: gently}, nil
}

func (s *fakeMachineSvc) Start(_ context.Context, req *machinepb.StartRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_RUNNING, nil)
}
func (s *fakeMachineSvc) Stop(_ context.Context, req *machinepb.StopRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_STOPPED, req.Grace)
}
func (s *fakeMachineSvc) Pause(_ context.Context, req *machinepb.PauseRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_PAUSED, nil)
}
func (s *fakeMachineSvc) Resume(_ context.Context, req *machinepb.ResumeRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_RUNNING, nil)
}
func (s *fakeMachineSvc) Hibernate(_ context.Context, req *machinepb.HibernateRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_HIBERNATED, nil)
}
func (s *fakeMachineSvc) Wake(_ context.Context, req *machinepb.WakeRequest) (*clusterpb.Wanted, error) {
	return s.setPhase(req.GetMachine(), machinemodelpb.Phase_PHASE_RUNNING, nil)
}

func (s *fakeMachineSvc) Capture(_ context.Context, req *machinepb.CaptureRequest) (*machinemodelpb.Point, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.machines[req.GetMachine()]; !ok {
		return nil, status.Error(codes.NotFound, "machine not found")
	}
	id := f.nextID("pt")
	p := &machinemodelpb.Point{
		Id:     id,
		Of:     req.GetMachine(),
		Ready:  f.pointReadyAfter == 0 && !f.pointReadyUnimpl,
		Name:   req.GetDescribed().GetName(),
		Labels: req.GetDescribed().GetLabels().GetLabels(),
		Tags:   req.GetDescribed().GetTags().GetTags(),
		Made:   timestamppb.Now(),
	}
	f.points[id] = p
	return proto.Clone(p).(*machinemodelpb.Point), nil
}

func (s *fakeMachineSvc) Egress(_ context.Context, req *machinepb.EgressRequest) (*clusterpb.Placed, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.machines[req.GetMachine()]
	if !ok {
		return nil, status.Error(codes.NotFound, "machine not found")
	}
	for _, dev := range m.GetShape().GetDevices() {
		if nd := dev.GetNet(); nd != nil && nd.GetName() == req.GetNet() {
			nd.Egress = proto.Clone(req.GetEgress()).(*machinemodelpb.Egress)
		}
	}
	return proto.Clone(m).(*clusterpb.Placed), nil
}

func (s *fakePointSvc) Get(_ context.Context, req *pointpb.GetRequest) (*machinemodelpb.Point, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.points[req.GetPoint()]
	if !ok {
		return nil, status.Error(codes.NotFound, "point not found")
	}
	f.pointGetCount[req.GetPoint()]++
	if msg := f.pointFailMsg[req.GetPoint()]; msg != "" {
		p.Failed = &msg
		p.Ready = false
	} else if f.pointReadyAfter > 0 && f.pointGetCount[req.GetPoint()] >= f.pointReadyAfter {
		p.Ready = true
	}
	return proto.Clone(p).(*machinemodelpb.Point), nil
}

func (s *fakePointSvc) List(_ context.Context, req *pointpb.ListRequest) (*pointpb.ListAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*machinemodelpb.Point
	for _, p := range f.points {
		if req.Of != nil && p.GetOf() != req.GetOf() {
			continue
		}
		out = append(out, proto.Clone(p).(*machinemodelpb.Point))
	}
	return &pointpb.ListAnswer{Points: out}, nil
}

func (s *fakePointSvc) Ready(_ context.Context, req *pointpb.ReadyRequest) (*machinemodelpb.Point, error) {
	f := s.f
	f.mu.Lock()
	unimpl := f.pointReadyUnimpl
	p, ok := f.points[req.GetPoint()]
	failMsg := f.pointFailMsg[req.GetPoint()]
	f.mu.Unlock()
	if unimpl {
		return nil, status.Error(codes.Unimplemented, "Ready RPC disabled")
	}
	if !ok {
		return nil, status.Error(codes.NotFound, "point not found")
	}
	if failMsg != "" {
		p = proto.Clone(p).(*machinemodelpb.Point)
		p.Failed = &failMsg
		p.Ready = false
		return p, nil
	}
	f.mu.Lock()
	p.Ready = true
	cp := proto.Clone(p).(*machinemodelpb.Point)
	f.mu.Unlock()
	return cp, nil
}

func (s *fakePointSvc) Remove(_ context.Context, req *pointpb.RemoveRequest) (*pointpb.RemoveAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.points, req.GetPoint())
	return &pointpb.RemoveAnswer{Removed: req.GetPoint()}, nil
}

func (s *fakePointSvc) Pin(_ context.Context, req *pointpb.PinRequest) (*machinemodelpb.Point, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.points[req.GetPoint()]
	if !ok {
		return nil, status.Error(codes.NotFound, "point not found")
	}
	p.Pinned = &machinemodelpb.Pinned{To: req.GetOn(), Workers: uint32(len(req.GetOn()))}
	return proto.Clone(p).(*machinemodelpb.Point), nil
}

func (s *fakePointSvc) Unpin(_ context.Context, req *pointpb.UnpinRequest) (*machinemodelpb.Point, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.points[req.GetPoint()]
	if !ok {
		return nil, status.Error(codes.NotFound, "point not found")
	}
	p.Pinned = nil
	return proto.Clone(p).(*machinemodelpb.Point), nil
}

func (s *fakeNetworkSvc) Create(_ context.Context, req *networkpb.CreateRequest) (*machinemodelpb.Network, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID("net")
	n := &machinemodelpb.Network{
		Id:     id,
		Name:   req.GetDescribed().GetName(),
		Labels: req.GetDescribed().GetLabels().GetLabels(),
		Made:   timestamppb.Now(),
	}
	f.networks[id] = n
	return proto.Clone(n).(*machinemodelpb.Network), nil
}

func (s *fakeNetworkSvc) Get(_ context.Context, req *networkpb.GetRequest) (*machinemodelpb.Network, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[req.GetNetwork()]
	if !ok {
		return nil, status.Error(codes.NotFound, "network not found")
	}
	return proto.Clone(n).(*machinemodelpb.Network), nil
}

func (s *fakeNetworkSvc) List(_ context.Context, _ *networkpb.ListRequest) (*networkpb.ListAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*machinemodelpb.Network, 0, len(f.networks))
	for _, n := range f.networks {
		out = append(out, proto.Clone(n).(*machinemodelpb.Network))
	}
	return &networkpb.ListAnswer{Networks: out}, nil
}

func (s *fakeNetworkSvc) Remove(_ context.Context, req *networkpb.RemoveRequest) (*networkpb.RemoveAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.networks, req.GetNetwork())
	return &networkpb.RemoveAnswer{Removed: req.GetNetwork()}, nil
}

func (s *fakeSecretSvc) CreateStore(_ context.Context, req *secretpb.CreateStoreRequest) (*machinemodelpb.SecretStore, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID("store")
	names := make([]string, 0, len(req.GetSecrets()))
	for k := range req.GetSecrets() {
		names = append(names, k)
	}
	st := &machinemodelpb.SecretStore{
		Id:      id,
		Secrets: names,
		Name:    req.GetDescribed().GetName(),
		Labels:  req.GetDescribed().GetLabels().GetLabels(),
		Made:    timestamppb.Now(),
	}
	f.secrets[id] = st
	return proto.Clone(st).(*machinemodelpb.SecretStore), nil
}

func (s *fakeSecretSvc) Set(_ context.Context, req *secretpb.SetRequest) (*machinemodelpb.SecretStore, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.secrets[req.GetSecret().GetStore()]
	if !ok {
		return nil, status.Error(codes.NotFound, "store not found")
	}
	st.Secrets = append(st.Secrets, req.GetSecret().GetName())
	return proto.Clone(st).(*machinemodelpb.SecretStore), nil
}

func (s *fakeSecretSvc) ListStores(_ context.Context, _ *secretpb.ListStoresRequest) (*secretpb.ListStoresAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*machinemodelpb.SecretStore, 0, len(f.secrets))
	for _, st := range f.secrets {
		out = append(out, proto.Clone(st).(*machinemodelpb.SecretStore))
	}
	return &secretpb.ListStoresAnswer{Stores: out}, nil
}

func (s *fakeSecretSvc) RemoveStore(_ context.Context, req *secretpb.RemoveStoreRequest) (*secretpb.RemoveStoreAnswer, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.secrets, req.GetStore())
	return &secretpb.RemoveStoreAnswer{Removed: req.GetStore()}, nil
}

func (s *fakeHostServiceSvc) List(_ context.Context, _ *hostservicepb.ListRequest) (*hostservicepb.ListAnswer, error) {
	return &hostservicepb.ListAnswer{HostServices: s.f.hostServices}, nil
}

func (s *fakeHostServiceSvc) Get(_ context.Context, req *hostservicepb.GetRequest) (*clusterpb.HostService, error) {
	for _, svc := range s.f.hostServices {
		if svc.GetName() == req.GetService() {
			return svc, nil
		}
	}
	return nil, status.Error(codes.NotFound, "host service not found")
}

func (s *fakeGuestServiceSvc) List(_ context.Context, _ *guestservicepb.ListRequest) (*guestservicepb.ListAnswer, error) {
	return &guestservicepb.ListAnswer{GuestServices: s.f.guestServices}, nil
}

func (s *fakeGuestServiceSvc) Get(_ context.Context, req *guestservicepb.GetRequest) (*clusterpb.GuestService, error) {
	for _, svc := range s.f.guestServices {
		if svc.GetName() == req.GetService() {
			return svc, nil
		}
	}
	return nil, status.Error(codes.NotFound, "guest service not found")
}

// --- Inside ---

func (f *fakeVirtaxServer) Exec(stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written]) error {
	var (
		start *insidepb.ExecStart
		stdin bytes.Buffer
	)
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch r := req.GetRequest().(type) {
		case *insidepb.ExecRequest_Start:
			start = r.Start
		case *insidepb.ExecRequest_Typed:
			switch t := r.Typed.GetTyped().(type) {
			case *insidepb.Typed_Bytes:
				stdin.Write(t.Bytes)
			case *insidepb.Typed_End:
				goto run
			}
		}
	}
run:
	if start == nil {
		return status.Error(codes.InvalidArgument, "missing ExecStart")
	}
	f.mu.Lock()
	h := f.execHandler
	f.mu.Unlock()
	if h != nil {
		return h(start, stdin.Bytes(), stream)
	}
	_ = stream.Send(&insidepb.Written{Written: &insidepb.Written_Output{Output: []byte("ok:" + strings.Join(start.GetExec().GetCommand(), " "))}})
	if stdin.Len() > 0 {
		_ = stream.Send(&insidepb.Written{Written: &insidepb.Written_Output{Output: append([]byte("|stdin:"), stdin.Bytes()...)}})
	}
	_ = stream.Send(&insidepb.Written{Written: &insidepb.Written_Errors{Errors: []byte("warn:stderr")}})
	return stream.Send(&insidepb.Written{
		Written: &insidepb.Written_Exited{
			Exited: &insidepb.Exited{Exited: &insidepb.Exited_Code{Code: 0}},
		},
	})
}

func (f *fakeVirtaxServer) Call(stream grpc.BidiStreamingServer[insidepb.CallRequest, insidepb.Chunk]) error {
	var (
		start   *insidepb.CallStart
		payload bytes.Buffer
		chunks  int
	)
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch r := req.GetRequest().(type) {
		case *insidepb.CallRequest_Start:
			start = r.Start
		case *insidepb.CallRequest_Chunk:
			chunks++
			payload.Write(r.Chunk.GetBytes())
		}
	}
	if start == nil {
		return status.Error(codes.InvalidArgument, "missing CallStart")
	}
	f.mu.Lock()
	f.lastCallStart = proto.Clone(start).(*insidepb.CallStart)
	f.lastCallChunks = chunks
	f.lastCallPayloadLen = payload.Len()
	f.mu.Unlock()

	var rawReply []byte
	var err error
	switch start.GetMethod() {
	case "Status":
		reply := &guestv1.StatusReply{
			MachineId:      start.GetMachine(),
			Hostname:       "kiln-vm-01",
			ShardNonceHex:  "deadbeef",
			ForkGeneration: 3,
			EntropyStirred: true,
			WorkspaceDir:   "/work",
			ConfigJson:     `{"mode":"shard"}`,
		}
		rawReply, err = proto.Marshal(reply)
	case "EchoRunStep":
		var in guestv1.RunStepRequest
		if err = proto.Unmarshal(payload.Bytes(), &in); err != nil {
			return status.Errorf(codes.InvalidArgument, "unmarshal RunStepRequest: %v", err)
		}
		reply := &guestv1.StatusReply{
			MachineId:     start.GetMachine(),
			Hostname:      in.GetStepId(),
			ShardNonceHex: fmt.Sprintf("%d", len(in.GetCwd())),
			ConfigJson:    in.GetCwd(),
		}
		rawReply, err = proto.Marshal(reply)
	default:
		return status.Errorf(codes.Unimplemented, "unknown method %s", start.GetMethod())
	}
	if err != nil {
		return err
	}

	// Send reply back in 512 KiB chunks to exercise multi-frame reassembly.
	const replyChunk = 512 << 10
	if len(rawReply) == 0 {
		return nil
	}
	for offset := 0; offset < len(rawReply); offset += replyChunk {
		end := offset + replyChunk
		if end > len(rawReply) {
			end = len(rawReply)
		}
		if err := stream.Send(&insidepb.Chunk{Bytes: rawReply[offset:end]}); err != nil {
			return err
		}
	}
	return nil
}

// ============================================================================
// Tests
// ============================================================================

func TestParseEndpoint(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantTLS bool
		wantErr bool
	}{
		{"https://api.virtax.example", "api.virtax.example:443", true, false},
		{"https://api.virtax.example:8443", "api.virtax.example:8443", true, false},
		{"http://127.0.0.1:7400", "127.0.0.1:7400", false, false},
		{"http://api.virtax.example", "api.virtax.example:80", false, false},
		{"127.0.0.1:7400", "127.0.0.1:7400", false, false},
		{"ctrl.local", "ctrl.local:7400", false, false},
		{"[::1]:7400", "[::1]:7400", false, false},
		{"::1", "[::1]:7400", false, false},
		{"", "", false, true},
		{"ftp://example.com", "", false, true},
	}
	for _, tc := range cases {
		got, tlsOn, err := parseEndpoint(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseEndpoint(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseEndpoint(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want || tlsOn != tc.wantTLS {
			t.Errorf("parseEndpoint(%q) = (%q, %v), want (%q, %v)", tc.in, got, tlsOn, tc.want, tc.wantTLS)
		}
	}
}

func TestConnectAndAuthFailure(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()

	// Wrong key should fail immediately on Connect via Leadership auth check.
	if _, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: "wrong", Timeout: 2 * time.Second}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for wrong key, got %v", err)
	}
	// Missing key should also fail.
	if _, err := Connect(ctx, Config{Endpoint: fake.addr, Timeout: 2 * time.Second}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for missing key, got %v", err)
	}

	c, err := Connect(ctx, Config{Endpoint: "http://" + fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	ver, err := c.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if ver.GetBuild() != "v0.1.20-fake" || ver.GetRules() != 9 {
		t.Fatalf("unexpected version: %+v", ver)
	}
	nodes, err := c.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if nodes.GetLeader() != "ctrl-1" || len(nodes.GetMembers()) != 1 {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}
	pool, err := c.Pool(ctx)
	if err != nil {
		t.Fatalf("Pool: %v", err)
	}
	if len(pool.GetVolumes()) != 1 || pool.GetReserve() == 0 {
		t.Fatalf("unexpected pool: %+v", pool)
	}
}

func TestLeaderResolutionAndRefresh(t *testing.T) {
	follower := newCleanFakeServer(t, testAPIKey)
	leader := newCleanFakeServer(t, testAPIKey)
	follower.mu.Lock()
	follower.leaderName = "ctrl-leader"
	follower.leaderAt = leader.addr
	follower.mu.Unlock()
	leader.mu.Lock()
	leader.leaderName = "ctrl-leader"
	leader.leaderAt = leader.addr
	leader.mu.Unlock()

	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: follower.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	if c.Endpoint() != leader.addr || c.Leader() != "ctrl-leader" {
		t.Fatalf("expected leader redirect to (%s, ctrl-leader), got (%s, %s)", leader.addr, c.Endpoint(), c.Leader())
	}

	// Simulate transient UNAVAILABLE once, then verify WithLeaderRefresh retries and succeeds.
	leader.failNextVersion.Store(1)
	var ver *clusterctlpb.VersionAnswer
	err = c.WithLeaderRefresh(ctx, func(callCtx context.Context) error {
		var innerErr error
		ver, innerErr = c.Version(callCtx)
		return innerErr
	})
	if err != nil {
		t.Fatalf("WithLeaderRefresh failed: %v", err)
	}
	if ver.GetBuild() != "v0.1.20-fake" {
		t.Fatalf("unexpected build after refresh: %s", ver.GetBuild())
	}
}

func TestDiskLifecycleAndWait(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	// CreateDiskFromImage with nil arch (omit architecture field).
	d1, err := c.CreateDiskFromImage(ctx, "docker.io/library/alpine:3.20", "base", map[string]string{"role": "base"}, nil)
	if err != nil {
		t.Fatalf("CreateDiskFromImage: %v", err)
	}
	if d1.Architecture != nil {
		t.Fatalf("expected nil architecture when not requested, got %v", d1.GetArchitecture())
	}

	// CreateDiskFromImage with explicit ARM64 arch.
	arm64 := machinemodelpb.Architecture_ARCHITECTURE_ARM64
	dArm, err := c.CreateDiskFromImage(ctx, "docker.io/library/alpine:3.20", "arm", nil, &arm64)
	if err != nil {
		t.Fatalf("CreateDiskFromImage arm64: %v", err)
	}
	if dArm.Architecture == nil || dArm.GetArchitecture() != arm64 {
		t.Fatalf("expected ARM64 architecture, got %v", dArm.Architecture)
	}

	// WaitDiskReady via Ready RPC.
	if ready, err := c.WaitDiskReady(ctx, d1.GetId(), 2*time.Second); err != nil || !ready.GetReady() {
		t.Fatalf("WaitDiskReady via RPC: disk=%v err=%v", ready, err)
	}

	// Fallback polling when Ready RPC returns Unimplemented.
	fake.mu.Lock()
	fake.diskReadyUnimpl = true
	fake.diskReadyAfterPoll = 3
	fake.mu.Unlock()
	dPoll, err := c.CreateDiskFromImage(ctx, "docker.io/library/ubuntu:24.04", "poll", nil, nil)
	if err != nil {
		t.Fatalf("CreateDiskFromImage poll: %v", err)
	}
	if ready, err := c.WaitDiskReady(ctx, dPoll.GetId(), 2*time.Second); err != nil || !ready.GetReady() {
		t.Fatalf("WaitDiskReady fallback poll: disk=%v err=%v", ready, err)
	}

	// Failure propagation when failed != "".
	dFail, err := c.CreateEmptyDisk(ctx, 1<<30, "bad", nil)
	if err != nil {
		t.Fatalf("CreateEmptyDisk: %v", err)
	}
	fake.mu.Lock()
	fake.diskFailMsg[dFail.GetId()] = "registry pull failed"
	fake.mu.Unlock()
	if _, err := c.WaitDiskReady(ctx, dFail.GetId(), 2*time.Second); err == nil || !strings.Contains(err.Error(), "registry pull failed") {
		t.Fatalf("expected failure message, got %v", err)
	}

	// Copy, Pin, Unpin, List, Remove.
	copied, err := c.CopyDisk(ctx, d1.GetId(), "clone", map[string]string{"copy": "yes"})
	if err != nil {
		t.Fatalf("CopyDisk: %v", err)
	}
	pinned, err := c.PinDisk(ctx, copied.GetId(), []string{"w1"})
	if err != nil || pinned.GetPinned().GetWorkers() != 1 {
		t.Fatalf("PinDisk: pinned=%v err=%v", pinned, err)
	}
	unpinned, err := c.UnpinDisk(ctx, copied.GetId())
	if err != nil || unpinned.GetPinned() != nil {
		t.Fatalf("UnpinDisk: unpinned=%v err=%v", unpinned, err)
	}
	disks, err := c.ListDisks(ctx, nil)
	if err != nil || len(disks) < 4 {
		t.Fatalf("ListDisks: count=%d err=%v", len(disks), err)
	}
	if err := c.RemoveDisk(ctx, copied.GetId()); err != nil {
		t.Fatalf("RemoveDisk: %v", err)
	}
}

func TestMachineCapturePointAndFork(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	baseDisk, err := c.CreateEmptyDisk(ctx, 2<<30, "root", nil)
	if err != nil {
		t.Fatalf("CreateEmptyDisk: %v", err)
	}
	netDev := ZeroEgressNetDevice("eth0", "net-1", "10.0.1.10", "10.0.0.1")
	vm, err := c.CreateMachine(ctx, CreateMachineOpts{
		FromOci:     baseDisk.GetId(),
		CPUs:        2,
		MemoryBytes: 512 << 20,
		Command:     []string{"/bin/sh"},
		Args:        []string{"-c", "sleep 60"},
		Workdir:     "/work",
		User:        "runner",
		Env:         map[string]string{"KILN_ROLE": "template"},
		Services:    []ServiceRef{{Name: "kiln-guest", Config: `{"workspace":"/work"}`}},
		Devices:     []*machinemodelpb.Device{{Kind: &machinemodelpb.Device_Net{Net: netDev}}},
		Name:        "tmpl",
		Labels:      map[string]string{"kiln": "true"},
		Tags:        []string{"golden"},
		OnWorker:    "w1",
	})
	if err != nil {
		t.Fatalf("CreateMachine FromOci: %v", err)
	}
	if _, err := c.StartMachine(ctx, vm.GetId()); err != nil {
		t.Fatalf("StartMachine: %v", err)
	}
	if _, err := c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 2*time.Second); err != nil {
		t.Fatalf("WaitMachinePhase RUNNING: %v", err)
	}

	// Capture point with fallback polling enabled.
	fake.mu.Lock()
	fake.pointReadyUnimpl = true
	fake.pointReadyAfter = 2
	fake.mu.Unlock()
	pt, err := c.CaptureMachine(ctx, vm.GetId(), "golden-pt", map[string]string{"snap": "1"}, []string{"v1"})
	if err != nil {
		t.Fatalf("CaptureMachine: %v", err)
	}
	if readyPt, err := c.WaitPointReady(ctx, pt.GetId(), 2*time.Second); err != nil || !readyPt.GetReady() {
		t.Fatalf("WaitPointReady fallback: pt=%v err=%v", readyPt, err)
	}
	if pts, err := c.ListPoints(ctx, vm.GetId()); err != nil || len(pts) != 1 {
		t.Fatalf("ListPoints: pts=%v err=%v", pts, err)
	}
	if _, err := c.PinPoint(ctx, pt.GetId(), []string{"w1"}); err != nil {
		t.Fatalf("PinPoint: %v", err)
	}
	if _, err := c.UnpinPoint(ctx, pt.GetId()); err != nil {
		t.Fatalf("UnpinPoint: %v", err)
	}

	// Fork a new machine from point.
	forkDisk, err := c.CopyDisk(ctx, baseDisk.GetId(), "fork-disk", nil)
	if err != nil {
		t.Fatalf("CopyDisk: %v", err)
	}
	forkVM, err := c.CreateMachine(ctx, CreateMachineOpts{
		FromPoint:  pt.GetId(),
		BootDiskID: forkDisk.GetId(),
		Name:       "shard-1",
	})
	if err != nil {
		t.Fatalf("CreateMachine FromPoint: %v", err)
	}
	if forkVM.GetFrom() != pt.GetId() {
		t.Fatalf("expected forked machine from=%s, got %s", pt.GetId(), forkVM.GetFrom())
	}

	// Lifecycle operations.
	if _, err := c.PauseMachine(ctx, vm.GetId()); err != nil {
		t.Fatalf("PauseMachine: %v", err)
	}
	if _, err := c.ResumeMachine(ctx, vm.GetId()); err != nil {
		t.Fatalf("ResumeMachine: %v", err)
	}
	if _, err := c.HibernateMachine(ctx, vm.GetId()); err != nil {
		t.Fatalf("HibernateMachine: %v", err)
	}
	if _, err := c.WakeMachine(ctx, vm.GetId()); err != nil {
		t.Fatalf("WakeMachine: %v", err)
	}
	if _, err := c.SetEgress(ctx, vm.GetId(), "eth0", FullEgressNetDevice("eth0", "net-1", "10.0.1.10").GetEgress()); err != nil {
		t.Fatalf("SetEgress: %v", err)
	}
	if _, err := c.UpdateMachine(ctx, vm.GetId(), "tmpl-renamed", map[string]string{"updated": "1"}, nil); err != nil {
		t.Fatalf("UpdateMachine: %v", err)
	}
	if _, err := c.StopMachine(ctx, vm.GetId(), true, 5); err != nil {
		t.Fatalf("StopMachine: %v", err)
	}
	if _, err := c.WaitMachineStopped(ctx, vm.GetId(), 2*time.Second); err != nil {
		t.Fatalf("WaitMachineStopped: %v", err)
	}
	if list, err := c.ListMachines(ctx, nil); err != nil || len(list) != 2 {
		t.Fatalf("ListMachines: len=%d err=%v", len(list), err)
	}
	if _, err := c.RemoveMachine(ctx, forkVM.GetId()); err != nil {
		t.Fatalf("RemoveMachine: %v", err)
	}
	if err := c.RemovePoint(ctx, pt.GetId()); err != nil {
		t.Fatalf("RemovePoint: %v", err)
	}
}

func TestWaitMachinePhaseCalledOff(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	d, _ := c.CreateEmptyDisk(ctx, 1<<30, "d", nil)
	vm, _ := c.CreateMachine(ctx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

	// Simulate aborted start immediately.
	fake.mu.Lock()
	m := fake.machines[vm.GetId()]
	m.Phase = machinemodelpb.Phase_PHASE_STOPPED
	m.Wanted = machinemodelpb.Phase_PHASE_STOPPED
	m.CalledOff = &clusterpb.LastCalledOff{
		Doing: clusterpb.Doing_DOING_START,
		Why:   "insufficient memory on worker w1",
		At:    timestamppb.Now(),
	}
	fake.mu.Unlock()

	start := time.Now()
	_, err = c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 5*time.Second)
	var coErr *MachineCalledOffError
	if !errors.As(err, &coErr) {
		t.Fatalf("expected MachineCalledOffError, got %T: %v", err, err)
	}
	if coErr.Doing != clusterpb.Doing_DOING_START || !strings.Contains(coErr.Why, "insufficient memory") {
		t.Fatalf("unexpected CalledOffError: %+v", coErr)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("expected immediate CalledOff failure, waited %v", time.Since(start))
	}
}

func TestNetworksAndZeroEgressRules(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	n, err := c.CreateNetwork(ctx, "sandbox", map[string]string{"iso": "strict"})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	got, err := c.GetNetwork(ctx, n.GetId())
	if err != nil || got.GetName() != "sandbox" {
		t.Fatalf("GetNetwork: got=%v err=%v", got, err)
	}
	if list, err := c.ListNetworks(ctx); err != nil || len(list) != 1 {
		t.Fatalf("ListNetworks: list=%v err=%v", list, err)
	}
	if err := c.RemoveNetwork(ctx, n.GetId()); err != nil {
		t.Fatalf("RemoveNetwork: %v", err)
	}

	// Verify exact ordering: ALLOW <host-service>/32 FIRST, DENY 0.0.0.0/0 SECOND.
	dev := ZeroEgressNetDevice("eth0", n.GetId(), "10.0.1.5", "10.0.0.254")
	rules := dev.GetEgress().GetRules().GetRules()
	if len(rules) != 2 {
		t.Fatalf("expected 2 egress rules, got %d", len(rules))
	}
	if rules[0].GetAction() != machinemodelpb.Rule_ACTION_ALLOW || rules[0].GetTo() != "10.0.0.254/32" {
		t.Fatalf("rule[0] = (%v, %q), want (ACTION_ALLOW, 10.0.0.254/32)", rules[0].GetAction(), rules[0].GetTo())
	}
	if rules[1].GetAction() != machinemodelpb.Rule_ACTION_DENY || rules[1].GetTo() != "0.0.0.0/0" {
		t.Fatalf("rule[1] = (%v, %q), want (ACTION_DENY, 0.0.0.0/0)", rules[1].GetAction(), rules[1].GetTo())
	}

	// Without host service IP: single DENY 0.0.0.0/0 rule.
	devStrict := ZeroEgressNetDevice("eth0", n.GetId(), "", "")
	strictRules := devStrict.GetEgress().GetRules().GetRules()
	if len(strictRules) != 1 || strictRules[0].GetAction() != machinemodelpb.Rule_ACTION_DENY || strictRules[0].GetTo() != "0.0.0.0/0" {
		t.Fatalf("unexpected strict zero-egress rules: %+v", strictRules)
	}

	// Full egress helper.
	devFull := FullEgressNetDevice("eth0", n.GetId(), "10.0.1.6")
	if !devFull.GetEgress().GetEverything() || devFull.GetAddress() != "10.0.1.6" {
		t.Fatalf("unexpected full egress device: %+v", devFull)
	}
}

func TestInsideExec(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	res, err := c.Exec(ctx, "vm-1", ExecOpts{
		Command: []string{"echo", "hello"},
		Cwd:     "/work",
		Env:     map[string]string{"FOO": "BAR"},
		User:    "runner",
		Stdin:   []byte("payload"),
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if string(res.Stdout) != "ok:echo hello|stdin:payload" {
		t.Fatalf("unexpected stdout: %q", string(res.Stdout))
	}
	if string(res.Stderr) != "warn:stderr" {
		t.Fatalf("unexpected stderr: %q", string(res.Stderr))
	}
	if res.ExitCode != 0 || res.Duration <= 0 {
		t.Fatalf("unexpected exit/duration: code=%d dur=%v", res.ExitCode, res.Duration)
	}
}

func TestCallGuestServiceChunked(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	// 1. Small Status roundtrip (empty protobuf must still send 1 Chunk frame for Virtax Inside/Call).
	var statusReply guestv1.StatusReply
	if err := c.CallGuestService(ctx, "vm-42", "kiln-guest", "Status", &guestv1.StatusRequest{}, &statusReply); err != nil {
		t.Fatalf("CallGuestService Status: %v", err)
	}
	fake.mu.Lock()
	emptyChunks := fake.lastCallChunks
	fake.mu.Unlock()
	if emptyChunks != 1 {
		t.Fatalf("expected 1 request chunk for empty StatusRequest, got %d", emptyChunks)
	}
	if statusReply.GetMachineId() != "vm-42" || statusReply.GetHostname() != "kiln-vm-01" || !statusReply.GetEntropyStirred() {
		t.Fatalf("unexpected StatusReply: %+v", &statusReply)
	}

	// 2. Large (>1 MiB) payload verifying multi-frame send chunking AND multi-frame receive reassembly.
	large := strings.Repeat("A", (2<<20)+12345) // > 2 MiB -> 3 chunks of <= 1 MiB
	var echoReply guestv1.StatusReply
	req := &guestv1.RunStepRequest{
		StepId: "big-step",
		Cwd:    large,
	}
	if err := c.CallGuestService(ctx, "vm-42", "kiln-guest", "EchoRunStep", req, &echoReply); err != nil {
		t.Fatalf("CallGuestService large: %v", err)
	}
	fake.mu.Lock()
	chunks := fake.lastCallChunks
	payloadLen := fake.lastCallPayloadLen
	fake.mu.Unlock()
	if chunks != 3 {
		t.Fatalf("expected 3 request chunks for >2 MiB payload, got %d (len=%d)", chunks, payloadLen)
	}
	if echoReply.GetHostname() != "big-step" || len(echoReply.GetConfigJson()) != len(large) {
		t.Fatalf("large reply mismatch: hostname=%q config_len=%d want=%d", echoReply.GetHostname(), len(echoReply.GetConfigJson()), len(large))
	}
}

func TestServicesAndSecrets(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	hosts, err := c.ListHostServices(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].GetName() != "kiln-egress" {
		t.Fatalf("ListHostServices: %v %v", hosts, err)
	}
	guests, err := c.ListGuestServices(ctx)
	if err != nil || len(guests) != 1 || guests[0].GetName() != "kiln-guest" {
		t.Fatalf("ListGuestServices: %v %v", guests, err)
	}

	store, err := c.CreateSecretStore(ctx, "kiln-secrets", map[string][]byte{"TOKEN": []byte("abc")}, map[string]string{"env": "test"})
	if err != nil {
		t.Fatalf("CreateSecretStore: %v", err)
	}
	updated, err := c.SetSecret(ctx, store.GetId(), "KEY", []byte("xyz"))
	if err != nil || len(updated.GetSecrets()) != 2 {
		t.Fatalf("SetSecret: %v %v", updated, err)
	}
	stores, err := c.ListSecretStores(ctx)
	if err != nil || len(stores) != 1 {
		t.Fatalf("ListSecretStores: %v %v", stores, err)
	}
	if err := c.RemoveSecretStore(ctx, store.GetId()); err != nil {
		t.Fatalf("RemoveSecretStore: %v", err)
	}
}

func TestContextCancellation(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	baseCtx := context.Background()
	c, err := Connect(baseCtx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	d, _ := c.CreateEmptyDisk(baseCtx, 1<<30, "d", nil)
	vm, _ := c.CreateMachine(baseCtx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

	// Cancel WaitMachinePhase.
	ctx1, cancel1 := context.WithTimeout(baseCtx, 120*time.Millisecond)
	defer cancel1()
	if _, err := c.WaitMachinePhase(ctx1, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 5*time.Second); !errors.Is(err, context.DeadlineExceeded) && status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("WaitMachinePhase expected DeadlineExceeded, got %v", err)
	}

	// Cancel WaitDiskReady fallback polling.
	fake.mu.Lock()
	fake.diskReadyUnimpl = true
	fake.diskReadyAfterPoll = 9999
	fake.mu.Unlock()
	d2, _ := c.CreateDiskFromImage(baseCtx, "alpine:3.20", "slow", nil, nil)
	ctx2, cancel2 := context.WithTimeout(baseCtx, 120*time.Millisecond)
	defer cancel2()
	if _, err := c.WaitDiskReady(ctx2, d2.GetId(), 5*time.Second); !errors.Is(err, context.DeadlineExceeded) && status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("WaitDiskReady expected DeadlineExceeded, got %v", err)
	}

	// Cancel Exec stream.
	fake.mu.Lock()
	fake.execHandler = func(_ *insidepb.ExecStart, _ []byte, stream grpc.BidiStreamingServer[insidepb.ExecRequest, insidepb.Written]) error {
		<-stream.Context().Done()
		return stream.Context().Err()
	}
	fake.mu.Unlock()
	ctx3, cancel3 := context.WithTimeout(baseCtx, 100*time.Millisecond)
	defer cancel3()
	if _, err := c.Exec(ctx3, vm.GetId(), ExecOpts{Command: []string{"sleep", "60"}}); err == nil {
		t.Fatal("Exec expected cancellation error, got nil")
	}
}

func TestDiscoverLeaderRefusesTLSDowngrade(t *testing.T) {
	fake := newCleanFakeServer(t, "")
	fake.mu.Lock()
	fake.leaderName = "ctl-evil"
	fake.leaderAt = "http://" + fake.addr
	fake.mu.Unlock()

	c := &Client{
		cfg:      Config{Endpoint: "https://" + fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second},
		endpoint: fake.addr,
		useTLS:   true,
	}
	conn, err := grpc.NewClient("passthrough:///"+fake.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c.setConn(conn, fake.addr, "", true)

	err = c.discoverLeader(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refusing TLS downgrade") {
		t.Fatalf("expected TLS downgrade refusal error, got %v", err)
	}
}

func TestWaitMachinePhaseEventsInstantWakeup(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	d, _ := c.CreateEmptyDisk(ctx, 1<<30, "d", nil)
	vm, _ := c.CreateMachine(ctx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

	started := make(chan struct{})
	fake.mu.Lock()
	fake.eventsStarted = started
	fake.mu.Unlock()

	var emitTime time.Time
	go func() {
		<-started
		// Wait past a poll interval so we prove wake-up is event-driven with zero polling.
		time.Sleep(120 * time.Millisecond)
		fake.mu.Lock()
		fake.machines[vm.GetId()].Phase = machinemodelpb.Phase_PHASE_RUNNING
		fake.machines[vm.GetId()].Wanted = machinemodelpb.Phase_PHASE_RUNNING
		fake.mu.Unlock()
		emitTime = time.Now()
		fake.emitEvent(vm.GetId(), &clusterctlpb.Event{
			At:   1,
			Time: timestamppb.Now(),
			What: &clusterctlpb.Event_MachinePhase{
				MachinePhase: &clusterctlpb.MachinePhase{
					Machine: vm.GetId(),
					From:    machinemodelpb.Phase_PHASE_STOPPED,
					To:      machinemodelpb.Phase_PHASE_RUNNING,
				},
			},
		})
	}()

	got, err := c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 2*time.Second)
	wakeLatency := time.Since(emitTime)
	if err != nil {
		t.Fatalf("WaitMachinePhase: %v", err)
	}
	if got.GetPhase() != machinemodelpb.Phase_PHASE_RUNNING {
		t.Fatalf("phase = %v, want PHASE_RUNNING", got.GetPhase())
	}
	if wakeLatency > 250*time.Millisecond {
		t.Fatalf("expected instant event wake-up (<250ms), got %v", wakeLatency)
	}
	fake.mu.Lock()
	gets := fake.machineGetCount[vm.GetId()]
	fake.mu.Unlock()
	if gets != 2 {
		t.Fatalf("expected exactly 2 GetMachine calls (initial + post-event), got %d", gets)
	}
}

func TestWaitMachinePhaseEventsCalledOff(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	d, _ := c.CreateEmptyDisk(ctx, 1<<30, "d", nil)
	vm, _ := c.CreateMachine(ctx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

	started := make(chan struct{})
	fake.mu.Lock()
	fake.machines[vm.GetId()].Wanted = machinemodelpb.Phase_PHASE_RUNNING
	fake.eventsStarted = started
	fake.mu.Unlock()

	go func() {
		<-started
		time.Sleep(20 * time.Millisecond)
		fake.mu.Lock()
		fake.machines[vm.GetId()].Wanted = machinemodelpb.Phase_PHASE_STOPPED
		fake.mu.Unlock()
		fake.emitEvent(vm.GetId(), &clusterctlpb.Event{
			At:   2,
			Time: timestamppb.Now(),
			What: &clusterctlpb.Event_MachineCalledOff{
				MachineCalledOff: &clusterctlpb.MachineCalledOff{
					Machine: vm.GetId(),
					Doing:   clusterctlpb.MachineCalledOff_DOING_START,
					Why:     "oom on worker w2",
				},
			},
		})
	}()

	_, err = c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 2*time.Second)
	var coErr *MachineCalledOffError
	if !errors.As(err, &coErr) {
		t.Fatalf("expected MachineCalledOffError, got %T: %v", err, err)
	}
	if coErr.Doing != clusterpb.Doing_DOING_START || !strings.Contains(coErr.Why, "oom on worker w2") {
		t.Fatalf("unexpected CalledOffError: %+v", coErr)
	}
}

func TestWaitMachinePhaseEventsFallback(t *testing.T) {
	cases := []struct {
		name   string
		unimpl bool
		eof    bool
	}{
		{name: "unimplemented", unimpl: true},
		{name: "eof", eof: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newCleanFakeServer(t, testAPIKey)
			fake.mu.Lock()
			fake.eventsUnimpl = tc.unimpl
			fake.eventsEOF = tc.eof
			fake.mu.Unlock()

			ctx := context.Background()
			c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer c.Close()

			d, _ := c.CreateEmptyDisk(ctx, 1<<30, "d", nil)
			vm, _ := c.CreateMachine(ctx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

			go func() {
				time.Sleep(40 * time.Millisecond)
				fake.mu.Lock()
				fake.machines[vm.GetId()].Phase = machinemodelpb.Phase_PHASE_RUNNING
				fake.machines[vm.GetId()].Wanted = machinemodelpb.Phase_PHASE_RUNNING
				fake.mu.Unlock()
			}()

			got, err := c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 2*time.Second)
			if err != nil {
				t.Fatalf("WaitMachinePhase fallback (%s): %v", tc.name, err)
			}
			if got.GetPhase() != machinemodelpb.Phase_PHASE_RUNNING {
				t.Fatalf("phase = %v, want PHASE_RUNNING", got.GetPhase())
			}
		})
	}
}

func TestWaitMachinePhaseNeverUsesAfterCursor_Issue2176(t *testing.T) {
	fake := newCleanFakeServer(t, testAPIKey)
	fake.mu.Lock()
	fake.eventsEOF = true
	fake.mu.Unlock()

	ctx := context.Background()
	c, err := Connect(ctx, Config{Endpoint: fake.addr, APIKey: testAPIKey, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close()

	d, _ := c.CreateEmptyDisk(ctx, 1<<30, "d", nil)
	vm, _ := c.CreateMachine(ctx, CreateMachineOpts{FromOci: d.GetId(), CPUs: 1, MemoryBytes: 256 << 20})

	go func() {
		time.Sleep(35 * time.Millisecond)
		fake.mu.Lock()
		fake.machines[vm.GetId()].Phase = machinemodelpb.Phase_PHASE_RUNNING
		fake.machines[vm.GetId()].Wanted = machinemodelpb.Phase_PHASE_RUNNING
		fake.mu.Unlock()
	}()

	got, err := c.WaitMachinePhase(ctx, vm.GetId(), machinemodelpb.Phase_PHASE_RUNNING, 2*time.Second)
	if err != nil {
		t.Fatalf("WaitMachinePhase: %v", err)
	}
	if got.GetPhase() != machinemodelpb.Phase_PHASE_RUNNING {
		t.Fatalf("phase = %v, want PHASE_RUNNING", got.GetPhase())
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.eventsReqs) != 1 {
		t.Fatalf("expected exactly 1 Events RPC (no cursor-based reconnect), got %d", len(fake.eventsReqs))
	}
	if fake.eventsReqs[0].After != nil {
		t.Fatalf("expected EventsRequest.After to be nil (#2176 safety), got %d", fake.eventsReqs[0].GetAfter())
	}
}
