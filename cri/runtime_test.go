package cri

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	runtimev1 "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// unavailableRuntime fails every ListContainers call and holds the container
// event stream open so the agent poll loop stays running.
type unavailableRuntime struct {
	runtimev1.UnimplementedRuntimeServiceServer

	lists atomic.Int32
	twice chan struct{}
}

func (s *unavailableRuntime) ListContainers(context.Context, *runtimev1.ListContainersRequest) (*runtimev1.ListContainersResponse, error) {
	if s.lists.Add(1) == 2 {
		close(s.twice)
	}
	return nil, status.Error(codes.Unavailable, "runtime unavailable")
}

func (s *unavailableRuntime) GetContainerEvents(_ *runtimev1.GetEventsRequest, stream grpc.ServerStreamingServer[runtimev1.ContainerEventResponse]) error {
	<-stream.Context().Done()
	return nil
}

func TestListContainersErrorRetries(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "cri.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen %s: %v", socketPath, err)
	}

	runtime := &unavailableRuntime{twice: make(chan struct{})}
	server := grpc.NewServer()
	runtimev1.RegisterRuntimeServiceServer(server, runtime)
	go func() {
		_ = server.Serve(listener)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		server.Stop()
	})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	maps := UpdateEBPFContainerContext(ctx, logger, nil, socketPath, nil)
	if maps == nil {
		t.Fatal("UpdateEBPFContainerContext returned nil, want container maps after the event stream opened")
	}

	select {
	case <-runtime.twice:
	case <-time.After(5 * time.Second):
		t.Fatalf("ListContainers calls = %d, want at least 2 before timeout", runtime.lists.Load())
	}
}
