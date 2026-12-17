package codewire

import (
	"testing"
	"time"

	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestEnvironmentSessionDescriptorCoverage(t *testing.T) {
	if err := ensureEnvironmentSessionConverterCoverage(); err != nil {
		t.Fatalf("ensureEnvironmentSessionConverterCoverage: %v", err)
	}
}

func TestFromProtoSessionAllFieldsAndEnums(t *testing.T) {
	createdAt := timestamppb.New(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	startedAt := timestamppb.New(time.Date(2026, 12, 17, 10, 0, 1, 0, time.UTC))
	finishedAt := timestamppb.New(time.Date(2026, 12, 17, 10, 5, 0, 0, time.UTC))
	updatedAt := timestamppb.New(time.Date(2026, 12, 17, 10, 4, 30, 0, time.UTC))
	exitCode := int32(42)
	parentID := "parent-uuid-1"
	inputEnd := uint64(128)

	got := fromProtoSession(&codewirev1.EnvironmentSession{
		SessionId:               "sess-full-1",
		State:                   codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED,
		Command:                 []string{"python3", "-m", "worker"},
		WorkingDir:              "/workspace/app",
		Pty:                     true,
		CreatedAt:               createdAt,
		StartedAt:               startedAt,
		FinishedAt:              finishedAt,
		ExitCode:                &exitCode,
		OutputStartOffset:       100,
		OutputEndOffset:         512,
		StatusMessage:           "completed cleanly",
		Name:                    "worker-1",
		ParentSessionId:         &parentID,
		CleanupUnknown:          true,
		LaunchGeneration:        7,
		EndAfterDetachedSeconds: 3600,
		InputEndOffset:          &inputEnd,
		ProgramStatus: &codewirev1.EnvironmentSessionProgramStatus{
			State:     codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_DONE,
			App:       "pytest",
			Kind:      "tests",
			Title:     "unit suite",
			Message:   "all green",
			UpdatedAt: updatedAt,
		},
	})

	if got.ID != "sess-full-1" || got.SessionID != "sess-full-1" {
		t.Fatalf("ID/SessionID mismatch: id=%q session_id=%q", got.ID, got.SessionID)
	}
	if got.Name != "worker-1" || got.State != SandboxSessionStateExited || !got.PTY {
		t.Fatalf("unexpected basic fields: %+v", got)
	}
	if got.WorkingDir != "/workspace/app" || len(got.Command) != 3 || got.Command[0] != "python3" {
		t.Fatalf("unexpected command/working_dir: %+v", got)
	}
	if got.CreatedAt == nil || got.StartedAt == nil || got.FinishedAt == nil {
		t.Fatalf("expected all timestamps set: %+v", got)
	}
	if got.ExitCode == nil || *got.ExitCode != 42 {
		t.Fatalf("unexpected exit_code: %+v", got.ExitCode)
	}
	if got.OutputStartOffset != 100 || got.OutputEndOffset != 512 || got.StatusMessage != "completed cleanly" {
		t.Fatalf("unexpected offsets/status: %+v", got)
	}
	if got.ParentSessionID == nil || *got.ParentSessionID != "parent-uuid-1" {
		t.Fatalf("unexpected parent_session_id: %+v", got.ParentSessionID)
	}
	if !got.CleanupUnknown || got.LaunchGeneration != 7 || got.EndAfterDetachedSeconds != 3600 {
		t.Fatalf("unexpected cleanup/generation/detach fields: %+v", got)
	}
	if got.InputEndOffset == nil || *got.InputEndOffset != 128 {
		t.Fatalf("unexpected input_end_offset: %+v", got.InputEndOffset)
	}
	if got.ProgramStatus == nil ||
		got.ProgramStatus.State != EnvironmentSessionProgramStatusStateDone ||
		got.ProgramStatus.App != "pytest" ||
		got.ProgramStatus.Kind != "tests" ||
		got.ProgramStatus.Title != "unit suite" ||
		got.ProgramStatus.Message != "all green" ||
		got.ProgramStatus.UpdatedAt == nil {
		t.Fatalf("unexpected program_status: %+v", got.ProgramStatus)
	}

	programStates := map[codewirev1.EnvironmentSessionProgramStatusState]EnvironmentSessionProgramStatusState{
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_UNSPECIFIED: EnvironmentSessionProgramStatusStateUnspecified,
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_IDLE:        EnvironmentSessionProgramStatusStateIdle,
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING:     EnvironmentSessionProgramStatusStateWorking,
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_BLOCKED:     EnvironmentSessionProgramStatusStateBlocked,
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_DONE:        EnvironmentSessionProgramStatusStateDone,
		codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_ERROR:       EnvironmentSessionProgramStatusStateError,
	}
	for protoState, want := range programStates {
		if gotState := fromProtoProgramStatusState(protoState); gotState != want {
			t.Fatalf("fromProtoProgramStatusState(%v) = %q, want %q", protoState, gotState, want)
		}
	}
}
