package privilege

import (
	"fmt"
	"syscall"
	"unsafe"
)

// This file implements Windows Job Object based process-tree termination.
//
// exec.CommandContext only terminates the direct child process on cancel. When
// that child is an interpreter (powershell.exe) that in turn spawns the actual
// tool, killing only the interpreter leaves orphaned grandchildren running and
// can leave stdout/stderr pipes open, blocking Wait(). Assigning the child to a
// Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE lets us terminate the whole
// tree deterministically on timeout/cancel.
//
// Limitation: a process launched at a different integrity level (UAC RunAs) or
// as a different user (alternate credentials) cannot be assigned to a job owned
// by a non-elevated session; tree-kill therefore applies to the in-session
// direct path. This is documented behaviour, not a silent gap.

var (
	procCreateJobObjectW        = kernel32Job.NewProc("CreateJobObjectW")
	procSetInformationJobObject = kernel32Job.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = kernel32Job.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = kernel32Job.NewProc("TerminateJobObject")
	procOpenProcess             = kernel32Job.NewProc("OpenProcess")
	procCloseHandle             = kernel32Job.NewProc("CloseHandle")
)

var kernel32Job = syscall.NewLazyDLL("kernel32.dll")

const (
	jobObjectExtendedLimitInformationClass = 9
	jobObjectLimitKillOnJobClose           = 0x2000
	processTerminate                       = 0x0001
	processSetQuota                        = 0x0100
)

type jobBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobExtendedLimitInformation struct {
	BasicLimitInformation jobBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// jobObject wraps a Windows job handle configured to kill its processes when
// the handle is closed.
type jobObject struct {
	handle syscall.Handle
}

// newJobObject creates a kill-on-close job object.
func newJobObject() (*jobObject, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}
	job := &jobObject{handle: syscall.Handle(h)}

	var info jobExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r, _, err := procSetInformationJobObject.Call(
		h,
		uintptr(jobObjectExtendedLimitInformationClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r == 0 {
		job.close()
		return nil, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	return job, nil
}

// assignPID opens the process by PID and assigns it to the job. The transient
// process handle is closed immediately; the job keeps the process bound.
func (j *jobObject) assignPID(pid int) error {
	h, _, err := procOpenProcess.Call(uintptr(processTerminate|processSetQuota), 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer procCloseHandle.Call(h)
	r, _, err := procAssignProcessToJobObj.Call(uintptr(j.handle), h)
	if r == 0 {
		return fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	return nil
}

// terminate kills every process in the job with the given exit code.
func (j *jobObject) terminate(code uint32) {
	if j == nil || j.handle == 0 {
		return
	}
	procTerminateJobObject.Call(uintptr(j.handle), uintptr(code))
}

// close terminates (via kill-on-close) and releases the job handle.
func (j *jobObject) close() {
	if j == nil || j.handle == 0 {
		return
	}
	procCloseHandle.Call(uintptr(j.handle))
	j.handle = 0
}
