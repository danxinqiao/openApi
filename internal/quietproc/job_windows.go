//go:build windows

package quietproc

// Windows has no parent-death signal: a child outlives the process that started
// it unless something enforces the tie. The desktop shell exits from its own
// window and is often killed by the installer or the task manager, and either
// way mihomo would keep the tunnel ports and keep dialling. A job object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE is the OS-level answer: every child put in
// it dies when this process does.
//
// The job is created once and its handle is intentionally never closed: closing
// it would kill the children, which is exactly what must happen when the process
// exits, so the handle lives as long as the process does.

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

const (
	jobObjectLimitKillOnJobClose = 0x2000
	// An upgrade relaunches the application after replacing its image, and that
	// replacement must outlive the instance that started it: the job has to
	// allow a child to leave it when the caller asks for that explicitly.
	jobObjectLimitBreakawayOk         = 0x0800
	jobObjectExtendedLimitInformation = 9
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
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

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procCreateJobObject          = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procCloseHandle              = kernel32.NewProc("CloseHandle")

	jobOnce   sync.Once
	jobHandle uintptr
	jobErr    error
)

// AttachToJob puts a started child into the kill-on-close job, so it cannot
// outlive this process. A failure is reported, never fatal: a child that runs
// unmanaged is still better than a tunnel that refuses to start.
func AttachToJob(pid int) error {
	if pid <= 0 {
		return errors.New("quietproc: invalid pid")
	}
	jobOnce.Do(func() {
		handle, _, errno := procCreateJobObject.Call(0, 0)
		if handle == 0 {
			jobErr = errno
			return
		}
		info := jobExtendedLimitInformation{}
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitBreakawayOk
		ok, _, errno := procSetInformationJobObject.Call(
			handle,
			jobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if ok == 0 {
			jobErr = errno
			return
		}
		jobHandle = handle
	})
	if jobErr != nil {
		return jobErr
	}
	process, _, errno := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if process == 0 {
		return errno
	}
	defer procCloseHandle.Call(process)
	if ok, _, errno := procAssignProcessToJobObject.Call(jobHandle, process); ok == 0 {
		return errno
	}
	return nil
}
